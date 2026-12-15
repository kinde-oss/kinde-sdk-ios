import Quick
import Nimble
import AppAuth
import CryptoKit
@testable import KindeSDK
import Foundation

/// Keeps the authentication state in memory, as the test bundle has no keychain
private final class InMemoryAuthStateRepository: AuthStateRepository {
    private var stored: OIDAuthState?

    init(state: OIDAuthState? = nil) {
        stored = state
        super.init(key: "unused", logger: nil)
    }

    override var state: OIDAuthState? { stored }

    override func setState(_ state: OIDAuthState) -> Bool {
        stored = state
        return true
    }

    override func clear() -> Bool {
        stored = nil
        return true
    }
}

/// Gives a new key after each reset
private final class RotatingDPoPKeyProvider: DPoPKeyProviding {
    private(set) var privateKey = P256.Signing.PrivateKey()
    private(set) var resets = 0

    func key() throws -> DPoPKey {
        return DPoPKey(privateKey: privateKey)
    }

    func reset() throws {
        privateKey = P256.Signing.PrivateKey()
        resets += 1
    }
}

private final class FakeAppAttest: AppAttestProviding {
    var isSupported = true
    private(set) var keys: [String] = []
    private(set) var attested: [(keyId: String, clientDataHash: Data)] = []
    private(set) var asserted: [(keyId: String, clientDataHash: Data)] = []

    func generateKey() async throws -> String {
        keys.append("key-\(keys.count + 1)")
        return keys[keys.count - 1]
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        attested.append((keyId, clientDataHash))
        return Data("attestation-of-\(keyId)".utf8)
    }

    /// When set, no assertion can be made
    var assertionError: Error?

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        if let assertionError = assertionError {
            throw assertionError
        }
        asserted.append((keyId, clientDataHash))
        return Data("assertion-\(asserted.count)".utf8)
    }
}

@available(iOS 16.0, *)
class AppAttestationSpec: AsyncSpec {
    override class func spec() {
        let issuer = "https://test.kinde.com"
        let discovery = """
        {"issuer":"\(issuer)","authorization_endpoint":"\(issuer)/oauth2/auth",
         "token_endpoint":"\(issuer)/oauth2/token","jwks_uri":"\(issuer)/.well-known/jwks",
         "response_types_supported":["code"],"subject_types_supported":["public"],
         "id_token_signing_alg_values_supported":["RS256"]}
        """
        let challengeResponse = """
        {"error":"insufficient_authorization","auth_session":"session-1",
         "webauthn":{"publicKey":{"challenge":"Y2hhbGxlbmdl","rpId":"test.kinde.com"}}}
        """
        let optionsResponse = """
        {"registration_session":"reg-1",
         "public_key":{"rp":{"id":"test.kinde.com"},"user":{"id":"dXNlci1pZA","name":"jo@example.com"},
                       "challenge":"Y2hhbGxlbmdl"}}
        """
        let registered = #"{"id":"pk_1","credential_device_type":"multi_device","credential_backed_up":true}"#
        let keyChallenge = #"{"key_challenge":"kc-1","expires_in":300}"#

        var keyProvider: RotatingDPoPKeyProvider!
        var appAttest: FakeAppAttest!
        var nonces: DPoPNonceStore!
        var store: AppAttestationStore!
        var session: URLSession!

        func path(_ sent: PasskeyStubURLProtocol.Sent) -> String {
            return sent.request.url?.path ?? ""
        }

        func sent(to suffix: String) -> [PasskeyStubURLProtocol.Sent] {
            return PasskeyStubURLProtocol.sent.filter { path($0).hasSuffix(suffix) }
        }

        func attestationHeader(_ sent: PasskeyStubURLProtocol.Sent?) -> String? {
            return sent?.request.value(forHTTPHeaderField: "OAuth-Client-Attestation")
        }

        func proofClaims(_ sent: PasskeyStubURLProtocol.Sent?) -> [String: Any]? {
            guard let parts = sent?.request.value(forHTTPHeaderField: "DPoP")?.components(separatedBy: "."),
                  parts.count == 3, let payload = Base64URL.decode(parts[1]) else {
                return nil
            }
            return (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any]
        }

        func sha256(_ data: Data) -> Data {
            return Data(SHA256.hash(data: data))
        }

        /// The client data of an assertion, decoded from the exact bytes that were sent
        func clientData(_ field: String?) -> (bytes: Data, json: [String: String])? {
            guard let bytes = field.flatMap(Base64URL.decode),
                  let json = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: String] else {
                return nil
            }
            return (bytes, json)
        }

        func attestation(_ number: Int, expiresIn: Int = 3600) -> String {
            return #"{"client_attestation":"ca-\#(number)","expires_in":\#(expiresIn),"key_handle":"handle-1","assertion_challenge":"ac-\#(number)"}"#
        }

        func refusal(_ error: String, _ reason: String, extra: String = "") -> String {
            return #"{"error":"\#(error)","kinde_reason":"\#(reason)"\#(extra)}"#
        }

        func keptState(refreshIn: TimeInterval = 3000) -> AppAttestationState {
            return AppAttestationState(clientId: "test-client-id", keyId: "key-0", keyHandle: "handle-0",
                                       clientAttestation: "ca-0", refreshAt: Date().addingTimeInterval(refreshIn),
                                       assertionChallenge: "ac-0",
                                       assertionChallengeExpiresAt: Date().addingTimeInterval(refreshIn + 660))
        }

        func makeManager(hasBoundSession: Bool = false, now: @escaping () -> Date = Date.init) -> AppAttestationManager {
            return AppAttestationManager(baseUrl: URL(string: issuer)!,
                                         clientId: "test-client-id",
                                         provider: appAttest,
                                         store: store,
                                         dpop: { DPoPContext(keyProvider: keyProvider, nonces: nonces) },
                                         session: { session },
                                         hasBoundSession: { hasBoundSession },
                                         log: { _ in },
                                         now: now)
        }

        func makeAuth(repository: AuthStateRepository = InMemoryAuthStateRepository()) -> Auth {
            let config = Config(issuer: issuer,
                                clientId: "test-client-id",
                                redirectUri: "testapp://kinde_callback",
                                postLogoutRedirectUri: "testapp://kinde_logoutcallback",
                                scope: "offline openid",
                                audience: nil,
                                useAppAttestation: true)
            let auth = Auth(config: config, authStateRepository: repository, logger: DefaultLogger())
            auth.dpopKeyProvider = keyProvider
            auth.dpopNonceStore = nonces
            auth.dpopURLSession = session
            auth.appAttestProvider = appAttest
            auth.appAttestationStore = store
            return auth
        }

        func idToken(nonce: String) -> String {
            func part(_ json: [String: Any]) -> String {
                return Base64URL.encode(try! JSONSerialization.data(withJSONObject: json))
            }
            let now = Int(Date().timeIntervalSince1970)
            return [
                part(["alg": "RS256", "typ": "JWT"]),
                part(["iss": issuer, "aud": "test-client-id", "sub": "kp_1", "iat": now, "exp": now + 3600, "nonce": nonce]),
                "signature"
            ].joined(separator: ".")
        }

        func signedInState(tokenType: String, expiresIn: Int, email: String? = nil) -> OIDAuthState {
            let configuration = OIDServiceConfiguration(authorizationEndpoint: URL(string: "\(issuer)/oauth2/auth")!,
                                                        tokenEndpoint: URL(string: "\(issuer)/oauth2/token")!,
                                                        issuer: URL(string: issuer)!)
            let request = OIDAuthorizationRequest(configuration: configuration,
                                                  clientId: "test-client-id",
                                                  scopes: ["offline", "openid"],
                                                  redirectURL: URL(string: "testapp://kinde_callback")!,
                                                  responseType: OIDResponseTypeCode,
                                                  additionalParameters: nil)
            let response = OIDAuthorizationResponse(request: request, parameters: ["code": "code-1" as NSString])
            var parameters: [String: NSObject & NSCopying] = [
                "access_token": "access-1" as NSString,
                "token_type": tokenType as NSString,
                "expires_in": NSNumber(value: expiresIn),
                "refresh_token": "refresh-1" as NSString
            ]
            if let email = email {
                let claims = Base64URL.encode(try! JSONSerialization.data(withJSONObject: ["email": email]))
                parameters["id_token"] = "e30.\(claims).signature" as NSString
            }
            let tokenResponse = OIDTokenResponse(request: response.tokenExchangeRequest()!, parameters: parameters)
            return OIDAuthState(authorizationResponse: response, tokenResponse: tokenResponse)
        }

        func thrownError(_ body: () async throws -> Void) async -> Error? {
            do {
                try await body()
                return nil
            } catch {
                return error
            }
        }

        beforeEach {
            keyProvider = RotatingDPoPKeyProvider()
            appAttest = FakeAppAttest()
            let defaults = UserDefaults(suiteName: "com.kinde.KindeSDKTests.appAttestationSpec")!
            defaults.removePersistentDomain(forName: "com.kinde.KindeSDKTests.appAttestationSpec")
            nonces = DPoPNonceStore(defaults: defaults)
            store = AppAttestationStore(defaults: defaults)
            session = PasskeyStubURLProtocol.session()
            OIDURLSessionProvider.setSession(session)
        }

        afterEach {
            OIDURLSessionProvider.setSession(URLSession.shared)
        }

        describe("attesting a key") {
            it("attests a new key over the challenge and the DPoP key's thumbprint, and registers it with a proof") {
                nonces.set("stale", for: .auth)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/challenge") ? (200, keyChallenge) : (201, attestation(1))
                }

                try await makeManager().prepare()

                // A new App Attest key gets a new DPoP key, with no nonce yet
                expect(keyProvider.resets).to(equal(1))
                let thumbprint = try keyProvider.key().thumbprint
                expect(appAttest.attested.map { $0.keyId }).to(equal(["key-1"]))
                expect(appAttest.attested.first?.clientDataHash).to(equal(sha256(Data("kc-1.\(thumbprint)".utf8))))

                let challenge = sent(to: "/oauth2/app_attestation/challenge").first
                expect(challenge?.form).to(equal(["client_id": "test-client-id"]))
                let keys = sent(to: "/oauth2/app_attestation/keys").first
                expect(keys?.form).to(equal([
                    "client_id": "test-client-id",
                    "platform": "ios",
                    "key_challenge": "kc-1",
                    "key_id": "key-1",
                    "attestation_object": Data("attestation-of-key-1".utf8).base64EncodedString()
                ]))
                expect(proofClaims(keys)?["htu"] as? String).to(equal("\(issuer)/oauth2/app_attestation/keys"))
                expect(proofClaims(keys)?["nonce"]).to(beNil())
                expect(attestationHeader(keys)).to(beNil())

                let state = store.state
                expect(state?.clientId).to(equal("test-client-id"))
                expect(state?.keyId).to(equal("key-1"))
                expect(state?.keyHandle).to(equal("handle-1"))
                expect(state?.clientAttestation).to(equal("ca-1"))
                expect(state?.assertionChallenge).to(equal("ac-1"))
                // Fresh one due 5 minutes before the hour is up
                expect(state?.refreshAt?.timeIntervalSinceNow).to(beCloseTo(3300, within: 10))
            }

            it("does nothing where App Attest isn't available, or when the install has a key") {
                PasskeyStubURLProtocol.reset { _ in (500, "{}") }

                appAttest.isSupported = false
                try await makeManager().prepare()
                appAttest.isSupported = true
                store.state = keptState()
                try await makeManager().prepare()

                expect(PasskeyStubURLProtocol.sent).to(beEmpty())
                expect(appAttest.keys).to(beEmpty())
                expect(keyProvider.resets).to(equal(0))
            }

            it("keeps the DPoP key when a signed-in user's tokens are bound to it") {
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/challenge") ? (200, keyChallenge) : (201, attestation(1))
                }

                try await makeManager(hasBoundSession: true).prepare()

                expect(keyProvider.resets).to(equal(0))
                expect(store.state?.keyId).to(equal("key-1"))
            }

            it("attests another key for a state kept for another application") {
                var other = keptState()
                other.clientId = "other-client"
                store.state = other
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/challenge") ? (200, keyChallenge) : (201, attestation(1))
                }

                try await makeManager().prepare()

                expect(store.state?.clientId).to(equal("test-client-id"))
                expect(store.state?.keyId).to(equal("key-1"))
            }

            it("makes a new key with the new challenge when the challenge is refused") {
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/challenge") { return (200, keyChallenge) }
                    return sent.form["key_challenge"] == "kc-1"
                        ? (400, refusal("invalid_attestation_challenge", "key_challenge_invalid", extra: #","key_challenge":"kc-2""#))
                        : (201, attestation(1))
                }

                try await makeManager().prepare()

                let thumbprint = try keyProvider.key().thumbprint
                expect(appAttest.attested.map { $0.keyId }).to(equal(["key-1", "key-2"]))
                expect(appAttest.attested.last?.clientDataHash).to(equal(sha256(Data("kc-2.\(thumbprint)".utf8))))
                expect(sent(to: "/keys").map { $0.form["key_id"] }).to(equal(["key-1", "key-2"]))
                expect(store.state?.keyId).to(equal("key-2"))
            }

            it("sends the same key and challenge again after Kinde couldn't register it") {
                var keysCalls = 0
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/challenge") { return (200, keyChallenge) }
                    keysCalls += 1
                    return keysCalls == 1 ? (500, #"{"error":"server_error"}"#) : (201, attestation(1))
                }
                let manager = makeManager()

                let error = await thrownError { try await manager.prepare() }
                expect(error as? AppAttestationError)
                    .to(equal(.server(error: "server_error", reason: nil, description: nil, statusCode: 500)))
                expect(store.state).to(beNil())

                try await manager.prepare()

                expect(appAttest.keys).to(equal(["key-1"]))
                expect(appAttest.attested.count).to(equal(1))
                expect(keyProvider.resets).to(equal(1))
                expect(sent(to: "/challenge").count).to(equal(1))
                expect(sent(to: "/keys").map { $0.form["key_id"] }).to(equal(["key-1", "key-1"]))
                expect(sent(to: "/keys").map { $0.form["key_challenge"] }).to(equal(["kc-1", "kc-1"]))
                expect(store.state?.keyId).to(equal("key-1"))
                expect(store.pendingKey).to(beNil())
            }

            it("waits for Retry-After before asking Kinde again") {
                PasskeyStubURLProtocol.reset { _ in (429, "{}") }
                PasskeyStubURLProtocol.responseHeaders = { _ in ["Retry-After": "120"] }
                var clock = Date()
                let manager = makeManager(now: { clock })

                _ = await thrownError { try await manager.prepare() }
                // Longer than the wait used when Kinde names none
                clock = clock.addingTimeInterval(61)
                let early = await thrownError { try await manager.prepare() }

                expect(early).toNot(beNil())
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))

                clock = clock.addingTimeInterval(60)
                _ = await thrownError { try await manager.prepare() }

                expect(PasskeyStubURLProtocol.sent.count).to(equal(2))
            }

            it("reads a Retry-After given as seconds or as a date") {
                let now = Date(timeIntervalSince1970: 1_445_412_480) // Wed, 21 Oct 2015 07:28:00 GMT
                expect(AppAttestationManager.retryAfter("120", now: now)).to(equal(120))
                expect(AppAttestationManager.retryAfter("Wed, 21 Oct 2015 07:31:00 GMT", now: now)).to(equal(180))
                expect(AppAttestationManager.retryAfter("Wed, 21 Oct 2015 07:00:00 GMT", now: now)).to(equal(0))
                expect(AppAttestationManager.retryAfter("soon", now: now)).to(beNil())
                expect(AppAttestationManager.retryAfter("-5", now: now)).to(beNil())
                expect(AppAttestationManager.retryAfter(nil, now: now)).to(beNil())
            }

            it("keeps the handle of a key that is already registered") {
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/challenge")
                        ? (200, keyChallenge)
                        : (400, refusal("invalid_attestation_evidence", "key_already_registered", extra: #","key_handle":"handle-9""#))
                }

                try await makeManager().prepare()

                expect(store.state?.keyHandle).to(equal("handle-9"))
                expect(store.state?.clientAttestation).to(beNil())
            }

            it("throws Kinde's error and reason when the attestation is refused, and keeps nothing") {
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/challenge")
                        ? (200, keyChallenge)
                        : (400, refusal("invalid_attestation_evidence", "evidence_rejected"))
                }

                let error = await thrownError { try await makeManager().prepare() }

                expect(error as? AppAttestationError).to(equal(.server(error: "invalid_attestation_evidence",
                                                                       reason: "evidence_rejected",
                                                                       description: nil,
                                                                       statusCode: 400)))
                expect(store.state).to(beNil())
                expect(sent(to: "/keys").count).to(equal(1))
            }
        }

        describe("the client attestation") {
            it("is the kept one while it is fresh, and nil without a key") {
                PasskeyStubURLProtocol.reset { _ in (500, "{}") }
                let manager = makeManager()

                let none = await manager.clientAttestation()
                store.state = keptState()
                let kept = await manager.clientAttestation()

                expect(none).to(beNil())
                expect(kept).to(equal("ca-0"))
                expect(PasskeyStubURLProtocol.sent).to(beEmpty())
            }

            it("is replaced shortly before it expires, with an assertion over the kept challenge") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { _ in (200, attestation(1)) }

                let fresh = await makeManager().clientAttestation()

                expect(fresh).to(equal("ca-1"))
                let token = sent(to: "/oauth2/app_attestation/token").first
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
                expect(token?.form["client_id"]).to(equal("test-client-id"))
                expect(token?.form["key_handle"]).to(equal("handle-0"))
                expect(token?.form["app_attest_assertion"]).to(equal(Data("assertion-1".utf8).base64EncodedString()))
                expect(proofClaims(token)?["htu"] as? String).to(equal("\(issuer)/oauth2/app_attestation/token"))
                expect(attestationHeader(token)).to(beNil())

                let data = clientData(token?.form["app_attest_client_data"])
                expect(data?.json).to(equal(["challenge": "ac-0", "client_id": "test-client-id",
                                             "jkt": try keyProvider.key().thumbprint]))
                expect(appAttest.asserted.first?.keyId).to(equal("key-0"))
                expect(appAttest.asserted.first?.clientDataHash).to(equal(data.map { sha256($0.bytes) }))

                expect(store.state?.clientAttestation).to(equal("ca-1"))
                expect(store.state?.keyHandle).to(equal("handle-1"))
                expect(store.state?.assertionChallenge).to(equal("ac-1"))
            }

            it("asks for a challenge by sending no assertion when the kept one has expired, then asserts over it") {
                var state = keptState(refreshIn: -1)
                state.assertionChallengeExpiresAt = Date().addingTimeInterval(-1)
                store.state = state
                PasskeyStubURLProtocol.reset { sent in
                    sent.form["app_attest_assertion"] == nil
                        ? (400, refusal("invalid_attestation_challenge", "assertion_required", extra: #","assertion_challenge":"ac-new""#))
                        : (200, attestation(1))
                }

                let fresh = await makeManager().clientAttestation()

                expect(fresh).to(equal("ca-1"))
                let tokens = sent(to: "/token")
                expect(tokens.count).to(equal(2))
                expect(clientData(tokens.last?.form["app_attest_client_data"])?.json["challenge"]).to(equal("ac-new"))
                expect(appAttest.asserted.count).to(equal(1))
            }

            it("never signs the same challenge twice") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { _ in (500, #"{"error":"server_error"}"#) }
                let manager = makeManager()

                _ = await manager.clientAttestation()
                _ = await manager.clientAttestation()

                expect(appAttest.asserted.count).to(equal(1))
                expect(sent(to: "/token").map { $0.form["app_attest_assertion"] != nil }).to(equal([true, false]))
            }

            it("forgets the key when Kinde can't use it any more") {
                for reason in ["key_unusable", "app_changed", "key_bound_to_other_user"] {
                    store.state = keptState(refreshIn: -1)
                    PasskeyStubURLProtocol.reset { _ in (400, refusal("invalid_attestation_evidence", reason)) }

                    let fresh = await makeManager().clientAttestation()

                    expect(fresh).to(beNil())
                    expect(store.state).to(beNil())
                    expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
                }
            }

            it("gets the handle back from /keys when the kept one is refused, and keeps the key") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/keys") {
                        return (400, refusal("invalid_attestation_evidence", "key_already_registered", extra: #","key_handle":"handle-1""#))
                    }
                    return sent.form["key_handle"] == "handle-0"
                        ? (400, refusal("invalid_attestation_evidence", "key_handle_invalid"))
                        : (200, attestation(1))
                }

                let fresh = await makeManager().clientAttestation()

                expect(fresh).to(equal("ca-1"))
                expect(sent(to: "/keys").first?.form)
                    .to(equal(["client_id": "test-client-id", "platform": "ios", "key_id": "key-0"]))
                expect(sent(to: "/token").map { $0.form["key_handle"] }).to(equal(["handle-0", "handle-1"]))
                expect(store.state?.keyId).to(equal("key-0"))
                expect(appAttest.keys).to(beEmpty())
            }

            it("forgets the key when /keys gives no handle back") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/keys")
                        ? (400, refusal("invalid_attestation_evidence", "evidence_rejected"))
                        : (400, refusal("invalid_attestation_evidence", "key_handle_invalid"))
                }

                let fresh = await makeManager().clientAttestation()

                expect(fresh).to(beNil())
                expect(store.state).to(beNil())
            }

            it("keeps the key when Kinde can't say for now whether it is registered") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/keys")
                        ? (503, "")
                        : (400, refusal("invalid_attestation_evidence", "key_handle_invalid"))
                }

                let kept = await makeManager().clientAttestation()

                expect(kept).to(equal("ca-0"))
                expect(store.state?.keyId).to(equal("key-0"))
                expect(store.state?.keyHandle).to(equal("handle-0"))
            }

            it("keeps the key and the kept attestation when Kinde is over its limit") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { _ in (429, "{}") }

                let manager = makeManager()
                let kept = await manager.clientAttestation()
                let again = await manager.clientAttestation()

                expect(kept).to(equal("ca-0"))
                expect(again).to(equal("ca-0"))
                expect(store.state?.keyHandle).to(equal("handle-0"))
                // Kinde isn't asked again before its Retry-After has passed
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }
        }

        describe("requests of an attested install") {
            let url = URL(string: "\(issuer)/oauth2/token")!
            var request: URLRequest {
                var request = URLRequest(url: url)
                request.httpMethod = "POST"
                return request
            }
            func context() -> DPoPContext {
                return DPoPContext(keyProvider: keyProvider, nonces: nonces, attestation: makeManager())
            }

            it("carry the client attestation with the proof") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in (200, "{}") }

                _ = try await context().send(request, using: session, audience: .auth,
                                             isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                let sent = PasskeyStubURLProtocol.sent.first
                expect(attestationHeader(sent)).to(equal("ca-0"))
                expect(sent?.request.value(forHTTPHeaderField: "DPoP")).toNot(beNil())
                expect(sent?.request.value(forHTTPHeaderField: "OAuth-Client-Attestation-PoP")).to(beNil())
            }

            it("are retried once with a fresh client attestation when the kept one has expired") {
                for refused in [#"{"error":"use_fresh_attestation"}"#, refusal("invalid_client_attestation", "jwt_rejected")] {
                    store.state = keptState()
                    PasskeyStubURLProtocol.reset { sent in
                        if path(sent).hasSuffix("/app_attestation/token") { return (200, attestation(1)) }
                        return (400, refused)
                    }

                    let (_, response) = try await context().send(request, using: session, audience: .auth,
                                                                 isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                    expect(response.statusCode).to(equal(400))
                    expect(sent(to: "/oauth2/token").map { attestationHeader($0) }).to(equal(["ca-0", "ca-1"]))
                    expect(sent(to: "/app_attestation/token").count).to(equal(1))
                }
            }

            it("are not sent twice when their body can't be") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in (400, #"{"error":"use_fresh_attestation"}"#) }

                _ = try await context().send(request, using: session, audience: .auth, canResend: false,
                                             isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("forget the key when Kinde says it can't be used any more") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in (400, refusal("invalid_client_attestation", "app_changed")) }

                _ = try await context().send(request, using: session, audience: .auth,
                                             isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(store.state).to(beNil())
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("keep a newer key when the refusal is for the one it replaced") {
                store.state = keptState()
                var newer = keptState()
                newer.keyId = "key-9"
                PasskeyStubURLProtocol.reset { _ in
                    // Another request's refusal has led to a new key before this answer arrives
                    store.state = newer
                    return (400, refusal("invalid_client_attestation", "app_changed"))
                }

                _ = try await context().send(request, using: session, audience: .auth,
                                             isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(store.state?.keyId).to(equal("key-9"))
            }

            it("keep the key over a refusal that isn't about the key") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in (400, refusal("invalid_client_attestation", "passkey_origin_mismatch")) }

                _ = try await context().send(request, using: session, audience: .auth,
                                             isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(store.state?.keyId).to(equal("key-0"))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("read the Account API's reason from the WWW-Authenticate header") {
                let body = Data(#"{"errors":[{"code":"ATTESTATION_INVALID","message":"refused"}]}"#.utf8)
                func response(_ status: Int, _ header: String?) -> HTTPURLResponse {
                    return HTTPURLResponse(url: url, statusCode: status, httpVersion: nil,
                                           headerFields: header.map { ["WWW-Authenticate": $0] })!
                }

                let expired = response(401, #"DPoP error="use_fresh_attestation", error_description="expired""#)
                let unusable = response(401, #"DPoP error="invalid_client_attestation", kinde_reason="key_unusable""#)
                let mismatch = response(401, #"DPoP error="invalid_client_attestation", kinde_reason="passkey_origin_mismatch""#)

                expect(AppAttestationRefusal.of(body, expired)).to(equal(.useFresh))
                expect(AppAttestationRefusal.of(body, unusable)).to(equal(.keyUnusable))
                expect(AppAttestationRefusal.of(body, mismatch)).to(beNil())
                expect(AppAttestationRefusal.details(body, mismatch)?.reason).to(equal("passkey_origin_mismatch"))
                // The token's install attested, but its attestation no longer holds
                expect(AppAttestationRefusal.of(body, response(403, nil))).to(equal(.keyUnusable))
                expect(AppAttestationRefusal.of(Data(#"{"errors":[{"code":"TOKEN_ERROR"}]}"#.utf8), response(401, nil))).to(beNil())
            }
        }

        describe("signing in from an attested app") {
            var authorizer: FakePasskeyAuthorizer!
            var service: NativePasskeyService!

            /// Answers a whole sign-in. `finish` answers the finish request, by how many came before it.
            /// `exchangeRefusal` refuses the code exchange, by how many came before it.
            func answerSignIn(exchangeRefusal: @escaping (Int) -> (Int, String)? = { _ in nil },
                              finish: @escaping (Int) -> (Int, String) = { _ in (200, #"{"authorization_code":"code-1"}"#) }) {
                var idNonce = ""
                var finishes = 0
                var exchanges = 0
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/.well-known/openid-configuration") { return (200, discovery) }
                    if path(sent).hasSuffix("/app_attestation/challenge") { return (200, keyChallenge) }
                    if path(sent).hasSuffix("/app_attestation/keys") {
                        return (201, attestation(PasskeyStubURLProtocol.sent.filter { path($0).hasSuffix("/keys") }.count))
                    }
                    if path(sent).hasSuffix("/oauth2/token") {
                        exchanges += 1
                        if let refusal = exchangeRefusal(exchanges - 1) {
                            return refusal
                        }
                        return (200, #"{"access_token":"access-1","token_type":"DPoP","expires_in":3600,"refresh_token":"refresh-1","id_token":"\#(idToken(nonce: idNonce))"}"#)
                    }
                    if sent.form["auth_session"] != nil {
                        finishes += 1
                        return finish(finishes - 1)
                    }
                    idNonce = sent.form["nonce"] ?? ""
                    return (403, challengeResponse)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0)"] }
            }

            beforeEach {
                authorizer = FakePasskeyAuthorizer()
                service = NativePasskeyService(baseUrl: URL(string: issuer)!, clientId: "test-client-id",
                                               session: session, authorizer: authorizer)
            }

            it("attests first, then sends the client attestation on every request and an assertion on the finish") {
                answerSignIn()
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                let all = PasskeyStubURLProtocol.sent
                let keysIndex = all.firstIndex { path($0).hasSuffix("/app_attestation/keys") } ?? -1
                let startIndex = all.firstIndex { path($0).hasSuffix("/authorize_challenge") } ?? -1
                expect(keysIndex).to(beGreaterThan(-1))
                expect(keysIndex).to(beLessThan(startIndex))

                let challenges = sent(to: "/oauth2/authorize_challenge")
                let token = sent(to: "/oauth2/token").first
                expect(challenges.count).to(equal(2))
                expect((challenges + [token].compactMap { $0 }).map { attestationHeader($0) })
                    .to(equal(["ca-1", "ca-1", "ca-1"]))
                expect(challenges.allSatisfy { $0.request.value(forHTTPHeaderField: "DPoP") != nil }).to(beTrue())

                // The assertion signs the nonce of the start's answer
                let finish = challenges[1]
                let data = clientData(finish.form["app_attest_client_data"])
                expect(challenges[0].form["app_attest_assertion"]).to(beNil())
                expect(finish.form["app_attest_assertion"]).to(equal(Data("assertion-1".utf8).base64EncodedString()))
                expect(data?.json).to(equal(["challenge": "nonce-\(startIndex)", "client_id": "test-client-id",
                                             "jkt": try keyProvider.key().thumbprint]))
                expect(appAttest.asserted.first?.clientDataHash).to(equal(data.map { sha256($0.bytes) }))
                expect(appAttest.asserted.first?.keyId).to(equal("key-1"))

                expect(auth.isAuthenticated()).to(beTrue())
                expect(auth.getTokenResponse()?.tokenType).to(equal("DPoP"))
            }

            it("attests a new key and signs in once more when the key belongs to another user") {
                store.state = keptState()
                answerSignIn { earlier in
                    earlier == 0
                        ? (400, refusal("invalid_client_attestation", "key_bound_to_other_user"))
                        : (200, #"{"authorization_code":"code-1"}"#)
                }
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                let challenges = sent(to: "/oauth2/authorize_challenge")
                expect(challenges.map { attestationHeader($0) }).to(equal(["ca-0", "ca-0", "ca-1", "ca-1"]))
                expect(appAttest.keys).to(equal(["key-1"]))
                expect(keyProvider.resets).to(equal(1))
                expect(authorizer.assertionOptions.count).to(equal(2))
                expect(store.state?.keyId).to(equal("key-1"))
                expect(auth.isAuthenticated()).to(beTrue())
            }

            it("attests a new key and signs in once more when the code exchange is refused over the key") {
                store.state = keptState()
                answerSignIn(exchangeRefusal: { earlier in
                    earlier == 0 ? (400, refusal("invalid_client_attestation", "key_unusable")) : nil
                })
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                expect(sent(to: "/oauth2/token").map { attestationHeader($0) }).to(equal(["ca-0", "ca-1"]))
                expect(appAttest.keys).to(equal(["key-1"]))
                expect(authorizer.assertionOptions.count).to(equal(2))
                expect(store.state?.keyId).to(equal("key-1"))
                expect(auth.isAuthenticated()).to(beTrue())
            }

            it("throws Kinde's reason when the code exchange is refused over the attestation") {
                store.state = keptState()
                answerSignIn(exchangeRefusal: { _ in (400, refusal("invalid_client_attestation", "request_malformed")) })
                let auth = makeAuth()

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                expect(error as? AppAttestationError).to(equal(.server(error: "invalid_client_attestation",
                                                                       reason: "request_malformed",
                                                                       description: nil,
                                                                       statusCode: 400)))
                expect(authorizer.assertionOptions.count).to(equal(1))
            }

            it("finishes the sign-in without an assertion when one can't be made") {
                store.state = keptState()
                appAttest.assertionError = NSError(domain: "test", code: 1)
                answerSignIn()
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                let challenges = sent(to: "/oauth2/authorize_challenge")
                expect(challenges.count).to(equal(2))
                expect(challenges[1].form["app_attest_assertion"]).to(beNil())
                expect(challenges[1].form["app_attest_client_data"]).to(beNil())
                expect(attestationHeader(challenges[1])).to(equal("ca-0"))
                expect(auth.isAuthenticated()).to(beTrue())
            }

            it("gives up after one more sign-in") {
                store.state = keptState()
                answerSignIn { _ in (400, refusal("invalid_client_attestation", "key_bound_to_other_user")) }
                let auth = makeAuth()

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                expect((error as? AppAttestationError)?.needsNewKey).to(beTrue())
                expect(authorizer.assertionOptions.count).to(equal(2))
                expect(auth.isAuthenticated()).to(beFalse())
            }

            it("throws Kinde's reason when the application requires attestation and the app couldn't attest") {
                appAttest.isSupported = false
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/.well-known/openid-configuration")
                        ? (200, discovery)
                        : (400, refusal("invalid_client_attestation", "attestation_required"))
                }
                let auth = makeAuth()

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                expect(error as? AppAttestationError).to(equal(.server(error: "invalid_client_attestation",
                                                                       reason: "attestation_required",
                                                                       description: nil,
                                                                       statusCode: 400)))
                expect(sent(to: "/authorize_challenge").count).to(equal(1))
            }

            it("signs in with bound tokens and no client attestation where App Attest isn't available") {
                appAttest.isSupported = false
                answerSignIn()
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                let requests = sent(to: "/oauth2/authorize_challenge") + sent(to: "/oauth2/token")
                expect(requests.count).to(equal(3))
                expect(requests.compactMap { attestationHeader($0) }).to(beEmpty())
                expect(requests.allSatisfy { $0.request.value(forHTTPHeaderField: "DPoP") != nil }).to(beTrue())
                expect(requests.compactMap { $0.form["app_attest_assertion"] }).to(beEmpty())
                expect(sent(to: "/app_attestation/challenge")).to(beEmpty())
                expect(auth.isAuthenticated()).to(beTrue())
            }

            it("signs in without a client attestation when attesting fails") {
                var idNonce = ""
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/.well-known/openid-configuration") { return (200, discovery) }
                    if path(sent).hasSuffix("/app_attestation/challenge") { return (429, "{}") }
                    if path(sent).hasSuffix("/oauth2/token") {
                        return (200, #"{"access_token":"access-1","token_type":"DPoP","expires_in":3600,"id_token":"\#(idToken(nonce: idNonce))"}"#)
                    }
                    if sent.form["auth_session"] != nil { return (200, #"{"authorization_code":"code-1"}"#) }
                    idNonce = sent.form["nonce"] ?? ""
                    return (403, challengeResponse)
                }
                let auth = makeAuth()

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                expect(sent(to: "/oauth2/authorize_challenge").compactMap { attestationHeader($0) }).to(beEmpty())
                expect(auth.isAuthenticated()).to(beTrue())
            }
        }

        describe("refreshing the tokens of an attested install") {
            it("sends the client attestation with the refresh") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in
                    (200, #"{"access_token":"access-2","token_type":"DPoP","expires_in":3600,"refresh_token":"refresh-2"}"#)
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 1)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                let token = try await auth.getToken(desiredToken: .accessToken)

                expect(token).to(equal("access-2"))
                let refresh = sent(to: "/oauth2/token").first
                expect(refresh?.form["grant_type"]).to(equal("refresh_token"))
                expect(attestationHeader(refresh)).to(equal("ca-0"))
            }

            it("gets a fresh client attestation first when the kept one has expired") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/app_attestation/token")
                        ? (200, attestation(1))
                        : (200, #"{"access_token":"access-2","token_type":"DPoP","expires_in":3600}"#)
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 1)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                _ = try await auth.getToken(desiredToken: .accessToken)

                expect(PasskeyStubURLProtocol.sent.map { path($0) })
                    .to(equal(["/oauth2/app_attestation/token", "/oauth2/token"]))
                expect(attestationHeader(PasskeyStubURLProtocol.sent.last)).to(equal("ca-1"))
            }

            it("ends the session and forgets the key when the install no longer holds") {
                for (error, reason) in [("invalid_grant", "key_unusable"), ("invalid_client_attestation", "app_changed")] {
                    store.state = keptState()
                    PasskeyStubURLProtocol.reset { _ in (400, refusal(error, reason)) }
                    let state = signedInState(tokenType: "DPoP", expiresIn: 1)
                    let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                    let thrown = await thrownError { _ = try await auth.performWithFreshTokens() }

                    expect((thrown as NSError?)?.domain).to(equal(OIDOAuthTokenErrorDomain))
                    expect(state.isAuthorized).to(beFalse())
                    expect(store.state).to(beNil())
                }
            }

            it("ends a session that needs an attestation the install no longer has") {
                PasskeyStubURLProtocol.reset { _ in (400, refusal("invalid_client_attestation", "attestation_required")) }
                let state = signedInState(tokenType: "DPoP", expiresIn: 1)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                let thrown = await thrownError { _ = try await auth.performWithFreshTokens() }

                expect(thrown).toNot(beNil())
                expect(state.isAuthorized).to(beFalse())
            }

            it("keeps the session when Kinde is asked too often for a fresh client attestation") {
                store.state = keptState(refreshIn: -1)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/app_attestation/token") ? (429, "{}") : (400, #"{"error":"use_fresh_attestation"}"#)
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 1)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                let thrown = await thrownError { _ = try await auth.performWithFreshTokens() }

                expect(thrown).toNot(beNil())
                expect(state.isAuthorized).to(beTrue())
                expect(state.refreshToken).to(equal("refresh-1"))
                expect(store.state?.keyId).to(equal("key-0"))
            }
        }

        describe("the session kept after a sign-in") {
            it("is replaced when the same user signs in again with bound tokens") {
                let bearer = signedInState(tokenType: "Bearer", expiresIn: 3600, email: "jo@example.com")
                let bound = signedInState(tokenType: "DPoP", expiresIn: 3600, email: "jo@example.com")
                let repository = InMemoryAuthStateRepository(state: bearer)
                let auth = makeAuth(repository: repository)

                auth.authorizationFlowCallback(then: { _ in })(bound, nil)

                expect(repository.state).to(beIdenticalTo(bound))
            }

            it("is kept when the same user signs in again with tokens bound the same way") {
                let first = signedInState(tokenType: "DPoP", expiresIn: 3600, email: "jo@example.com")
                let second = signedInState(tokenType: "DPoP", expiresIn: 3600, email: "jo@example.com")
                let repository = InMemoryAuthStateRepository(state: first)
                let auth = makeAuth(repository: repository)

                auth.authorizationFlowCallback(then: { _ in })(second, nil)

                expect(repository.state).to(beIdenticalTo(first))
            }

            it("isn't overwritten by a change or an error of a session it replaced") {
                let replaced = signedInState(tokenType: "DPoP", expiresIn: 3600)
                let current = signedInState(tokenType: "DPoP", expiresIn: 3600)
                let repository = InMemoryAuthStateRepository(state: current)

                repository.didChange(replaced)
                repository.authState(replaced, didEncounterAuthorizationError: NSError(domain: "test", code: 1))

                expect(repository.state).to(beIdenticalTo(current))
            }
        }

        describe("registering a passkey from an attested app") {
            var service: NativePasskeyService!

            beforeEach {
                service = NativePasskeyService(baseUrl: URL(string: issuer)!, clientId: "test-client-id",
                                               session: session, authorizer: FakePasskeyAuthorizer())
            }

            it("sends the client attestation on both calls and an assertion over the passkey's challenge on verify") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/verify") ? (201, registered) : (200, optionsResponse)
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 3600)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                let passkey = try await auth.registerPasskey(service: service)

                expect(passkey.id).to(equal("pk_1"))
                let calls = PasskeyStubURLProtocol.sent
                expect(calls.map { path($0) }).to(equal(["/account_api/v1/passkeys/registration/options",
                                                         "/account_api/v1/passkeys/registration/verify"]))
                expect(calls.map { attestationHeader($0) }).to(equal(["ca-0", "ca-0"]))
                expect(calls.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["DPoP access-1", "DPoP access-1"]))

                let verify = calls[1].json
                let data = clientData(verify["app_attest_client_data"] as? String)
                expect(calls[0].json["app_attest_assertion"]).to(beNil())
                expect(verify["app_attest_assertion"] as? String).to(equal(Data("assertion-1".utf8).base64EncodedString()))
                expect(data?.json).to(equal(["challenge": "Y2hhbGxlbmdl", "client_id": "test-client-id",
                                             "jkt": try keyProvider.key().thumbprint]))
                expect(appAttest.asserted.first?.clientDataHash).to(equal(data.map { sha256($0.bytes) }))
                expect(verify["registration_session"] as? String).to(equal("reg-1"))
                // The session's tokens are bound to the DPoP key, so attesting keeps it
                expect(keyProvider.resets).to(equal(0))
            }

            it("attests with the session's DPoP key when the install has no key yet") {
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/app_attestation/challenge") { return (200, keyChallenge) }
                    if path(sent).hasSuffix("/app_attestation/keys") { return (201, attestation(1)) }
                    return path(sent).hasSuffix("/verify") ? (201, registered) : (200, optionsResponse)
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 3600)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                _ = try await auth.registerPasskey(service: service)

                expect(keyProvider.resets).to(equal(0))
                expect(sent(to: "/options").map { attestationHeader($0) }).to(equal(["ca-1"]))
                expect(sent(to: "/verify").map { attestationHeader($0) }).to(equal(["ca-1"]))
            }

            it("throws Kinde's reason from the WWW-Authenticate header, and forgets a key that can't be used") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { _ in (401, #"{"errors":[{"code":"ATTESTATION_INVALID","message":"refused"}]}"#) }
                PasskeyStubURLProtocol.responseHeaders = { _ in
                    ["WWW-Authenticate": #"DPoP error="invalid_client_attestation", kinde_reason="key_unusable""#]
                }
                let state = signedInState(tokenType: "DPoP", expiresIn: 3600)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                let error = await thrownError { _ = try await auth.registerPasskey(service: service) }

                expect(error as? AppAttestationError).to(equal(.server(error: "ATTESTATION_INVALID",
                                                                       reason: "key_unusable",
                                                                       description: "refused",
                                                                       statusCode: 401)))
                expect(store.state).to(beNil())
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("sends a bearer token as before, without a client attestation") {
                store.state = keptState()
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/verify") ? (201, registered) : (200, optionsResponse)
                }
                let state = signedInState(tokenType: "Bearer", expiresIn: 3600)
                let auth = makeAuth(repository: InMemoryAuthStateRepository(state: state))

                _ = try await auth.registerPasskey(service: service)

                let calls = PasskeyStubURLProtocol.sent
                expect(calls.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["Bearer access-1", "Bearer access-1"]))
                expect(calls.compactMap { attestationHeader($0) }).to(beEmpty())
                expect(calls[1].json["app_attest_assertion"]).to(beNil())
                expect(keyProvider.resets).to(equal(0))
            }
        }

        describe("configuration") {
            it("reads useAppAttestation from the configuration file, off by default, and binds tokens when on") {
                let base = #""issuer":"https://test.kinde.com","clientId":"c","redirectUri":"a://b","postLogoutRedirectUri":"a://c","scope":"openid""#

                let on = try JSONDecoder().decode(Config.self, from: Data("{\(base),\"useAppAttestation\":true}".utf8))
                let unset = try JSONDecoder().decode(Config.self, from: Data("{\(base)}".utf8))

                expect(on.useAppAttestation).to(equal(true))
                expect(on.bindsTokens).to(beTrue())
                expect(unset.useAppAttestation).to(beNil())
                expect(unset.bindsTokens).to(beFalse())
            }

            it("has no attestation without the setting") {
                let config = Config(issuer: issuer, clientId: "c", redirectUri: "a://b", postLogoutRedirectUri: "a://c",
                                    scope: "openid", audience: nil, useDPoP: true)
                let auth = Auth(config: config, authStateRepository: InMemoryAuthStateRepository(), logger: DefaultLogger())

                expect(auth.appAttestation).to(beNil())
                expect(auth.dpop.attestation).to(beNil())
            }
        }
    }
}
