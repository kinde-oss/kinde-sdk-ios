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

private struct FixedDPoPKeyProvider: DPoPKeyProviding {
    let privateKey = P256.Signing.PrivateKey()

    func key() throws -> DPoPKey {
        return DPoPKey(privateKey: privateKey)
    }

    func reset() throws {}
}

/// A decoded DPoP proof
private struct DecodedProof {
    let header: [String: Any]
    let claims: [String: Any]
    let signingInput: String
    let signature: Data

    init?(_ proof: String?) {
        guard let parts = proof?.components(separatedBy: "."), parts.count == 3,
              let header = Base64URL.decode(parts[0]).flatMap({ try? JSONSerialization.jsonObject(with: $0) }) as? [String: Any],
              let claims = Base64URL.decode(parts[1]).flatMap({ try? JSONSerialization.jsonObject(with: $0) }) as? [String: Any],
              let signature = Base64URL.decode(parts[2]) else {
            return nil
        }
        self.header = header
        self.claims = claims
        self.signingInput = parts[0] + "." + parts[1]
        self.signature = signature
    }

    init?(_ sent: PasskeyStubURLProtocol.Sent?) {
        self.init(sent?.request.value(forHTTPHeaderField: "DPoP"))
    }

    var nonce: String? { claims["nonce"] as? String }

    func isSigned(by publicKey: P256.Signing.PublicKey) -> Bool {
        guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
            return false
        }
        return publicKey.isValidSignature(signature, for: Data(signingInput.utf8))
    }
}

@available(iOS 16.0, *)
class DPoPSpec: AsyncSpec {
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
        let nonceRefusal = #"{"error":"use_dpop_nonce"}"#

        var keyProvider: FixedDPoPKeyProvider!
        var nonces: DPoPNonceStore!
        var session: URLSession!
        var context: DPoPContext!

        func path(_ sent: PasskeyStubURLProtocol.Sent) -> String {
            return sent.request.url?.path ?? ""
        }

        func sent(to suffix: String) -> [PasskeyStubURLProtocol.Sent] {
            return PasskeyStubURLProtocol.sent.filter { path($0).hasSuffix(suffix) }
        }

        func thrownError(_ body: () async throws -> Void) async -> Error? {
            do {
                try await body()
                return nil
            } catch {
                return error
            }
        }

        func idToken(nonce: String) -> String {
            func part(_ json: [String: Any]) -> String {
                return Base64URL.encode(try! JSONSerialization.data(withJSONObject: json))
            }
            let now = Int(Date().timeIntervalSince1970)
            return [
                part(["alg": "RS256", "typ": "JWT"]),
                part(["iss": issuer, "aud": "test-client-id", "sub": "kp_1", "email": "jo@example.com",
                      "iat": now, "exp": now + 3600, "nonce": nonce]),
                "signature"
            ].joined(separator: ".")
        }

        func tokenResponse(accessToken: String, idToken: String? = nil) -> String {
            let idTokenField = idToken.map { #","id_token":"\#($0)""# } ?? ""
            return #"{"access_token":"\#(accessToken)","token_type":"DPoP","expires_in":3600,"refresh_token":"refresh-2"\#(idTokenField)}"#
        }

        func makeAuth(useDPoP: Bool?, repository: AuthStateRepository = InMemoryAuthStateRepository()) -> Auth {
            let config = Config(issuer: issuer,
                                clientId: "test-client-id",
                                redirectUri: "testapp://kinde_callback",
                                postLogoutRedirectUri: "testapp://kinde_logoutcallback",
                                scope: "offline openid",
                                audience: nil,
                                useDPoP: useDPoP)
            let auth = Auth(config: config, authStateRepository: repository, logger: DefaultLogger())
            auth.dpopKeyProvider = keyProvider
            auth.dpopNonceStore = nonces
            auth.dpopURLSession = session
            return auth
        }

        func serviceConfiguration() -> OIDServiceConfiguration {
            return OIDServiceConfiguration(authorizationEndpoint: URL(string: "\(issuer)/oauth2/auth")!,
                                           tokenEndpoint: URL(string: "\(issuer)/oauth2/token")!,
                                           issuer: URL(string: issuer)!)
        }

        func authorizationResponse(nonce: String? = "id-nonce") -> OIDAuthorizationResponse {
            let request = OIDAuthorizationRequest(configuration: serviceConfiguration(),
                                                  clientId: "test-client-id",
                                                  clientSecret: nil,
                                                  scope: "offline openid",
                                                  redirectURL: URL(string: "testapp://kinde_callback")!,
                                                  responseType: OIDResponseTypeCode,
                                                  state: nil,
                                                  nonce: nonce,
                                                  codeVerifier: "verifier",
                                                  codeChallenge: "challenge",
                                                  codeChallengeMethod: OIDOAuthorizationRequestCodeChallengeMethodS256,
                                                  additionalParameters: nil)
            return OIDAuthorizationResponse(request: request, parameters: ["code": "code-1" as NSString])
        }

        /// A signed-in state whose access token is about to expire
        func expiringState(tokenType: String, refreshToken: String = "refresh-1") -> OIDAuthState {
            let response = authorizationResponse()
            let tokenResponse = OIDTokenResponse(request: response.tokenExchangeRequest()!, parameters: [
                "access_token": "access-1" as NSString,
                "token_type": tokenType as NSString,
                "expires_in": NSNumber(value: 1),
                "refresh_token": refreshToken as NSString
            ])
            return OIDAuthState(authorizationResponse: response, tokenResponse: tokenResponse)
        }

        beforeEach {
            keyProvider = FixedDPoPKeyProvider()
            let defaults = UserDefaults(suiteName: "com.kinde.KindeSDKTests.dpopSpec")!
            defaults.removePersistentDomain(forName: "com.kinde.KindeSDKTests.dpopSpec")
            nonces = DPoPNonceStore(defaults: defaults)
            session = PasskeyStubURLProtocol.session()
            context = DPoPContext(keyProvider: keyProvider, nonces: nonces)
            OIDURLSessionProvider.setSession(session)
        }

        afterEach {
            OIDURLSessionProvider.setSession(URLSession.shared)
        }

        describe("DPoPProof") {
            it("is an ES256 JWS over the method, the URL without query, the time and a unique id") {
                let key = try keyProvider.key()
                let url = URL(string: "\(issuer)/oauth2/token?x=1#frag")!

                let first = DecodedProof(try DPoPProof.make(key: key, url: url, nonce: nil, accessToken: nil))
                let second = DecodedProof(try DPoPProof.make(key: key, url: url, nonce: nil, accessToken: nil))

                expect(first?.header["typ"] as? String).to(equal("dpop+jwt"))
                expect(first?.header["alg"] as? String).to(equal("ES256"))
                expect(first?.header["jwk"] as? [String: String]).to(equal(key.jwk))
                expect(first?.claims["htm"] as? String).to(equal("POST"))
                expect(first?.claims["htu"] as? String).to(equal("\(issuer)/oauth2/token"))
                expect(abs((first?.claims["iat"] as? Int ?? 0) - Int(Date().timeIntervalSince1970))).to(beLessThanOrEqualTo(5))
                expect(first?.claims["jti"] as? String).toNot(beNil())
                expect(first?.claims["jti"] as? String).toNot(equal(second?.claims["jti"] as? String))
                expect(first?.claims["nonce"]).to(beNil())
                expect(first?.claims["ath"]).to(beNil())
                expect(first?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(first?.isSigned(by: P256.Signing.PrivateKey().publicKey)).to(beFalse())
            }

            it("carries the nonce and the hash of the access token when given") {
                let proof = DecodedProof(try DPoPProof.make(key: try keyProvider.key(),
                                                            url: URL(string: issuer)!,
                                                            nonce: "nonce-1",
                                                            accessToken: "access-1"))

                expect(proof?.nonce).to(equal("nonce-1"))
                expect(proof?.claims["ath"] as? String)
                    .to(equal(Base64URL.encode(Data(SHA256.hash(data: Data("access-1".utf8))))))
            }

            it("describes the public key as a P-256 JWK with its RFC 7638 thumbprint") {
                let key = try keyProvider.key()
                let point = keyProvider.privateKey.publicKey.x963Representation
                let x = Base64URL.encode(point.subdata(in: 1 ..< 33))
                let y = Base64URL.encode(point.subdata(in: 33 ..< 65))

                expect(key.jwk).to(equal(["kty": "EC", "crv": "P-256", "x": x, "y": y]))
                let canonical = #"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#
                expect(key.thumbprint).to(equal(Base64URL.encode(Data(SHA256.hash(data: Data(canonical.utf8))))))
            }
        }

        describe("DPoPContext") {
            let url = URL(string: "\(issuer)/oauth2/token")!
            var request: URLRequest {
                var request = URLRequest(url: url)
                request.httpMethod = "POST"
                return request
            }

            it("retries once with the nonce of a use_dpop_nonce refusal and keeps the latest nonce") {
                PasskeyStubURLProtocol.reset { _ in
                    PasskeyStubURLProtocol.sent.count == 1 ? (400, nonceRefusal) : (200, "{}")
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0 + 1)"] }

                let (_, response) = try await context.send(request, using: session, audience: .auth,
                                                           isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(response.statusCode).to(equal(200))
                let proofs = PasskeyStubURLProtocol.sent.map { DecodedProof($0) }
                expect(proofs.count).to(equal(2))
                expect(proofs[0]?.nonce).to(beNil())
                expect(proofs[1]?.nonce).to(equal("nonce-1"))
                expect(proofs[0]?.claims["jti"] as? String).toNot(equal(proofs[1]?.claims["jti"] as? String))
                expect(nonces.nonce(for: .auth)).to(equal("nonce-2"))
                expect(nonces.nonce(for: .accountAPI)).to(beNil())
            }

            it("does not retry a second refusal") {
                PasskeyStubURLProtocol.reset { _ in (400, nonceRefusal) }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0 + 1)"] }

                let (_, response) = try await context.send(request, using: session, audience: .auth,
                                                           isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(response.statusCode).to(equal(400))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(2))
            }

            it("uses the nonce kept for the audience and keeps the one it has when the answer carries none") {
                nonces.set("kept", for: .auth)
                PasskeyStubURLProtocol.reset { _ in (200, "{}") }

                _ = try await context.send(request, using: session, audience: .auth,
                                           isNonceRefusal: DPoPContext.isOAuthNonceRefusal)

                expect(DecodedProof(PasskeyStubURLProtocol.sent.first)?.nonce).to(equal("kept"))
                expect(nonces.nonce(for: .auth)).to(equal("kept"))
            }
        }

        describe("native sign-in with DPoP") {
            var authorizer: FakePasskeyAuthorizer!
            var service: NativePasskeyService!

            beforeEach {
                authorizer = FakePasskeyAuthorizer()
                service = NativePasskeyService(baseUrl: URL(string: issuer)!, clientId: "test-client-id",
                                               session: session, authorizer: authorizer)
            }

            it("sends a proof from the same key on both requests, with the start's nonce on the finish") {
                PasskeyStubURLProtocol.reset { sent in
                    sent.form["auth_session"] != nil ? (200, #"{"authorization_code":"code-1"}"#) : (403, challengeResponse)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0 + 1)"] }

                let authorization = try await service.authorizationCode(parameters: ["client_id": "test-client-id"],
                                                                        dpop: context)

                expect(authorization.code).to(equal("code-1"))
                expect(authorization.dpopNonce).to(equal("nonce-2"))
                let proofs = PasskeyStubURLProtocol.sent.map { DecodedProof($0) }
                expect(proofs.count).to(equal(2))
                expect(proofs[0]?.claims["htu"] as? String).to(equal("\(issuer)/oauth2/authorize_challenge"))
                expect(proofs[0]?.nonce).to(beNil())
                expect(proofs[1]?.nonce).to(equal("nonce-1"))
                expect(proofs[0]?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(proofs[1]?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(proofs[1]?.claims["ath"]).to(beNil())
            }

            it("retries the start once when the key has no nonce yet") {
                PasskeyStubURLProtocol.reset { sent in
                    if PasskeyStubURLProtocol.sent.count == 1 { return (400, nonceRefusal) }
                    return sent.form["auth_session"] != nil ? (200, #"{"authorization_code":"code-1"}"#) : (403, challengeResponse)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0 + 1)"] }

                let authorization = try await service.authorizationCode(parameters: ["client_id": "test-client-id"],
                                                                        dpop: context)

                expect(authorization.code).to(equal("code-1"))
                let proofs = PasskeyStubURLProtocol.sent.map { DecodedProof($0) }
                expect(proofs.map { $0?.nonce }).to(equal([nil, "nonce-1", "nonce-2"]))
                expect(authorizer.assertionOptions.count).to(equal(1))
            }

            it("signs in with bound tokens: the code exchange carries the finish's nonce and the tokens are kept") {
                var idNonce = ""
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/.well-known/openid-configuration") { return (200, discovery) }
                    if path(sent).hasSuffix("/oauth2/token") {
                        return (200, tokenResponse(accessToken: "access-1", idToken: idToken(nonce: idNonce)))
                    }
                    if sent.form["auth_session"] != nil { return (200, #"{"authorization_code":"code-1"}"#) }
                    idNonce = sent.form["nonce"] ?? ""
                    return (403, challengeResponse)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0)"] }
                let auth = makeAuth(useDPoP: true)

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                let challenges = sent(to: "/oauth2/authorize_challenge")
                let token = sent(to: "/oauth2/token").first
                let finishIndex = PasskeyStubURLProtocol.sent.firstIndex { $0.form["auth_session"] != nil } ?? -1
                let tokenProof = DecodedProof(token)
                expect(challenges.count).to(equal(2))
                expect(token?.form["grant_type"]).to(equal("authorization_code"))
                expect(token?.form["code"]).to(equal("code-1"))
                expect(tokenProof?.claims["htu"] as? String).to(equal("\(issuer)/oauth2/token"))
                expect(tokenProof?.nonce).to(equal("nonce-\(finishIndex)"))
                expect(tokenProof?.claims["ath"]).to(beNil())
                expect(tokenProof?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(tokenProof?.header["jwk"] as? [String: String])
                    .to(equal(DecodedProof(challenges.first)?.header["jwk"] as? [String: String]))

                expect(auth.isAuthenticated()).to(beTrue())
                expect(auth.getTokenResponse()?.tokenType).to(equal("DPoP"))
                // The exchange's answer carries the nonce for the next refresh
                expect(nonces.nonce(for: .auth)).to(equal("nonce-\(PasskeyStubURLProtocol.sent.count - 1)"))
            }

            it("refuses tokens whose ID token has another nonce") {
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/.well-known/openid-configuration") { return (200, discovery) }
                    if path(sent).hasSuffix("/oauth2/token") {
                        return (200, tokenResponse(accessToken: "access-1", idToken: idToken(nonce: "other")))
                    }
                    return sent.form["auth_session"] != nil ? (200, #"{"authorization_code":"code-1"}"#) : (403, challengeResponse)
                }
                let auth = makeAuth(useDPoP: true)

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                expect((error as NSError?)?.domain).to(equal(OIDGeneralErrorDomain))
                expect((error as NSError?)?.code).to(equal(OIDErrorCode.idTokenFailedValidationError.rawValue))
                expect(auth.isAuthenticated()).to(beFalse())
            }

            it("sends no proof when DPoP is off") {
                var idNonce = ""
                PasskeyStubURLProtocol.reset { sent in
                    if path(sent).hasSuffix("/.well-known/openid-configuration") { return (200, discovery) }
                    if path(sent).hasSuffix("/oauth2/token") {
                        return (200, #"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"id_token":"\#(idToken(nonce: idNonce))"}"#)
                    }
                    if sent.form["auth_session"] != nil { return (200, #"{"authorization_code":"code-1"}"#) }
                    idNonce = sent.form["nonce"] ?? ""
                    return (403, challengeResponse)
                }
                let auth = makeAuth(useDPoP: nil)

                try await auth.loginWithPasskey(orgCode: "", lang: "", service: service)

                expect(PasskeyStubURLProtocol.sent.compactMap { $0.request.value(forHTTPHeaderField: "DPoP") }).to(beEmpty())
                expect(auth.isAuthenticated()).to(beTrue())
            }
        }

        describe("browser sign-in with DPoP") {
            it("exchanges the code with a proof that carries no nonce, dropping a nonce kept from before") {
                nonces.set("stale", for: .auth)
                PasskeyStubURLProtocol.reset { _ in
                    (200, tokenResponse(accessToken: "access-1", idToken: idToken(nonce: "id-nonce")))
                }
                let auth = makeAuth(useDPoP: true)

                let state = try await auth.exchangeBrowserCodeWithDPoP(authorizationResponse())

                let token = PasskeyStubURLProtocol.sent.first
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
                expect(token?.form["code"]).to(equal("code-1"))
                expect(token?.form["code_verifier"]).to(equal("verifier"))
                expect(DecodedProof(token)?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(DecodedProof(token)?.claims["nonce"]).to(beNil())
                expect(state.lastTokenResponse?.tokenType).to(equal("DPoP"))
                expect(state.lastTokenResponse?.accessToken).to(equal("access-1"))
                expect(nonces.nonce(for: .auth)).to(beNil())
            }

            it("throws the server's error when the exchange is refused") {
                PasskeyStubURLProtocol.reset { _ in (400, #"{"error":"invalid_dpop_proof"}"#) }
                let auth = makeAuth(useDPoP: true)

                let error = await thrownError { _ = try await auth.exchangeBrowserCodeWithDPoP(authorizationResponse()) }

                expect((error as NSError?)?.domain).to(equal(OIDOAuthTokenErrorDomain))
            }
        }

        describe("refreshing bound tokens") {
            it("refreshes with a proof that carries the kept nonce, and keeps the new tokens") {
                nonces.set("kept", for: .auth)
                PasskeyStubURLProtocol.reset { _ in (200, tokenResponse(accessToken: "access-2")) }
                PasskeyStubURLProtocol.responseHeaders = { _ in ["DPoP-Nonce": "next"] }
                let state = expiringState(tokenType: "DPoP")
                let auth = makeAuth(useDPoP: nil, repository: InMemoryAuthStateRepository(state: state))

                let token = try await auth.getToken(desiredToken: .accessToken)

                expect(token).to(equal("access-2"))
                let refresh = PasskeyStubURLProtocol.sent.first
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
                expect(refresh?.form["grant_type"]).to(equal("refresh_token"))
                expect(refresh?.form["refresh_token"]).to(equal("refresh-1"))
                expect(refresh?.form["Kinde-SDK"]).to(beginWith("Swift/"))
                expect(DecodedProof(refresh)?.nonce).to(equal("kept"))
                expect(DecodedProof(refresh)?.claims["ath"]).to(beNil())
                expect(DecodedProof(refresh)?.isSigned(by: keyProvider.privateKey.publicKey)).to(beTrue())
                expect(state.refreshToken).to(equal("refresh-2"))
                expect(nonces.nonce(for: .auth)).to(equal("next"))

                // The new token is fresh, so it is not refreshed again
                _ = try await auth.getToken(desiredToken: .accessToken)
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("retries a refresh once when its nonce has lapsed") {
                nonces.set("lapsed", for: .auth)
                PasskeyStubURLProtocol.reset { _ in
                    PasskeyStubURLProtocol.sent.count == 1 ? (400, nonceRefusal) : (200, tokenResponse(accessToken: "access-2"))
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "nonce-\($0 + 1)"] }
                let state = expiringState(tokenType: "DPoP")
                let auth = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state))

                let token = try await auth.getToken(desiredToken: .accessToken)

                expect(token).to(equal("access-2"))
                let refreshes = PasskeyStubURLProtocol.sent
                expect(refreshes.map { DecodedProof($0)?.nonce }).to(equal(["lapsed", "nonce-1"]))
                expect(refreshes.map { $0.form["refresh_token"] }).to(equal(["refresh-1", "refresh-1"]))
            }

            it("runs one refresh for calls made at the same time") {
                PasskeyStubURLProtocol.reset { _ in
                    // Keep the refresh in flight long enough for the second call to arrive
                    Thread.sleep(forTimeInterval: 0.5)
                    return (200, tokenResponse(accessToken: "access-2"))
                }
                let state = expiringState(tokenType: "DPoP")
                let auth = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state))

                async let first = auth.getToken(desiredToken: .accessToken)
                async let second = auth.getToken(desiredToken: .accessToken)
                let tokens = try await [first, second]

                expect(tokens).to(equal(["access-2", "access-2"]))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("refreshes a state of its own while another state's refresh is in progress") {
                PasskeyStubURLProtocol.reset { sent in
                    // Keep the first refresh in flight until the second state asks for its tokens
                    if sent.form["refresh_token"] == "refresh-a" { Thread.sleep(forTimeInterval: 0.5) }
                    return (200, tokenResponse(accessToken: "access-for-\(sent.form["refresh_token"] ?? "")"))
                }
                let replaced = expiringState(tokenType: "DPoP", refreshToken: "refresh-a")
                let current = expiringState(tokenType: "DPoP", refreshToken: "refresh-b")
                let auth = makeAuth(useDPoP: true)

                let first = Task { try await auth.freshDPoPTokens(replaced) }
                await expect(PasskeyStubURLProtocol.sent.count).toEventually(equal(1))
                let tokens = try await auth.freshDPoPTokens(current)

                expect(tokens.accessToken).to(equal("access-for-refresh-b"))
                let firstTokens = try await first.value
                expect(firstTokens.accessToken).to(equal("access-for-refresh-a"))
                expect(PasskeyStubURLProtocol.sent.map { $0.form["refresh_token"] }).to(equal(["refresh-a", "refresh-b"]))
            }

            it("ends the session when the refresh token is refused") {
                PasskeyStubURLProtocol.reset { _ in (400, #"{"error":"invalid_grant"}"#) }
                let state = expiringState(tokenType: "DPoP")
                let auth = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state))

                let error = await thrownError { _ = try await auth.performWithFreshTokens() }

                expect((error as NSError?)?.domain).to(equal(OIDOAuthTokenErrorDomain))
                expect(state.isAuthorized).to(beFalse())
            }

            it("keeps the session when the proof is refused") {
                PasskeyStubURLProtocol.reset { _ in (400, #"{"error":"invalid_dpop_proof"}"#) }
                let state = expiringState(tokenType: "DPoP")
                let auth = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state))

                let error = await thrownError { _ = try await auth.performWithFreshTokens() }

                expect(error).toNot(beNil())
                expect(state.isAuthorized).to(beTrue())
                expect(state.refreshToken).to(equal("refresh-1"))
            }

            it("leaves bearer tokens to AppAuth, without a proof") {
                PasskeyStubURLProtocol.reset { _ in
                    (200, #"{"access_token":"access-2","token_type":"Bearer","expires_in":3600}"#)
                }
                let state = expiringState(tokenType: "Bearer")
                let auth = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state))

                let token = try await auth.getToken(desiredToken: .accessToken)

                expect(token).to(equal("access-2"))
                expect(PasskeyStubURLProtocol.sent.first?.request.value(forHTTPHeaderField: "DPoP")).to(beNil())
            }
        }

        describe("passkey registration with a bound token") {
            var service: NativePasskeyService!
            let registered = #"{"id":"pk_1","credential_device_type":"multi_device","credential_backed_up":true}"#

            beforeEach {
                service = NativePasskeyService(baseUrl: URL(string: issuer)!, clientId: "test-client-id",
                                               session: session, authorizer: FakePasskeyAuthorizer())
            }

            it("sends the token with the DPoP scheme and a proof with its hash and the Account API nonce") {
                nonces.set("api-nonce", for: .accountAPI)
                nonces.set("auth-nonce", for: .auth)
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/verify") ? (201, registered) : (200, optionsResponse)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "api-\($0 + 1)"] }

                _ = try await service.registerPasskey(accessToken: { "access-1" }, dpop: context)

                let calls = PasskeyStubURLProtocol.sent
                let proofs = calls.map { DecodedProof($0) }
                expect(calls.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["DPoP access-1", "DPoP access-1"]))
                expect(proofs.map { $0?.claims["htu"] as? String }).to(equal([
                    "\(issuer)/account_api/v1/passkeys/registration/options",
                    "\(issuer)/account_api/v1/passkeys/registration/verify"
                ]))
                expect(proofs.map { $0?.nonce }).to(equal(["api-nonce", "api-1"]))
                let ath = Base64URL.encode(Data(SHA256.hash(data: Data("access-1".utf8))))
                expect(proofs.map { $0?.claims["ath"] as? String }).to(equal([ath, ath]))
                expect(proofs.allSatisfy { $0?.isSigned(by: keyProvider.privateKey.publicKey) == true }).to(beTrue())
                expect(nonces.nonce(for: .accountAPI)).to(equal("api-2"))
                expect(nonces.nonce(for: .auth)).to(equal("auth-nonce"))
            }

            it("retries verify once on USE_DPOP_NONCE with the same registration session") {
                PasskeyStubURLProtocol.reset { request in
                    guard path(request).hasSuffix("/verify") else { return (200, optionsResponse) }
                    return sent(to: "/verify").count == 1
                        ? (401, #"{"errors":[{"code":"USE_DPOP_NONCE","message":"nonce"}]}"#)
                        : (201, registered)
                }
                PasskeyStubURLProtocol.responseHeaders = { ["DPoP-Nonce": "api-\($0 + 1)"] }

                let passkey = try await service.registerPasskey(accessToken: { "access-1" }, dpop: context)

                expect(passkey.id).to(equal("pk_1"))
                let verifies = sent(to: "/verify")
                expect(verifies.count).to(equal(2))
                expect(verifies.map { $0.json["registration_session"] as? String }).to(equal(["reg-1", "reg-1"]))
                expect(DecodedProof(verifies.last)?.nonce).to(equal("api-2"))
            }

            it("sends each call's token with its own scheme when a sign-in replaces the tokens in between") {
                func state(_ tokenType: String, _ accessToken: String) -> OIDAuthState {
                    let response = authorizationResponse()
                    let tokenResponse = OIDTokenResponse(request: response.tokenExchangeRequest()!, parameters: [
                        "access_token": accessToken as NSString,
                        "token_type": tokenType as NSString,
                        "expires_in": NSNumber(value: 3600)
                    ])
                    return OIDAuthState(authorizationResponse: response, tokenResponse: tokenResponse)
                }
                let repository = InMemoryAuthStateRepository(state: state("Bearer", "access-1"))
                let bound = state("DPoP", "access-2")
                PasskeyStubURLProtocol.reset { request in
                    guard path(request).hasSuffix("/verify") else {
                        // A sign-in finishes while the passkey prompt is open
                        _ = repository.setState(bound)
                        return (200, optionsResponse)
                    }
                    return (201, registered)
                }
                let auth = makeAuth(useDPoP: true, repository: repository)

                _ = try await auth.registerPasskey(service: service)

                let calls = PasskeyStubURLProtocol.sent
                expect(calls.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["Bearer access-1", "DPoP access-2"]))
                expect(calls.map { $0.request.value(forHTTPHeaderField: "DPoP") != nil }).to(equal([false, true]))
            }

            it("uses the DPoP scheme from Auth only when the signed-in tokens are bound") {
                PasskeyStubURLProtocol.reset { sent in
                    path(sent).hasSuffix("/verify") ? (201, registered) : (200, optionsResponse)
                }
                let response = authorizationResponse()
                func state(_ tokenType: String) -> OIDAuthState {
                    let tokenResponse = OIDTokenResponse(request: response.tokenExchangeRequest()!, parameters: [
                        "access_token": "access-1" as NSString,
                        "token_type": tokenType as NSString,
                        "expires_in": NSNumber(value: 3600)
                    ])
                    return OIDAuthState(authorizationResponse: response, tokenResponse: tokenResponse)
                }

                let bound = makeAuth(useDPoP: nil, repository: InMemoryAuthStateRepository(state: state("DPoP")))
                _ = try await bound.registerPasskey(service: service)
                let bearer = makeAuth(useDPoP: true, repository: InMemoryAuthStateRepository(state: state("Bearer")))
                _ = try await bearer.registerPasskey(service: service)

                let calls = PasskeyStubURLProtocol.sent
                expect(calls.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["DPoP access-1", "DPoP access-1", "Bearer access-1", "Bearer access-1"]))
                expect(calls.map { $0.request.value(forHTTPHeaderField: "DPoP") != nil })
                    .to(equal([true, true, false, false]))
            }
        }

        describe("configuration") {
            it("reads useDPoP from the configuration file and leaves it off by default") {
                let base = #""issuer":"https://test.kinde.com","clientId":"c","redirectUri":"a://b","postLogoutRedirectUri":"a://c","scope":"openid""#

                let on = try JSONDecoder().decode(Config.self, from: Data("{\(base),\"useDPoP\":true}".utf8))
                let unset = try JSONDecoder().decode(Config.self, from: Data("{\(base)}".utf8))

                expect(on.useDPoP).to(equal(true))
                expect(unset.useDPoP).to(beNil())
            }

            it("drops the kept nonces at logout") {
                nonces.set("a", for: .auth)
                nonces.set("b", for: .accountAPI)
                let auth = makeAuth(useDPoP: true)

                _ = await auth.logout()

                expect(nonces.nonce(for: .auth)).to(beNil())
                expect(nonces.nonce(for: .accountAPI)).to(beNil())
            }
        }
    }
}
