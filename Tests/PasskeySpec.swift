import Quick
import Nimble
import AppAuth
@testable import KindeSDK
import Foundation

/// Answers requests with canned responses and records what was sent
final class PasskeyStubURLProtocol: URLProtocol {
    struct Sent {
        let request: URLRequest
        let body: Data

        var form: [String: String] {
            var components = URLComponents()
            components.percentEncodedQuery = String(decoding: body, as: UTF8.self)
            var result: [String: String] = [:]
            for item in components.queryItems ?? [] {
                result[item.name] = item.value
            }
            return result
        }

        var json: [String: Any] {
            return ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any]) ?? [:]
        }
    }

    static let lock = NSLock()
    static var sent: [Sent] = []
    static var handler: ((Sent) -> (Int, String))?
    /// Extra response headers, by the position of the request (0 for the first one sent)
    static var responseHeaders: ((Int) -> [String: String])?

    static func reset(_ handler: @escaping (Sent) -> (Int, String)) {
        lock.lock(); defer { lock.unlock() }
        sent = []
        responseHeaders = nil
        self.handler = handler
    }

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [PasskeyStubURLProtocol.self]
        return URLSession(configuration: configuration)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var body = request.httpBody ?? Data()
        if let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                body.append(buffer, count: count)
            }
            stream.close()
        }
        let sent = Sent(request: request, body: body)
        Self.lock.lock()
        Self.sent.append(sent)
        let index = Self.sent.count - 1
        let handler = Self.handler
        let extraHeaders = Self.responseHeaders?(index) ?? [:]
        Self.lock.unlock()

        let (status, text) = handler?(sent) ?? (500, "")
        let headers = ["Content-Type": "application/json"].merging(extraHeaders) { _, new in new }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(text.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

@available(iOS 16.0, *)
final class FakePasskeyAuthorizer: PasskeyAuthorizing {
    var assertionOptions: [PasskeyAssertionOptions] = []
    var creationOptions: [PasskeyCreationOptions] = []
    var error: Error?
    var duringAssertion: (() async -> Void)?

    func assertion(options: PasskeyAssertionOptions) async throws -> PasskeyAssertionResult {
        assertionOptions.append(options)
        await duringAssertion?()
        if let error = error { throw error }
        return PasskeyAssertionResult(credentialId: Data([0xFB, 0xFF, 0xFE]),
                                      clientDataJSON: Data("client-data".utf8),
                                      authenticatorData: Data("authenticator-data".utf8),
                                      signature: Data("signature".utf8),
                                      userHandle: Data("user-handle".utf8))
    }

    func registration(options: PasskeyCreationOptions) async throws -> PasskeyRegistrationResult {
        creationOptions.append(options)
        if let error = error { throw error }
        return PasskeyRegistrationResult(credentialId: Data([0xFB, 0xFF, 0xFE]),
                                         clientDataJSON: Data("client-data".utf8),
                                         attestationObject: Data("attestation-object".utf8))
    }
}

@available(iOS 16.0, *)
class PasskeySpec: AsyncSpec {
    override class func spec() {
        let issuer = "https://test.kinde.com"
        let challengeResponse = """
        {"error":"insufficient_authorization","error_description":"complete the passkey assertion",
         "auth_session":"session+/=1",
         "webauthn":{"publicKey":{"challenge":"Y2hhbGxlbmdl","rpId":"test.kinde.com","timeout":60000,
                                  "userVerification":"preferred","allowCredentials":[{"type":"public-key","id":"-__-"}]}}}
        """
        let optionsResponse = """
        {"registration_session":"reg+/=1",
         "public_key":{"rp":{"id":"test.kinde.com","name":"Test"},
                       "user":{"id":"dXNlci1pZA","name":"jo@example.com","displayName":"Jo"},
                       "challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}],
                       "excludeCredentials":[{"type":"public-key","id":"-__-"}],
                       "authenticatorSelection":{"userVerification":"required"},"attestation":"none"}}
        """
        let startParameters = [
            "client_id": "test-client-id",
            "response_type": "code",
            "redirect_uri": "testapp://kinde_callback",
            "scope": "offline openid email profile",
            "code_challenge": "abc",
            "code_challenge_method": "S256",
            "nonce": "n-1"
        ]

        var authorizer: FakePasskeyAuthorizer!
        var service: NativePasskeyService!

        func isFinish(_ sent: PasskeyStubURLProtocol.Sent) -> Bool {
            return sent.form["auth_session"] != nil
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
            authorizer = FakePasskeyAuthorizer()
            service = NativePasskeyService(baseUrl: URL(string: issuer)!,
                                           clientId: "test-client-id",
                                           session: PasskeyStubURLProtocol.session(),
                                           authorizer: authorizer)
        }

        describe("native passkey sign-in") {
            it("starts the sign-in, runs the prompt and finishes with the assertion") {
                PasskeyStubURLProtocol.reset { sent in
                    isFinish(sent) ? (200, #"{"authorization_code":"code-1"}"#) : (403, challengeResponse)
                }

                let authorization = try await service.authorizationCode(parameters: startParameters)

                expect(authorization.code).to(equal("code-1"))
                expect(authorization.dpopNonce).to(beNil())
                let sent = PasskeyStubURLProtocol.sent
                expect(sent.count).to(equal(2))

                let start = sent[0]
                expect(start.request.url?.absoluteString).to(equal("\(issuer)/oauth2/authorize_challenge"))
                expect(start.request.httpMethod).to(equal("POST"))
                expect(start.request.value(forHTTPHeaderField: "Content-Type")).to(equal("application/x-www-form-urlencoded"))
                expect(start.form).to(equal(startParameters))
                expect(String(decoding: start.body, as: UTF8.self)).to(contain("scope=offline%20openid%20email%20profile"))

                expect(authorizer.assertionOptions).to(equal([
                    PasskeyAssertionOptions(rpId: "test.kinde.com",
                                            challenge: Data("challenge".utf8),
                                            userVerification: "preferred",
                                            allowCredentials: [Data([0xFB, 0xFF, 0xFE])])
                ]))

                let finish = sent[1]
                expect(finish.request.url?.absoluteString).to(equal("\(issuer)/oauth2/authorize_challenge"))
                expect(Set(finish.form.keys)).to(equal(["client_id", "auth_session", "webauthn_assertion"]))
                expect(finish.form["client_id"]).to(equal("test-client-id"))
                expect(finish.form["auth_session"]).to(equal("session+/=1"))
                expect(String(decoding: finish.body, as: UTF8.self)).to(contain("auth_session=session%2B%2F%3D1"))

                let assertion = try JSONSerialization.jsonObject(with: Data((finish.form["webauthn_assertion"] ?? "").utf8)) as? [String: Any]
                expect(assertion?["id"] as? String).to(equal("-__-"))
                expect(assertion?["rawId"] as? String).to(equal("-__-"))
                expect(assertion?["type"] as? String).to(equal("public-key"))
                expect(assertion?["response"] as? [String: String]).to(equal([
                    "clientDataJSON": "Y2xpZW50LWRhdGE",
                    "authenticatorData": "YXV0aGVudGljYXRvci1kYXRh",
                    "signature": "c2lnbmF0dXJl",
                    "userHandle": "dXNlci1oYW5kbGU"
                ]))
            }

            it("throws redirectToWeb at the start without showing the prompt") {
                PasskeyStubURLProtocol.reset { _ in (403, #"{"error":"redirect_to_web"}"#) }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.redirectToWeb))
                expect(authorizer.assertionOptions).to(beEmpty())
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("throws redirectToWeb when the finish needs the browser") {
                PasskeyStubURLProtocol.reset { sent in
                    isFinish(sent) ? (403, #"{"error":"redirect_to_web"}"#) : (403, challengeResponse)
                }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.redirectToWeb))
            }

            it("throws the server's error code at the start") {
                PasskeyStubURLProtocol.reset { _ in
                    (400, #"{"error":"unauthorized_client","error_description":"native sign-in is off"}"#)
                }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.server(code: "unauthorized_client",
                                                                 description: "native sign-in is off",
                                                                 statusCode: 400)))
                expect(authorizer.assertionOptions).to(beEmpty())
            }

            it("throws the server's error code at the finish and does not retry the session") {
                PasskeyStubURLProtocol.reset { sent in
                    isFinish(sent) ? (400, #"{"error":"invalid_session"}"#) : (403, challengeResponse)
                }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.server(code: "invalid_session", description: nil, statusCode: 400)))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(2))
            }

            it("does not finish the sign-in when the prompt is cancelled") {
                PasskeyStubURLProtocol.reset { _ in (403, challengeResponse) }
                authorizer.error = PasskeyError.cancelled

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.cancelled))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("throws invalidResponse when the challenge has no auth_session") {
                PasskeyStubURLProtocol.reset { _ in (403, #"{"error":"insufficient_authorization"}"#) }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.invalidResponse))
                expect(authorizer.assertionOptions).to(beEmpty())
            }

            it("throws a server error when the response is not JSON") {
                PasskeyStubURLProtocol.reset { _ in (500, "") }

                let error = await thrownError { _ = try await service.authorizationCode(parameters: startParameters) }

                expect(error as? PasskeyError).to(equal(.server(code: nil, description: nil, statusCode: 500)))
            }
        }

        describe("passkey registration") {
            func isVerify(_ sent: PasskeyStubURLProtocol.Sent) -> Bool {
                return sent.request.url?.path.hasSuffix("/verify") == true
            }

            it("gets the options, runs the prompt, then verifies and returns the passkey") {
                PasskeyStubURLProtocol.reset { sent in
                    isVerify(sent)
                        ? (201, #"{"id":"pk_1","credential_device_type":"multi_device","credential_backed_up":true}"#)
                        : (200, optionsResponse)
                }

                let passkey = try await service.registerPasskey(accessToken: { "access-token" })

                expect(passkey).to(equal(RegisteredPasskey(id: "pk_1", credentialDeviceType: "multi_device", credentialBackedUp: true)))
                let sent = PasskeyStubURLProtocol.sent
                expect(sent.count).to(equal(2))

                let options = sent[0]
                expect(options.request.url?.absoluteString).to(equal("\(issuer)/account_api/v1/passkeys/registration/options"))
                expect(options.request.httpMethod).to(equal("POST"))
                expect(options.request.value(forHTTPHeaderField: "Authorization")).to(equal("Bearer access-token"))
                expect(options.request.value(forHTTPHeaderField: "Content-Type")).to(equal("application/json"))
                expect(String(decoding: options.body, as: UTF8.self)).to(equal("{}"))

                expect(authorizer.creationOptions).to(equal([
                    PasskeyCreationOptions(rpId: "test.kinde.com",
                                           challenge: Data("challenge".utf8),
                                           userId: Data("user-id".utf8),
                                           userName: "jo@example.com",
                                           userDisplayName: "Jo",
                                           excludeCredentials: [Data([0xFB, 0xFF, 0xFE])])
                ]))

                let verify = sent[1]
                expect(verify.request.url?.absoluteString).to(equal("\(issuer)/account_api/v1/passkeys/registration/verify"))
                expect(verify.request.value(forHTTPHeaderField: "Authorization")).to(equal("Bearer access-token"))
                expect(verify.json["registration_session"] as? String).to(equal("reg+/=1"))
                let credential = verify.json["credential"] as? [String: Any]
                expect(credential?["id"] as? String).to(equal("-__-"))
                expect(credential?["rawId"] as? String).to(equal("-__-"))
                expect(credential?["type"] as? String).to(equal("public-key"))
                expect(credential?["response"] as? [String: String]).to(equal([
                    "clientDataJSON": "Y2xpZW50LWRhdGE",
                    "attestationObject": "YXR0ZXN0YXRpb24tb2JqZWN0"
                ]))
            }

            it("asks for the access token again before verifying") {
                PasskeyStubURLProtocol.reset { sent in
                    isVerify(sent)
                        ? (201, #"{"id":"pk_1","credential_device_type":"single_device","credential_backed_up":false}"#)
                        : (200, optionsResponse)
                }
                var tokens = ["token-1", "token-2"]

                _ = try await service.registerPasskey(accessToken: { tokens.removeFirst() })

                let sent = PasskeyStubURLProtocol.sent
                expect(sent.map { $0.request.value(forHTTPHeaderField: "Authorization") })
                    .to(equal(["Bearer token-1", "Bearer token-2"]))
            }

            it("throws the registration error code from the options call without showing the prompt") {
                PasskeyStubURLProtocol.reset { _ in
                    (403, #"{"errors":[{"code":"REAUTHENTICATION_REQUIRED","message":"Sign in again"}]}"#)
                }

                let error = await thrownError { _ = try await service.registerPasskey(accessToken: { "access-token" }) }

                expect(error as? PasskeyError).to(equal(.server(code: "REAUTHENTICATION_REQUIRED",
                                                                 description: "Sign in again",
                                                                 statusCode: 403)))
                expect(authorizer.creationOptions).to(beEmpty())
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("does not call verify when the prompt is cancelled") {
                PasskeyStubURLProtocol.reset { _ in (200, optionsResponse) }
                authorizer.error = PasskeyError.cancelled

                let error = await thrownError { _ = try await service.registerPasskey(accessToken: { "access-token" }) }

                expect(error as? PasskeyError).to(equal(.cancelled))
                expect(PasskeyStubURLProtocol.sent.count).to(equal(1))
            }

            it("throws the registration error code from the verify call") {
                PasskeyStubURLProtocol.reset { sent in
                    isVerify(sent)
                        ? (409, #"{"errors":[{"code":"CREDENTIAL_EXISTS","message":"Already registered"}]}"#)
                        : (200, optionsResponse)
                }

                let error = await thrownError { _ = try await service.registerPasskey(accessToken: { "access-token" }) }

                expect(error as? PasskeyError).to(equal(.server(code: "CREDENTIAL_EXISTS",
                                                                 description: "Already registered",
                                                                 statusCode: 409)))
            }

            it("throws a server error without a code when throttled") {
                PasskeyStubURLProtocol.reset { _ in (429, "") }

                let error = await thrownError { _ = try await service.registerPasskey(accessToken: { "access-token" }) }

                expect(error as? PasskeyError).to(equal(.server(code: nil, description: nil, statusCode: 429)))
            }

            it("throws invalidResponse when the options are incomplete") {
                PasskeyStubURLProtocol.reset { _ in (200, #"{"registration_session":"reg-1","public_key":{}}"#) }

                let error = await thrownError { _ = try await service.registerPasskey(accessToken: { "access-token" }) }

                expect(error as? PasskeyError).to(equal(.invalidResponse))
                expect(authorizer.creationOptions).to(beEmpty())
            }
        }

        describe("Auth") {
            func makeAuth(audience: String? = nil) -> Auth {
                let config = Config(issuer: issuer,
                                    clientId: "test-client-id",
                                    redirectUri: "testapp://kinde_callback",
                                    postLogoutRedirectUri: "testapp://kinde_logoutcallback",
                                    scope: "offline openid email profile",
                                    audience: audience)
                let repository = AuthStateRepository(key: "com.kinde.KindeSDKTests.passkeySpec", logger: nil)
                _ = repository.clear()
                return Auth(config: config, authStateRepository: repository, logger: DefaultLogger())
            }

            func base64url(_ json: [String: Any]) -> String {
                return NativePasskeyService.base64urlEncode(try! JSONSerialization.data(withJSONObject: json))
            }

            beforeEach {
                OIDURLSessionProvider.setSession(PasskeyStubURLProtocol.session())
            }

            afterEach {
                OIDURLSessionProvider.setSession(URLSession.shared)
            }

            it("requires a signed-in user to register a passkey") {
                PasskeyStubURLProtocol.reset { _ in (500, "") }
                let auth = makeAuth()

                let error = await thrownError { _ = try await auth.registerPasskey(service: service) }

                guard case .some(AuthError.notAuthenticated) = error else {
                    fail("expected AuthError.notAuthenticated, got \(String(describing: error))")
                    return
                }
                expect(PasskeyStubURLProtocol.sent).to(beEmpty())
            }

            it("signs in with a passkey and exchanges the code with the PKCE verifier") {
                var nonce = ""
                PasskeyStubURLProtocol.reset { sent in
                    let path = sent.request.url?.path ?? ""
                    if path.hasSuffix("/.well-known/openid-configuration") {
                        return (200, """
                        {"issuer":"\(issuer)","authorization_endpoint":"\(issuer)/oauth2/auth",
                         "token_endpoint":"\(issuer)/oauth2/token","jwks_uri":"\(issuer)/.well-known/jwks",
                         "response_types_supported":["code"],"subject_types_supported":["public"],
                         "id_token_signing_alg_values_supported":["RS256"]}
                        """)
                    }
                    if path.hasSuffix("/oauth2/authorize_challenge") {
                        if isFinish(sent) {
                            return (200, #"{"authorization_code":"code-1"}"#)
                        }
                        nonce = sent.form["nonce"] ?? ""
                        return (403, challengeResponse)
                    }
                    if path.hasSuffix("/oauth2/token") {
                        let now = Int(Date().timeIntervalSince1970)
                        let idToken = [
                            base64url(["alg": "RS256", "typ": "JWT"]),
                            base64url(["iss": issuer, "aud": "test-client-id", "sub": "kp_1", "email": "jo@example.com",
                                       "iat": now, "exp": now + 3600, "nonce": nonce]),
                            "signature"
                        ].joined(separator: ".")
                        return (200, """
                        {"access_token":"access-1","token_type":"Bearer","expires_in":3600,
                         "refresh_token":"refresh-1","id_token":"\(idToken)"}
                        """)
                    }
                    return (404, "")
                }
                let auth = makeAuth(audience: "https://api.example.com")

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "org_1", lang: "fr", service: service) }

                let sent = PasskeyStubURLProtocol.sent
                let start = sent.first { $0.request.url?.path.hasSuffix("/oauth2/authorize_challenge") == true }
                let token = sent.first { $0.request.url?.path.hasSuffix("/oauth2/token") == true }

                expect(Set((start?.form ?? [:]).keys)).to(equal([
                    "client_id", "response_type", "redirect_uri", "scope", "code_challenge",
                    "code_challenge_method", "nonce", "audience", "org_code", "lang"
                ]))
                expect(start?.form["response_type"]).to(equal("code"))
                expect(start?.form["code_challenge_method"]).to(equal("S256"))
                expect(start?.form["redirect_uri"]).to(equal("testapp://kinde_callback"))
                expect(start?.form["audience"]).to(equal("https://api.example.com"))
                expect(start?.form["org_code"]).to(equal("org_1"))
                expect(start?.form["lang"]).to(equal("fr"))

                expect(token?.form["grant_type"]).to(equal("authorization_code"))
                expect(token?.form["code"]).to(equal("code-1"))
                expect(token?.form["client_id"]).to(equal("test-client-id"))
                expect(token?.form["redirect_uri"]).to(equal("testapp://kinde_callback"))
                let verifier = token?.form["code_verifier"] ?? ""
                expect(OIDTokenUtilities.encodeBase64urlNoPadding(OIDTokenUtilities.sha256(verifier)))
                    .to(equal(start?.form["code_challenge"]))

                // Without a host app the test bundle has no keychain, so persisting can fail
                // after the repository has taken the new state
                if let error = error {
                    guard case AuthError.failedToSaveState = error else {
                        fail("unexpected error \(error)")
                        return
                    }
                }
                expect(auth.isAuthenticated()).to(beTrue())
                expect(auth.getUserDetails()?.email).to(equal("jo@example.com"))
                _ = await auth.logout()
            }

            it("refuses a second passkey sign-in while one is in progress, and allows one afterwards") {
                PasskeyStubURLProtocol.reset { sent in
                    let path = sent.request.url?.path ?? ""
                    if path.hasSuffix("/.well-known/openid-configuration") {
                        return (200, """
                        {"issuer":"\(issuer)","authorization_endpoint":"\(issuer)/oauth2/auth",
                         "token_endpoint":"\(issuer)/oauth2/token","jwks_uri":"\(issuer)/.well-known/jwks",
                         "response_types_supported":["code"],"subject_types_supported":["public"],
                         "id_token_signing_alg_values_supported":["RS256"]}
                        """)
                    }
                    return isFinish(sent) ? (403, #"{"error":"redirect_to_web"}"#) : (403, challengeResponse)
                }
                let auth = makeAuth()
                var second: Error?
                authorizer.duringAssertion = {
                    authorizer.duringAssertion = nil
                    second = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }
                }

                let first = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                guard case .some(AuthError.authFlowAlreadyInProgress) = second else {
                    fail("expected AuthError.authFlowAlreadyInProgress, got \(String(describing: second))")
                    return
                }
                expect(first as? PasskeyError).to(equal(.redirectToWeb))
                expect(authorizer.assertionOptions.count).to(equal(1))

                let third = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }
                expect(third as? PasskeyError).to(equal(.redirectToWeb))
                expect(authorizer.assertionOptions.count).to(equal(2))
            }

            it("does not exchange a code when the sign-in needs the browser") {
                PasskeyStubURLProtocol.reset { sent in
                    let path = sent.request.url?.path ?? ""
                    if path.hasSuffix("/.well-known/openid-configuration") {
                        return (200, """
                        {"issuer":"\(issuer)","authorization_endpoint":"\(issuer)/oauth2/auth",
                         "token_endpoint":"\(issuer)/oauth2/token","jwks_uri":"\(issuer)/.well-known/jwks",
                         "response_types_supported":["code"],"subject_types_supported":["public"],
                         "id_token_signing_alg_values_supported":["RS256"]}
                        """)
                    }
                    return (403, #"{"error":"redirect_to_web"}"#)
                }
                let auth = makeAuth()

                let error = await thrownError { try await auth.loginWithPasskey(orgCode: "", lang: "", service: service) }

                expect(error as? PasskeyError).to(equal(.redirectToWeb))
                expect(PasskeyStubURLProtocol.sent.contains { $0.request.url?.path.hasSuffix("/oauth2/token") == true }).to(beFalse())
                expect(auth.isAuthenticated()).to(beFalse())
            }
        }
    }
}
