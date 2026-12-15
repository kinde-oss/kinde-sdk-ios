import AppAuth

// MARK: - Passkeys
@available(iOS 16.0, *)
extension Auth {

    /// Sign in an existing user with a passkey, without opening a browser.
    ///
    /// Throws `PasskeyError.redirectToWeb` when the sign-in needs a step the app can't show,
    /// such as MFA or choosing an organization. Fall back to `login()` then.
    /// Throws `AuthError.authFlowAlreadyInProgress` while another sign-in is in progress.
    /// - Parameters:
    ///   - orgCode: The organization to sign in to
    ///   - lang: The language to use
    public func loginWithPasskey(orgCode: String = "", lang: String = "") async throws {
        try await loginWithPasskey(orgCode: orgCode, lang: lang, service: try passkeyService())
    }

    /// Add a passkey to the signed-in user's account.
    ///
    /// The access token needs the scope `passkeys:register`, no audience, and a sign-in within the last 10 minutes.
    ///
    /// Before iOS 17.4 the system can't be told which passkeys the user already has,
    /// so it doesn't refuse to create another passkey on a device that holds one.
    /// - Returns: The passkey that was saved
    public func registerPasskey() async throws -> RegisteredPasskey {
        return try await registerPasskey(service: try passkeyService())
    }

    func loginWithPasskey(orgCode: String, lang: String, service: NativePasskeyService) async throws {
        guard beginPasskeySignIn() else {
            throw AuthError.authFlowAlreadyInProgress
        }
        defer { endPasskeySignIn() }

        do {
            try await passkeySignIn(orgCode: orgCode, lang: lang, service: service)
        } catch let error as AppAttestationError where error.needsNewKey && appAttestation != nil {
            // Kinde can't use the install's key any more, or it belongs to another user of this device.
            // The key was forgotten when the refusal arrived: attest a new one and sign in once more.
            logger.error(message: "Signing in again with a newly attested key: \(error.localizedDescription)")
            try await passkeySignIn(orgCode: orgCode, lang: lang, service: service)
        }
    }

    private func passkeySignIn(orgCode: String, lang: String, service: NativePasskeyService) async throws {
        await prepareAppAttestation()

        guard let issuerUrl = config.getIssuerUrl(), let redirectUrl = config.getRedirectUrl() else {
            logger.error(message: "Failed to get issuer or redirect URL")
            throw AuthError.configuration
        }
        let configuration = try await OIDAuthorizationService.discoverConfiguration(forIssuer: issuerUrl)

        let codeVerifier = OIDTokenUtilities.randomURLSafeString(withSize: 32)
        guard let codeVerifier = codeVerifier, let nonce = OIDTokenUtilities.randomURLSafeString(withSize: 32) else {
            throw AuthError.configuration
        }
        let codeChallenge = OIDTokenUtilities.encodeBase64urlNoPadding(OIDTokenUtilities.sha256(codeVerifier))

        var additionalParameters: [String: String] = [:]
        if let audience = config.audience, !audience.isEmpty {
            additionalParameters["audience"] = audience
        }
        if !orgCode.isEmpty {
            additionalParameters["org_code"] = orgCode
        }
        if !lang.isEmpty {
            additionalParameters["lang"] = lang
        }

        let request = OIDAuthorizationRequest(configuration: configuration,
                                              clientId: config.clientId,
                                              clientSecret: nil,
                                              scope: config.scope,
                                              redirectURL: redirectUrl,
                                              responseType: OIDResponseTypeCode,
                                              state: nil,
                                              nonce: nonce,
                                              codeVerifier: codeVerifier,
                                              codeChallenge: codeChallenge,
                                              codeChallengeMethod: OIDOAuthorizationRequestCodeChallengeMethodS256,
                                              additionalParameters: additionalParameters)

        var parameters = additionalParameters
        parameters["client_id"] = config.clientId
        parameters["response_type"] = OIDResponseTypeCode
        parameters["redirect_uri"] = config.redirectUri
        parameters["scope"] = config.scope
        parameters["code_challenge"] = codeChallenge
        parameters["code_challenge_method"] = OIDOAuthorizationRequestCodeChallengeMethodS256
        parameters["nonce"] = nonce

        // With DPoP on, the whole sign-in is bound to the install's key: both requests and the code exchange
        let dpop = config.bindsTokens ? self.dpop : nil
        let authorization = try await service.authorizationCode(parameters: parameters, dpop: dpop)

        let authorizationResponse = OIDAuthorizationResponse(request: request,
                                                             parameters: ["code": authorization.code as NSString])
        let authState: OIDAuthState
        if dpop != nil {
            authState = try await exchangeCodeWithDPoP(authorizationResponse, nonce: authorization.dpopNonce)
        } else {
            guard let tokenRequest = authorizationResponse.tokenExchangeRequest() else {
                throw AuthError.notAuthenticated
            }
            let tokenResponse: OIDTokenResponse = try await withCheckedThrowingContinuation { continuation in
                OIDAuthorizationService.perform(tokenRequest, originalAuthorizationResponse: authorizationResponse) { response, error in
                    if let response = response {
                        continuation.resume(returning: response)
                    } else {
                        self.logger.error(message: "Failed to exchange the authorization code: \(error?.localizedDescription ?? "no response")")
                        continuation.resume(throwing: error ?? AuthError.notAuthenticated)
                    }
                }
            }
            authState = OIDAuthState(authorizationResponse: authorizationResponse, tokenResponse: tokenResponse)
        }

        if !authStateRepository.setState(authState) {
            throw AuthError.failedToSaveState
        }
    }

    func registerPasskey(service: NativePasskeyService) async throws -> RegisteredPasskey {
        // Only a bound token can carry a client attestation
        if authStateRepository.state.map(isDPoPBound) ?? false {
            await prepareAppAttestation()
        }
        // A bound access token is sent with the DPoP scheme and a proof. This is looked at for each call,
        // as a sign-in can replace the tokens while the passkey prompt is open.
        return try await service.registerPasskey(accessToken: {
            try await self.getToken(desiredToken: .accessToken)
        }, dpop: (self.authStateRepository.state.map(self.isDPoPBound) ?? false) ? self.dpop : nil)
    }

    private func passkeyService() throws -> NativePasskeyService {
        guard let issuerUrl = config.getIssuerUrl() else {
            logger.error(message: "Failed to get issuer URL")
            throw AuthError.configuration
        }
        return NativePasskeyService(baseUrl: issuerUrl,
                                    clientId: config.clientId,
                                    session: dpopURLSession,
                                    authorizer: SystemPasskeyAuthorizer())
    }
}
