import AppAuth

// MARK: - DPoP
extension Auth {
    var dpop: DPoPContext {
        return DPoPContext(keyProvider: dpopKeyProvider, nonces: dpopNonceStore, attestation: appAttestation)
    }

    // MARK: - App attestation

    func makeAppAttestation() -> AppAttestationManager? {
        guard config.useAppAttestation == true, let issuerUrl = config.getIssuerUrl() else {
            return nil
        }
        return AppAttestationManager(
            baseUrl: issuerUrl,
            clientId: config.clientId,
            provider: appAttestProvider,
            store: appAttestationStore,
            dpop: { [unowned self] in DPoPContext(keyProvider: self.dpopKeyProvider, nonces: self.dpopNonceStore) },
            session: { [unowned self] in self.dpopURLSession },
            hasBoundSession: { [unowned self] in
                guard let authState = self.authStateRepository.state else {
                    return false
                }
                return authState.isAuthorized && self.isDPoPBound(authState)
            },
            log: { [unowned self] in self.logger.error(message: $0) })
    }

    /// Attest a key for this install before a sign-in, unless it has one.
    /// A failure doesn't stop the sign-in: Kinde refuses it if the application requires attestation.
    func prepareAppAttestation() async {
        guard let appAttestation = appAttestation else {
            return
        }
        do {
            try await appAttestation.prepare()
        } catch {
            logger.error(message: "Failed to attest the app: \(error.localizedDescription)")
        }
    }

    // MARK: - Tokens

    /// Are the tokens of this state bound to the install's DPoP key?
    func isDPoPBound(_ authState: OIDAuthState) -> Bool {
        return authState.lastTokenResponse?.tokenType?.lowercased() == "dpop"
    }

    /// Exchange an authorization code for tokens bound to the install's DPoP key.
    /// A refusal over app attestation is thrown as `AppAttestationError`, as from the sign-in's other requests.
    /// - Parameter nonce: The DPoP nonce to use. When `nil`, the latest nonce kept for the sign-in endpoints is used
    func exchangeCodeWithDPoP(_ authorizationResponse: OIDAuthorizationResponse, nonce: String? = nil) async throws -> OIDAuthState {
        guard let tokenRequest = authorizationResponse.tokenExchangeRequest() else {
            throw AuthError.notAuthenticated
        }
        let tokenResponse = try await dpop.performTokenRequest(tokenRequest,
                                                               using: dpopURLSession,
                                                               nonce: nonce,
                                                               authorizationResponse: authorizationResponse,
                                                               throwsAttestationRefusals: true)
        return OIDAuthState(authorizationResponse: authorizationResponse, tokenResponse: tokenResponse)
    }

    /// Exchange the code of a browser sign-in. Browser sign-ins get no nonce, so one kept from an earlier
    /// sign-in is dropped first.
    func exchangeBrowserCodeWithDPoP(_ authorizationResponse: OIDAuthorizationResponse) async throws -> OIDAuthState {
        dpopNonceStore.set(nil, for: .auth)
        return try await exchangeCodeWithDPoP(authorizationResponse)
    }

    /// The tokens of a DPoP-bound state, refreshed with a proof first if the access token is about to expire.
    /// AppAuth can't refresh these: the refresh needs a proof and the server's nonce.
    func freshDPoPTokens(_ authState: OIDAuthState) async throws -> Tokens {
        if let error = authState.authorizationError {
            throw error
        }
        if !isAccessTokenFresh(authState) {
            try await dpopRefresh(authState).value
        }
        guard let accessToken = authState.lastTokenResponse?.accessToken else {
            throw AuthError.notAuthenticated
        }
        return Tokens(accessToken: accessToken, idToken: authState.lastTokenResponse?.idToken)
    }

    private func isAccessTokenFresh(_ authState: OIDAuthState) -> Bool {
        guard let tokenResponse = authState.lastTokenResponse, tokenResponse.accessToken != nil else {
            return false
        }
        guard let expirationDate = tokenResponse.accessTokenExpirationDate else {
            return true
        }
        // The tolerance AppAuth uses for its own refreshes
        return expirationDate.timeIntervalSinceNow > 60
    }

    /// The refresh of this state in progress, or a new one. Only one refresh runs at a time,
    /// as each uses the refresh token up.
    private func dpopRefresh(_ authState: OIDAuthState) -> Task<Void, Error> {
        dpopRefreshLock.lock()
        defer { dpopRefreshLock.unlock() }
        if let task = dpopRefreshTask, dpopRefreshState === authState {
            return task
        }
        // A refresh in progress for another state, one a sign-in has since replaced, finishes first
        let previous = dpopRefreshTask
        let task = Task {
            _ = try? await previous?.value
            defer { self.clearDPoPRefresh(of: authState) }
            // A refresh that finished while this one was being started has already done the work
            if !self.isAccessTokenFresh(authState) {
                try await self.refreshDPoPTokens(authState)
            }
        }
        dpopRefreshTask = task
        dpopRefreshState = authState
        return task
    }

    private func clearDPoPRefresh(of authState: OIDAuthState) {
        dpopRefreshLock.lock()
        defer { dpopRefreshLock.unlock() }
        if dpopRefreshState === authState {
            dpopRefreshTask = nil
            dpopRefreshState = nil
        }
    }

    /// Does a refused refresh say the session needs a newly attested key, and a new sign-in?
    private static func needsNewAttestedKey(_ error: NSError) -> Bool {
        let response = error.userInfo[OIDOAuthErrorResponseErrorKey] as? [String: Any]
        guard response?["error"] as? String == "invalid_client_attestation",
              let reason = response?["kinde_reason"] as? String else {
            return false
        }
        return reason == "attestation_required" || AppAttestationRefusal.keyReasons.contains(reason)
    }

    private func refreshDPoPTokens(_ authState: OIDAuthState) async throws {
        let parameters = ["Kinde-SDK": "Swift/\(SDKVersion.versionString)"]
        guard authState.refreshToken != nil,
              let tokenRequest = authState.tokenRefreshRequest(withAdditionalParameters: parameters) else {
            throw AuthError.notAuthenticated
        }
        do {
            let tokenResponse = try await dpop.performTokenRequest(tokenRequest, using: dpopURLSession)
            authState.update(with: tokenResponse, error: nil)
        } catch let error as NSError where error.domain == OIDOAuthTokenErrorDomain {
            logger.error(message: "Failed to refresh authentication tokens: \(error.localizedDescription)")
            // Only a refused grant ends the session. A refused proof or nonce leaves the refresh token usable.
            // So does a session whose install has to attest a new key: its tokens stay tied to the old one.
            if error.code == OIDErrorCodeOAuthToken.invalidGrant.rawValue || Self.needsNewAttestedKey(error) {
                authState.update(withAuthorizationError: error)
            }
            throw error
        }
    }
}
