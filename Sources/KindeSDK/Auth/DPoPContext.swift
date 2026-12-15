import AppAuth
import Foundation

/// Keeps the latest `DPoP-Nonce` the server sent, separately for Kinde's sign-in endpoints and the Account API
final class DPoPNonceStore {
    enum Audience: String, CaseIterable {
        case auth
        case accountAPI
    }

    private let defaults: UserDefaults
    private let keyPrefix: String

    init(defaults: UserDefaults = .standard, keyPrefix: String = "com.kinde.dpop.nonce") {
        self.defaults = defaults
        self.keyPrefix = keyPrefix
    }

    func nonce(for audience: Audience) -> String? {
        return defaults.string(forKey: "\(keyPrefix).\(audience.rawValue)")
    }

    func set(_ nonce: String?, for audience: Audience) {
        defaults.set(nonce, forKey: "\(keyPrefix).\(audience.rawValue)")
    }

    func clear() {
        Audience.allCases.forEach { set(nil, for: $0) }
    }
}

/// Sends requests with a DPoP proof from the install's key
struct DPoPContext {
    static let nonceHeader = "DPoP-Nonce"

    static let clientAttestationHeader = "OAuth-Client-Attestation"

    let keyProvider: DPoPKeyProviding
    let nonces: DPoPNonceStore
    /// When given, requests also carry the install's client attestation
    var attestation: AppAttestationManager?

    /// Send a request with a proof. Every answer's `DPoP-Nonce` is kept for the next request,
    /// and a refusal over the nonce is retried once with the nonce that came with it.
    ///
    /// With app attestation, the request also carries the install's client attestation. A refusal of that
    /// is retried once with a fresh one, and a key Kinde can't use any more is forgotten.
    /// - Parameters:
    ///   - nonce: The nonce to use. When `nil`, the latest nonce kept for the audience is used
    ///   - accessToken: The access token the request sends, if any
    ///   - canResend: Pass `false` for a request whose body can't be sent twice,
    ///     as one with an App Attest assertion. It is then never retried
    ///   - isNonceRefusal: Whether an answer refuses the request over its nonce
    func send(_ request: URLRequest,
              using session: URLSession,
              audience: DPoPNonceStore.Audience,
              nonce: String? = nil,
              accessToken: String? = nil,
              canResend: Bool = true,
              isNonceRefusal: (Data, HTTPURLResponse) -> Bool) async throws -> (data: Data, response: HTTPURLResponse) {
        guard let url = request.url else {
            throw AuthError.invalidURL
        }
        var clientAttestation = await attestation?.attestationToSend()
        var hasRetriedClientAttestation = !canResend
        let key = try keyProvider.key()
        var nonce = nonce ?? nonces.nonce(for: audience)
        var isRetry = !canResend
        while true {
            var request = request
            if let clientAttestation = clientAttestation {
                request.setValue(clientAttestation.value, forHTTPHeaderField: Self.clientAttestationHeader)
            }
            request.setValue(try DPoPProof.make(key: key,
                                                method: request.httpMethod ?? "POST",
                                                url: url,
                                                nonce: nonce,
                                                accessToken: accessToken),
                             forHTTPHeaderField: "DPoP")
            let (data, response) = try await session.data(for: request)
            guard let httpResponse = response as? HTTPURLResponse else {
                throw AuthError.invalidResponse
            }
            let nextNonce = httpResponse.value(forHTTPHeaderField: Self.nonceHeader)
            if let nextNonce = nextNonce {
                nonces.set(nextNonce, for: audience)
            }
            if !isRetry, let nextNonce = nextNonce, isNonceRefusal(data, httpResponse) {
                nonce = nextNonce
                isRetry = true
                continue
            }
            if let attestation = attestation, let refused = clientAttestation {
                switch AppAttestationRefusal.of(data, httpResponse) {
                case .useFresh where !hasRetriedClientAttestation:
                    hasRetriedClientAttestation = true
                    // Without a key any more, the request goes out once more without a client attestation
                    clientAttestation = await attestation.attestationToSend(replacing: refused.value)
                    nonce = nextNonce ?? nonce
                    continue
                case .keyUnusable:
                    // Only the key this request was sent for: the install may have a newer one by now
                    await attestation.forget(keyId: refused.keyId)
                default:
                    break
                }
            }
            return (data, httpResponse)
        }
    }

    /// `use_dpop_nonce` from Kinde's sign-in endpoints
    static func isOAuthNonceRefusal(_ data: Data, _ response: HTTPURLResponse) -> Bool {
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        return response.statusCode == 400 && json?["error"] as? String == "use_dpop_nonce"
    }

    /// `USE_DPOP_NONCE` from the Account API
    static func isAccountAPINonceRefusal(_ data: Data, _ response: HTTPURLResponse) -> Bool {
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let code = (json?["errors"] as? [[String: Any]])?.first?["code"] as? String
        return response.statusCode == 401 && code == "USE_DPOP_NONCE"
    }

    // MARK: - Token endpoint

    /// Send a token request with a proof, and check the ID token as AppAuth does for its own token requests
    /// - Parameters:
    ///   - nonce: The DPoP nonce to use. When `nil`, the latest nonce kept for the sign-in endpoints is used
    ///   - authorizationResponse: For a code exchange, the authorization response the code came from
    ///   - throwsAttestationRefusals: Throw a refusal over app attestation as `AppAttestationError`
    func performTokenRequest(_ tokenRequest: OIDTokenRequest,
                             using session: URLSession,
                             nonce: String? = nil,
                             authorizationResponse: OIDAuthorizationResponse? = nil,
                             throwsAttestationRefusals: Bool = false) async throws -> OIDTokenResponse {
        let (data, response) = try await send(tokenRequest.urlRequest(),
                                              using: session,
                                              audience: .auth,
                                              nonce: nonce,
                                              isNonceRefusal: Self.isOAuthNonceRefusal)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: NSObject & NSCopying]
        guard response.statusCode == 200, let parameters = json else {
            if throwsAttestationRefusals, attestation != nil, let json = json,
               let (error, reason) = AppAttestationRefusal.oauthDetails(json) {
                throw AppAttestationError.server(error: error,
                                                 reason: reason,
                                                 description: json["error_description"] as? String,
                                                 statusCode: response.statusCode)
            }
            if let json = json, json["error"] is String {
                throw OIDErrorUtilities.oAuthError(withDomain: OIDOAuthTokenErrorDomain,
                                                   oAuthResponse: json,
                                                   underlyingError: nil)
            }
            throw OIDErrorUtilities.httpError(withHTTPResponse: response, data: data)
        }
        let tokenResponse = OIDTokenResponse(request: tokenRequest, parameters: parameters)
        try Self.validateIDToken(of: tokenResponse, authorizationResponse: authorizationResponse)
        return tokenResponse
    }

    private static func validateIDToken(of tokenResponse: OIDTokenResponse,
                                        authorizationResponse: OIDAuthorizationResponse?) throws {
        guard let idTokenString = tokenResponse.idToken else {
            return
        }
        guard let idToken = OIDIDToken(idTokenString: idTokenString) else {
            throw OIDErrorUtilities.error(with: .idTokenParsingError,
                                          underlyingError: nil,
                                          description: "ID Token parsing failed")
        }
        func invalid(_ description: String) -> Error {
            return OIDErrorUtilities.error(with: .idTokenFailedValidationError,
                                           underlyingError: nil,
                                           description: description)
        }
        let request = tokenResponse.request
        if let issuer = request.configuration.issuer, idToken.issuer != issuer {
            throw invalid("Issuer mismatch")
        }
        let audience = idToken.audience.compactMap { $0 as? String }
        if !audience.contains(request.clientID), idToken.claims["azp"] as? String != request.clientID {
            throw invalid("Audience mismatch")
        }
        if idToken.expiresAt.timeIntervalSinceNow < 0 {
            throw invalid("ID Token expired")
        }
        if abs(idToken.issuedAt.timeIntervalSinceNow) > 600 {
            throw invalid("Issued at time is more than 600 seconds before or after the current time")
        }
        if request.grantType == OIDGrantTypeAuthorizationCode,
           let nonce = authorizationResponse?.request.nonce,
           idToken.nonce != nonce {
            throw invalid("Nonce mismatch")
        }
    }
}
