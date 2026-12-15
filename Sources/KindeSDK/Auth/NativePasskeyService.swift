import Foundation

/// What the passkey prompt needs to sign in, from `webauthn.publicKey`
struct PasskeyAssertionOptions: Equatable {
    let rpId: String
    let challenge: Data
    let userVerification: String?
    let allowCredentials: [Data]
}

/// What the passkey prompt needs to create a passkey, from `public_key`
struct PasskeyCreationOptions: Equatable {
    let rpId: String
    let challenge: Data
    let userId: Data
    let userName: String
    let userDisplayName: String?
    let excludeCredentials: [Data]
}

/// The result of a sign-in passkey prompt
struct PasskeyAssertionResult {
    let credentialId: Data
    let clientDataJSON: Data
    let authenticatorData: Data
    let signature: Data
    let userHandle: Data?
}

/// The result of a passkey creation prompt
struct PasskeyRegistrationResult {
    let credentialId: Data
    let clientDataJSON: Data
    let attestationObject: Data
}

/// The result of a native sign-in
struct NativeAuthorization {
    /// The authorization code to exchange for tokens
    let code: String
    /// The `DPoP-Nonce` for the code exchange, when the sign-in is bound to a DPoP key
    let dpopNonce: String?
}

/// Runs the platform's passkey prompt
@available(iOS 16.0, *)
protocol PasskeyAuthorizing {
    func assertion(options: PasskeyAssertionOptions) async throws -> PasskeyAssertionResult
    func registration(options: PasskeyCreationOptions) async throws -> PasskeyRegistrationResult
}

/// The requests of native passkey sign-in and in-app passkey registration
@available(iOS 16.0, *)
final class NativePasskeyService {
    private let baseUrl: URL
    private let clientId: String
    private let session: URLSession
    private let authorizer: PasskeyAuthorizing

    init(baseUrl: URL, clientId: String, session: URLSession, authorizer: PasskeyAuthorizing) {
        self.baseUrl = baseUrl
        self.clientId = clientId
        self.session = session
        self.authorizer = authorizer
    }

    // MARK: - Sign-in

    /// Start the sign-in, run the passkey prompt and finish the sign-in
    /// - Parameters:
    ///   - parameters: The authorization parameters, as for `/oauth2/auth`
    ///   - dpop: When given, both requests carry a DPoP proof, which binds the sign-in to the install's key
    func authorizationCode(parameters: [String: String], dpop: DPoPContext? = nil) async throws -> NativeAuthorization {
        let url = baseUrl.appendingPathComponent("oauth2/authorize_challenge")

        let (startJson, startStatus, startNonce) = try await post(url: url, form: parameters, dpop: dpop, nonce: nil)
        guard startStatus == 403, startJson["error"] as? String == "insufficient_authorization" else {
            throw Self.signInError(json: startJson, statusCode: startStatus)
        }
        guard let authSession = startJson["auth_session"] as? String,
              let webauthn = startJson["webauthn"] as? [String: Any],
              let publicKey = webauthn["publicKey"] as? [String: Any],
              let rpId = publicKey["rpId"] as? String,
              let challenge = (publicKey["challenge"] as? String).flatMap(Self.base64urlDecode) else {
            throw PasskeyError.invalidResponse
        }
        let options = PasskeyAssertionOptions(rpId: rpId,
                                              challenge: challenge,
                                              userVerification: publicKey["userVerification"] as? String,
                                              allowCredentials: Self.credentialIds(publicKey["allowCredentials"]))

        let assertion = try await authorizer.assertion(options: options)

        var response = [
            "clientDataJSON": Self.base64urlEncode(assertion.clientDataJSON),
            "authenticatorData": Self.base64urlEncode(assertion.authenticatorData),
            "signature": Self.base64urlEncode(assertion.signature)
        ]
        if let userHandle = assertion.userHandle {
            response["userHandle"] = Self.base64urlEncode(userHandle)
        }
        let credentialId = Self.base64urlEncode(assertion.credentialId)
        let credential: [String: Any] = [
            "id": credentialId,
            "rawId": credentialId,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": response,
            "clientExtensionResults": [String: Any]()
        ]
        let credentialJson = String(decoding: try JSONSerialization.data(withJSONObject: credential), as: UTF8.self)

        var finishForm = [
            "client_id": clientId,
            "auth_session": authSession,
            "webauthn_assertion": credentialJson
        ]
        // An attested app also signs the sign-in's nonce with its App Attest key
        var hasAppAttestAssertion = false
        if let startNonce = startNonce, let fields = try await dpop?.attestation?.assertionFields(challenge: startNonce) {
            finishForm.merge(fields) { _, new in new }
            hasAppAttestAssertion = true
        }
        // The finish proof carries the nonce of the start's answer
        let (finishJson, finishStatus, finishNonce) = try await post(url: url, form: finishForm, dpop: dpop, nonce: startNonce,
                                                                     canResend: !hasAppAttestAssertion)
        guard finishStatus == 200, let code = finishJson["authorization_code"] as? String, !code.isEmpty else {
            throw Self.signInError(json: finishJson, statusCode: finishStatus)
        }
        return NativeAuthorization(code: code, dpopNonce: finishNonce)
    }

    // MARK: - Registration

    /// Get the creation options, run the passkey prompt, then verify and save the passkey
    /// - Parameters:
    ///   - accessToken: Gives the signed-in user's current access token. It is asked for before each call,
    ///     because the token can expire while the passkey prompt is open.
    ///   - dpop: Given when the access token is bound to the install's DPoP key. It is asked for with each token.
    func registerPasskey(accessToken: () async throws -> String,
                         dpop: @autoclosure () -> DPoPContext? = nil) async throws -> RegisteredPasskey {
        let optionsUrl = baseUrl.appendingPathComponent("account_api/v1/passkeys/registration/options")
        let (optionsData, optionsResponse) = try await post(url: optionsUrl, json: [:], accessToken: try await accessToken(), dpop: dpop())
        guard (200 ... 299).contains(optionsResponse.statusCode) else {
            throw Self.registrationError(data: optionsData, response: optionsResponse)
        }
        guard let optionsJson = Self.jsonObject(optionsData),
              let registrationSession = optionsJson["registration_session"] as? String,
              let publicKey = optionsJson["public_key"] as? [String: Any],
              let rpId = (publicKey["rp"] as? [String: Any])?["id"] as? String,
              let user = publicKey["user"] as? [String: Any],
              let userId = (user["id"] as? String).flatMap(Self.base64urlDecode),
              let userName = user["name"] as? String,
              let challengeString = publicKey["challenge"] as? String,
              let challenge = Self.base64urlDecode(challengeString) else {
            throw PasskeyError.invalidResponse
        }
        let options = PasskeyCreationOptions(rpId: rpId,
                                             challenge: challenge,
                                             userId: userId,
                                             userName: userName,
                                             userDisplayName: user["displayName"] as? String,
                                             excludeCredentials: Self.credentialIds(publicKey["excludeCredentials"]))

        let registration = try await authorizer.registration(options: options)

        let credentialId = Self.base64urlEncode(registration.credentialId)
        var body: [String: Any] = [
            "registration_session": registrationSession,
            "credential": [
                "id": credentialId,
                "rawId": credentialId,
                "type": "public-key",
                "authenticatorAttachment": "platform",
                "response": [
                    "clientDataJSON": Self.base64urlEncode(registration.clientDataJSON),
                    "attestationObject": Self.base64urlEncode(registration.attestationObject)
                ],
                "clientExtensionResults": [String: Any]()
            ] as [String: Any]
        ]
        // The token and whether it is bound are asked for again: the first token can expire, and a sign-in
        // can replace the tokens, while the passkey prompt is open
        let verifyToken = try await accessToken()
        let verifyDPoP = dpop()
        // An attested app also signs the passkey's challenge with its App Attest key
        var hasAppAttestAssertion = false
        if let fields = try await verifyDPoP?.attestation?.assertionFields(challenge: challengeString) {
            body.merge(fields) { _, new in new }
            hasAppAttestAssertion = true
        }
        let verifyUrl = baseUrl.appendingPathComponent("account_api/v1/passkeys/registration/verify")
        let (verifyData, verifyResponse) = try await post(url: verifyUrl, json: body, accessToken: verifyToken, dpop: verifyDPoP,
                                                          canResend: !hasAppAttestAssertion)
        guard (200 ... 299).contains(verifyResponse.statusCode) else {
            throw Self.registrationError(data: verifyData, response: verifyResponse)
        }
        do {
            return try JSONDecoder().decode(RegisteredPasskey.self, from: verifyData)
        } catch {
            throw PasskeyError.invalidResponse
        }
    }

    // MARK: - Requests

    private func post(url: URL, form: [String: String], dpop: DPoPContext?, nonce: String?,
                      canResend: Bool = true) async throws
        -> (json: [String: Any], statusCode: Int, dpopNonce: String?) {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(Self.formEncode(form).utf8)

        let data: Data
        let response: HTTPURLResponse
        if let dpop = dpop {
            (data, response) = try await dpop.send(request,
                                                   using: session,
                                                   audience: .auth,
                                                   nonce: nonce,
                                                   canResend: canResend,
                                                   isNonceRefusal: DPoPContext.isOAuthNonceRefusal)
        } else {
            (data, response) = try await send(request)
        }
        guard let json = Self.jsonObject(data) else {
            throw Self.signInError(json: [:], statusCode: response.statusCode)
        }
        if let (error, reason) = AppAttestationRefusal.details(data, response) {
            throw AppAttestationError.server(error: error,
                                             reason: reason,
                                             description: json["error_description"] as? String,
                                             statusCode: response.statusCode)
        }
        return (json, response.statusCode, response.value(forHTTPHeaderField: DPoPContext.nonceHeader))
    }

    private func post(url: URL, json: [String: Any], accessToken: String, dpop: DPoPContext?,
                      canResend: Bool = true) async throws
        -> (data: Data, response: HTTPURLResponse) {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("\(dpop == nil ? "Bearer" : "DPoP") \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try JSONSerialization.data(withJSONObject: json)
        guard let dpop = dpop else {
            return try await send(request)
        }
        return try await dpop.send(request,
                                   using: session,
                                   audience: .accountAPI,
                                   accessToken: accessToken,
                                   canResend: canResend,
                                   isNonceRefusal: DPoPContext.isAccountAPINonceRefusal)
    }

    private func send(_ request: URLRequest) async throws -> (data: Data, response: HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw PasskeyError.invalidResponse
        }
        return (data, httpResponse)
    }

    // MARK: - Errors

    private static func signInError(json: [String: Any], statusCode: Int) -> PasskeyError {
        guard let error = json["error"] as? String else {
            return (200 ... 299).contains(statusCode)
                ? .invalidResponse
                : .server(code: nil, description: nil, statusCode: statusCode)
        }
        if error == "redirect_to_web" {
            return .redirectToWeb
        }
        return .server(code: error, description: json["error_description"] as? String, statusCode: statusCode)
    }

    private static func registrationError(data: Data, response: HTTPURLResponse) -> Error {
        let first = (jsonObject(data)?["errors"] as? [[String: Any]])?.first
        if let (error, reason) = AppAttestationRefusal.details(data, response) {
            return AppAttestationError.server(error: error,
                                              reason: reason,
                                              description: first?["message"] as? String,
                                              statusCode: response.statusCode)
        }
        return PasskeyError.server(code: first?["code"] as? String,
                                   description: first?["message"] as? String,
                                   statusCode: response.statusCode)
    }

    // MARK: - Encoding

    private static func jsonObject(_ data: Data) -> [String: Any]? {
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func credentialIds(_ descriptors: Any?) -> [Data] {
        guard let descriptors = descriptors as? [[String: Any]] else {
            return []
        }
        return descriptors.compactMap { ($0["id"] as? String).flatMap(base64urlDecode) }
    }

    private static let formAllowedCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    static func formEncode(_ parameters: [String: String]) -> String {
        func escape(_ value: String) -> String {
            return value.addingPercentEncoding(withAllowedCharacters: formAllowedCharacters) ?? value
        }
        return parameters
            .sorted { $0.key < $1.key }
            .map { "\(escape($0.key))=\(escape($0.value))" }
            .joined(separator: "&")
    }

    static func base64urlEncode(_ data: Data) -> String {
        return Base64URL.encode(data)
    }

    static func base64urlDecode(_ value: String) -> Data? {
        return Base64URL.decode(value)
    }
}
