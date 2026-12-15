import CryptoKit
import DeviceCheck
import Foundation

/// Errors from app attestation
public enum AppAttestationError: Error, Equatable {
    /// Kinde refused a request over app attestation. `error` is the response's `error`
    /// (or the `code` of a passkey registration response), and `reason` its `kinde_reason`, when given.
    case server(error: String?, reason: String?, description: String?, statusCode: Int)
    /// The response from Kinde was not in the expected format
    case invalidResponse

    /// Kinde can't use the install's key any more: a new key has to be attested, and the user signed in again
    var needsNewKey: Bool {
        guard case .server(_, let reason, _, _) = self, let reason = reason else {
            return false
        }
        return AppAttestationRefusal.keyReasons.contains(reason)
    }
}

extension AppAttestationError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .server(let error, let reason, let description, let statusCode):
            let detail = [error, reason].compactMap { $0 }.joined(separator: ", ")
            return NSLocalizedString(
                description ?? "App attestation failed with status code: \(statusCode)\(detail.isEmpty ? "" : " (\(detail))").",
                comment: "App Attestation Server Error"
            )
        case .invalidResponse:
            return NSLocalizedString(
                "Invalid app attestation response.",
                comment: "Invalid App Attestation Response"
            )
        }
    }
}

/// How a refusal over app attestation is to be handled
enum AppAttestationRefusal: Equatable {
    /// The client attestation has expired or didn't verify: get a fresh one and retry once
    case useFresh
    /// The key the client attestation names can't be used any more
    case keyUnusable

    static let keyReasons: Set<String> = ["key_unusable", "app_changed", "key_bound_to_other_user"]

    /// What a response says about app attestation, from Kinde's sign-in endpoints or the Account API
    static func details(_ data: Data, _ response: HTTPURLResponse) -> (error: String, reason: String?)? {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        if json["error"] is String {
            return oauthDetails(json)
        }
        // The Account API names the reason in the WWW-Authenticate header
        guard let code = (json["errors"] as? [[String: Any]])?.first?["code"] as? String,
              code == "ATTESTATION_REQUIRED" || code == "ATTESTATION_INVALID" else {
            return nil
        }
        let parameters = authenticateParameters(response.value(forHTTPHeaderField: "WWW-Authenticate"))
        if parameters["error"] == "use_fresh_attestation" {
            return ("use_fresh_attestation", parameters["kinde_reason"])
        }
        return (code, parameters["kinde_reason"])
    }

    /// What an error response of Kinde's sign-in endpoints says about app attestation
    static func oauthDetails(_ json: [String: Any]) -> (error: String, reason: String?)? {
        guard let error = json["error"] as? String else {
            return nil
        }
        let reason = json["kinde_reason"] as? String
        if error == "use_fresh_attestation" || error == "invalid_client_attestation" {
            return (error, reason)
        }
        if error == "invalid_grant", let reason = reason, keyReasons.contains(reason) {
            return (error, reason)
        }
        return nil
    }

    static func of(_ data: Data, _ response: HTTPURLResponse) -> AppAttestationRefusal? {
        guard let (error, reason) = details(data, response) else {
            return nil
        }
        if error == "use_fresh_attestation" || reason == "jwt_rejected" {
            return .useFresh
        }
        if let reason = reason, keyReasons.contains(reason) {
            return .keyUnusable
        }
        // The token's install attested, but its attestation no longer holds
        if error == "ATTESTATION_INVALID", response.statusCode == 403 {
            return .keyUnusable
        }
        return nil
    }

    /// The `name="value"` parameters of a `WWW-Authenticate` header
    static func authenticateParameters(_ header: String?) -> [String: String] {
        guard let header = header,
              let expression = try? NSRegularExpression(pattern: #"([A-Za-z_]+)="([^"]*)""#) else {
            return [:]
        }
        var parameters: [String: String] = [:]
        let range = NSRange(header.startIndex..., in: header)
        for match in expression.matches(in: header, range: range) {
            if let name = Range(match.range(at: 1), in: header), let value = Range(match.range(at: 2), in: header) {
                parameters[String(header[name])] = String(header[value])
            }
        }
        return parameters
    }
}

/// The platform's App Attest service
protocol AppAttestProviding {
    var isSupported: Bool { get }
    /// Make an App Attest key and return its `keyId`
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

struct SystemAppAttestProvider: AppAttestProviding {
    var isSupported: Bool {
        return DCAppAttestService.shared.isSupported
    }

    func generateKey() async throws -> String {
        return try await DCAppAttestService.shared.generateKey()
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        return try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        return try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
    }
}

/// What the install keeps about its attested key
struct AppAttestationState: Codable, Equatable {
    /// The application the key is registered with
    var clientId: String
    /// The App Attest key
    var keyId: String
    var keyHandle: String
    var clientAttestation: String?
    /// When to get a fresh client attestation
    var refreshAt: Date?
    /// The challenge to sign for the next client attestation. Each can be used once
    var assertionChallenge: String?
    var assertionChallengeExpiresAt: Date?
}

/// A key that is attested but not registered with Kinde yet. Kinde may be unable to register it for a while,
/// and then the same key and challenge are sent again: a key can't be attested twice.
struct PendingAppAttestKey: Codable, Equatable {
    var clientId: String
    var keyId: String
    var keyChallenge: String
    var attestationObject: Data
    /// When the challenge runs out
    var expiresAt: Date
}

/// Keeps the attested key's state for this install. An App Attest key doesn't survive a reinstall,
/// so its state is kept where a reinstall clears it too.
final class AppAttestationStore {
    private let defaults: UserDefaults
    private let key: String

    init(defaults: UserDefaults = .standard, key: String = "com.kinde.appAttestation.state") {
        self.defaults = defaults
        self.key = key
    }

    var state: AppAttestationState? {
        get {
            return defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(AppAttestationState.self, from: $0) }
        }
        set {
            defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: key)
        }
    }

    var pendingKey: PendingAppAttestKey? {
        get {
            return defaults.data(forKey: "\(key).pending").flatMap { try? JSONDecoder().decode(PendingAppAttestKey.self, from: $0) }
        }
        set {
            defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "\(key).pending")
        }
    }
}

/// Attests the install's key with Kinde and keeps its client attestation fresh.
/// Its operations run one at a time: App Attest assertions must be made one at a time,
/// and each `assertion_challenge` can be used once.
final class AppAttestationManager {
    private let baseUrl: URL
    private let clientId: String
    private let provider: AppAttestProviding
    private let store: AppAttestationStore
    /// The DPoP context for the attestation endpoints. It sends no client attestation.
    private let dpop: () -> DPoPContext
    private let session: () -> URLSession
    /// Is a user signed in with tokens bound to the install's DPoP key?
    private let hasBoundSession: () -> Bool
    private let log: (String) -> Void
    private let now: () -> Date

    private let lock = NSLock()
    private var tail: Task<Void, Never>?
    /// Kinde asked not to be sent attestation requests before this time
    private var notBefore: Date?

    init(baseUrl: URL,
         clientId: String,
         provider: AppAttestProviding,
         store: AppAttestationStore,
         dpop: @escaping () -> DPoPContext,
         session: @escaping () -> URLSession,
         hasBoundSession: @escaping () -> Bool,
         log: @escaping (String) -> Void,
         now: @escaping () -> Date = Date.init) {
        self.baseUrl = baseUrl
        self.clientId = clientId
        self.provider = provider
        self.store = store
        self.dpop = dpop
        self.session = session
        self.hasBoundSession = hasBoundSession
        self.log = log
        self.now = now
    }

    // MARK: - Operations

    /// Attest a key for this install, unless it has one. Does nothing where App Attest isn't available,
    /// such as the simulator.
    func prepare() async throws {
        try await serialized { try await self.registerKeyIfNeeded() }
    }

    /// The client attestation to send, fresh if the kept one is about to expire. `nil` when the install has no key.
    /// - Parameter replacing: A client attestation Kinde has just refused. A fresh one is fetched unless that
    ///   has already happened.
    func clientAttestation(replacing refused: String? = nil) async -> String? {
        return await attestationToSend(replacing: refused)?.value
    }

    /// The client attestation to send, with the App Attest key it is for
    func attestationToSend(replacing refused: String? = nil) async -> (value: String, keyId: String)? {
        let state = try? await serialized { () -> AppAttestationState? in
            guard let state = self.currentState else {
                return nil
            }
            if let clientAttestation = state.clientAttestation, clientAttestation != refused,
               let refreshAt = state.refreshAt, self.now() < refreshAt {
                return state
            }
            if let notBefore = self.notBefore, self.now() < notBefore {
                return state
            }
            do {
                return try await self.fetchClientAttestation(state)
            } catch {
                // A failure here never signs the user out: the request goes out with what the install has
                self.log("Failed to get a fresh client attestation: \(error.localizedDescription)")
                return self.currentState
            }
        }
        guard let state = state, let value = state.clientAttestation else {
            return nil
        }
        return (value, state.keyId)
    }

    /// The form fields of an App Attest assertion over a challenge. `nil` when the install has no key,
    /// or the assertion can't be made: the request then goes out without one, and Kinde refuses it
    /// if the application requires attestation.
    func assertionFields(challenge: String) async -> [String: String]? {
        return try? await serialized { () -> [String: String]? in
            guard let state = self.currentState else {
                return nil
            }
            do {
                return try await self.assertion(keyId: state.keyId, challenge: challenge)
            } catch {
                self.log("Failed to make an App Attest assertion: \(error.localizedDescription)")
                return nil
            }
        }
    }

    /// Forget the install's key. The next `prepare()` attests a new one.
    /// - Parameter keyId: The key Kinde refused. When the install has a newer key by now, that one is kept
    func forget(keyId: String? = nil) async {
        _ = try? await serialized {
            if let keyId = keyId, let current = self.store.state?.keyId, current != keyId {
                return
            }
            self.store.state = nil
            self.store.pendingKey = nil
        }
    }

    private func serialized<T>(_ operation: @escaping () async throws -> T) async throws -> T {
        return try await enqueue(operation).value
    }

    /// Start an operation once those before it have finished
    private func enqueue<T>(_ operation: @escaping () async throws -> T) -> Task<T, Error> {
        lock.lock()
        defer { lock.unlock() }
        let previous = tail
        let task = Task { () throws -> T in
            await previous?.value
            return try await operation()
        }
        tail = Task { _ = try? await task.value }
        return task
    }

    private var currentState: AppAttestationState? {
        guard let state = store.state, state.clientId == clientId else {
            return nil
        }
        return state
    }

    // MARK: - Registering a key

    private func registerKeyIfNeeded() async throws {
        guard provider.isSupported, currentState == nil else {
            return
        }
        if let notBefore = notBefore, now() < notBefore {
            throw AppAttestationError.server(error: nil, reason: nil, description: nil, statusCode: 429)
        }
        // A key Kinde couldn't register earlier is sent again as it is
        var pending = store.pendingKey.flatMap { $0.clientId == clientId && now() < $0.expiresAt ? $0 : nil }
        if pending == nil {
            store.pendingKey = nil
            // A new App Attest key gets a new DPoP key, unless a signed-in user's tokens are bound to the current one
            if !hasBoundSession() {
                try dpop().keyProvider.reset()
                dpop().nonces.clear()
            }
        }
        var challenge: (value: String, expiresAt: Date)?
        var isRetry = false
        while true {
            let key: PendingAppAttestKey
            if let pending = pending {
                key = pending
            } else {
                let keyChallenge: (value: String, expiresAt: Date)
                if let fresh = challenge {
                    keyChallenge = fresh
                } else {
                    keyChallenge = try await self.keyChallenge()
                }
                let keyId = try await provider.generateKey()
                let thumbprint = try dpop().keyProvider.key().thumbprint
                let clientDataHash = Data(SHA256.hash(data: Data("\(keyChallenge.value).\(thumbprint)".utf8)))
                key = PendingAppAttestKey(clientId: clientId,
                                          keyId: keyId,
                                          keyChallenge: keyChallenge.value,
                                          attestationObject: try await provider.attestKey(keyId, clientDataHash: clientDataHash),
                                          expiresAt: keyChallenge.expiresAt)
                store.pendingKey = key
            }
            pending = nil
            challenge = nil

            let (json, response) = try await post("keys", form: [
                "client_id": clientId,
                "platform": "ios",
                "key_challenge": key.keyChallenge,
                "key_id": key.keyId,
                "attestation_object": key.attestationObject.base64EncodedString()
            ])
            if (200 ... 299).contains(response.statusCode) {
                guard let keyHandle = json["key_handle"] as? String else {
                    throw AppAttestationError.invalidResponse
                }
                var state = AppAttestationState(clientId: clientId, keyId: key.keyId, keyHandle: keyHandle)
                apply(json, to: &state)
                store.state = state
                store.pendingKey = nil
                return
            }
            // Over the limit, in maintenance or at fault: the same key is sent again later
            if response.statusCode == 429 || response.statusCode >= 500 {
                throw Self.error(json, response)
            }
            store.pendingKey = nil
            let reason = json["kinde_reason"] as? String
            if reason == "key_already_registered", let keyHandle = json["key_handle"] as? String {
                store.state = AppAttestationState(clientId: clientId, keyId: key.keyId, keyHandle: keyHandle)
                return
            }
            // A challenge is part of a key's attestation, so each of these needs a new key
            if !isRetry, reason == "key_challenge_invalid", let fresh = json["key_challenge"] as? String {
                challenge = (fresh, now().addingTimeInterval(300))
            } else if !(!isRetry && reason == "key_already_registered") {
                throw Self.error(json, response)
            }
            isRetry = true
        }
    }

    private func keyChallenge() async throws -> (value: String, expiresAt: Date) {
        var request = URLRequest(url: baseUrl.appendingPathComponent("oauth2/app_attestation/challenge"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(Self.formEncode(["client_id": clientId]).utf8)
        let (data, response) = try await session().data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw AppAttestationError.invalidResponse
        }
        let json = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        guard (200 ... 299).contains(httpResponse.statusCode) else {
            holdOff(httpResponse)
            throw Self.error(json, httpResponse)
        }
        guard let keyChallenge = json["key_challenge"] as? String else {
            throw AppAttestationError.invalidResponse
        }
        let lifetime = (json["expires_in"] as? NSNumber)?.doubleValue ?? 300
        return (keyChallenge, now().addingTimeInterval(lifetime))
    }

    /// Keep to the `Retry-After` of an answer that says Kinde is over its limit or unavailable
    private func holdOff(_ response: HTTPURLResponse) {
        guard response.statusCode == 429 || response.statusCode == 503 else {
            return
        }
        let seconds = Self.retryAfter(response.value(forHTTPHeaderField: "Retry-After"), now: now()) ?? 60
        notBefore = now().addingTimeInterval(seconds)
    }

    /// The seconds a `Retry-After` asks to wait: it holds either a number of seconds or an HTTP date
    static func retryAfter(_ value: String?, now: Date) -> TimeInterval? {
        guard let value = value?.trimmingCharacters(in: .whitespaces), !value.isEmpty else {
            return nil
        }
        if let seconds = TimeInterval(value) {
            return seconds >= 0 && seconds.isFinite ? seconds : nil
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return formatter.date(from: value).map { max(0, $0.timeIntervalSince(now)) }
    }

    // MARK: - Getting a fresh client attestation

    /// - Returns: The state with a fresh client attestation, or `nil` when Kinde can't use the key any more
    ///   and it was forgotten
    private func fetchClientAttestation(_ state: AppAttestationState) async throws -> AppAttestationState? {
        var state = state
        var hasRegisteredAgain = false
        var lastError: Error = AppAttestationError.invalidResponse
        for _ in 0 ..< 3 {
            var form = ["client_id": clientId, "key_handle": state.keyHandle]
            if let challenge = state.assertionChallenge,
               state.assertionChallengeExpiresAt.map({ now() < $0 }) ?? true {
                // The challenge is used up by this request, whatever the answer
                state.assertionChallenge = nil
                store.state = state
                form.merge(try await assertion(keyId: state.keyId, challenge: challenge)) { _, new in new }
            }
            let (json, response) = try await post("token", form: form)
            if response.statusCode == 200 {
                guard json["client_attestation"] is String else {
                    throw AppAttestationError.invalidResponse
                }
                apply(json, to: &state)
                store.state = state
                return state
            }
            lastError = Self.error(json, response)
            switch json["kinde_reason"] as? String {
            case "assertion_required", "assertion_rejected":
                // Without a new challenge in the body, the next request asks for one by sending no assertion
                state.assertionChallenge = json["assertion_challenge"] as? String
                state.assertionChallengeExpiresAt = nil
                store.state = state
            case "key_handle_invalid":
                // The key is kept: Kinde gives its handle back when the key is still registered
                guard !hasRegisteredAgain, let keyHandle = try await registeredKeyHandle(keyId: state.keyId) else {
                    store.state = nil
                    return nil
                }
                hasRegisteredAgain = true
                state.keyHandle = keyHandle
                store.state = state
            case "key_unusable", "app_changed", "key_bound_to_other_user":
                store.state = nil
                return nil
            default:
                throw lastError
            }
        }
        throw lastError
    }

    /// Ask Kinde for the handle of a key that is already registered.
    /// - Returns: `nil` when Kinde says the key isn't registered. Throws when Kinde can't say for now.
    private func registeredKeyHandle(keyId: String) async throws -> String? {
        let (json, response) = try await post("keys", form: ["client_id": clientId, "platform": "ios", "key_id": keyId])
        if response.statusCode == 429 || response.statusCode >= 500 {
            throw Self.error(json, response)
        }
        guard json["kinde_reason"] as? String == "key_already_registered" else {
            return nil
        }
        return json["key_handle"] as? String
    }

    private func apply(_ json: [String: Any], to state: inout AppAttestationState) {
        if let keyHandle = json["key_handle"] as? String {
            state.keyHandle = keyHandle
        }
        state.clientAttestation = json["client_attestation"] as? String
        let lifetime = (json["expires_in"] as? NSNumber)?.doubleValue ?? 0
        // Shortly before it expires: 5 minutes, or half its lifetime when that is shorter
        state.refreshAt = now().addingTimeInterval(max(lifetime - 300, lifetime / 2))
        state.assertionChallenge = json["assertion_challenge"] as? String
        // A challenge lasts as long as the client attestation it came with, plus a minute
        state.assertionChallengeExpiresAt = now().addingTimeInterval(lifetime + 60)
    }

    // MARK: - Assertions

    private func assertion(keyId: String, challenge: String) async throws -> [String: String] {
        let clientData = try JSONSerialization.data(withJSONObject: [
            "challenge": challenge,
            "client_id": clientId,
            "jkt": try dpop().keyProvider.key().thumbprint
        ])
        do {
            let assertion = try await provider.generateAssertion(keyId, clientDataHash: Data(SHA256.hash(data: clientData)))
            // The client data is sent as the exact bytes that were hashed
            return ["app_attest_assertion": assertion.base64EncodedString(),
                    "app_attest_client_data": Base64URL.encode(clientData)]
        } catch let error as DCError where error.code == .invalidKey {
            // The App Attest key is gone, as after the app's data was restored to another device
            store.state = nil
            throw error
        }
    }

    // MARK: - Requests

    private func post(_ endpoint: String, form: [String: String]) async throws -> (json: [String: Any], response: HTTPURLResponse) {
        var request = URLRequest(url: baseUrl.appendingPathComponent("oauth2/app_attestation/\(endpoint)"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(Self.formEncode(form).utf8)
        let (data, response) = try await dpop().send(request,
                                                     using: session(),
                                                     audience: .auth,
                                                     isNonceRefusal: DPoPContext.isOAuthNonceRefusal)
        holdOff(response)
        return (((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:], response)
    }

    private static func error(_ json: [String: Any], _ response: HTTPURLResponse) -> AppAttestationError {
        return .server(error: json["error"] as? String,
                       reason: json["kinde_reason"] as? String,
                       description: json["error_description"] as? String,
                       statusCode: response.statusCode)
    }

    private static let formAllowedCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    private static func formEncode(_ parameters: [String: String]) -> String {
        func escape(_ value: String) -> String {
            return value.addingPercentEncoding(withAllowedCharacters: formAllowedCharacters) ?? value
        }
        return parameters
            .sorted { $0.key < $1.key }
            .map { "\(escape($0.key))=\(escape($0.value))" }
            .joined(separator: "&")
    }
}
