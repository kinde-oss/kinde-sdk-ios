import CryptoKit
import Foundation
import Security

/// The key that signs DPoP proofs (ES256)
struct DPoPKey {
    let publicKey: P256.Signing.PublicKey
    private let sign: (Data) throws -> P256.Signing.ECDSASignature

    init(publicKey: P256.Signing.PublicKey, sign: @escaping (Data) throws -> P256.Signing.ECDSASignature) {
        self.publicKey = publicKey
        self.sign = sign
    }

    init(privateKey: P256.Signing.PrivateKey) {
        self.init(publicKey: privateKey.publicKey) { try privateKey.signature(for: $0) }
    }

    init(privateKey: SecureEnclave.P256.Signing.PrivateKey) {
        self.init(publicKey: privateKey.publicKey) { try privateKey.signature(for: $0) }
    }

    func signature(for data: Data) throws -> Data {
        return try sign(data).rawRepresentation
    }

    /// The public key as a JWK
    var jwk: [String: String] {
        // X9.63: 0x04 || X || Y
        let point = publicKey.x963Representation
        return [
            "kty": "EC",
            "crv": "P-256",
            "x": Base64URL.encode(point.subdata(in: 1 ..< 33)),
            "y": Base64URL.encode(point.subdata(in: 33 ..< 65))
        ]
    }

    /// The RFC 7638 thumbprint of the public key
    var thumbprint: String {
        let jwk = self.jwk
        let canonical = #"{"crv":"\#(jwk["crv"] ?? "")","kty":"\#(jwk["kty"] ?? "")","x":"\#(jwk["x"] ?? "")","y":"\#(jwk["y"] ?? "")"}"#
        return Base64URL.encode(Data(SHA256.hash(data: Data(canonical.utf8))))
    }
}

/// Gives the install's DPoP key
protocol DPoPKeyProviding {
    func key() throws -> DPoPKey
    /// Discard the key. The next `key()` makes a new one.
    func reset() throws
}

/// Creates the DPoP key once per install and keeps it on this device.
/// The key lives in the Secure Enclave; the simulator has none, so it uses a software key there.
final class KeychainDPoPKeyProvider: DPoPKeyProviding {
    private let service: String
    private let lock = NSLock()
    private var cached: DPoPKey?

    init(service: String = "\(Bundle.main.bundleIdentifier ?? "com.kinde.KindeAuth").dpopKey") {
        self.service = service
    }

    func key() throws -> DPoPKey {
        lock.lock()
        defer { lock.unlock() }
        if let cached = cached {
            return cached
        }
        // A key that can't be read just now is still there: only a missing key is made
        if let stored = try read(), let key = try? Self.restore(stored) {
            cached = key
            return key
        }
        // No key yet, or one whose stored form can't be used any more, which no later attempt would change
        let (key, representation) = try Self.create()
        try store(representation)
        cached = key
        return key
    }

    func reset() throws {
        lock.lock()
        defer { lock.unlock() }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "Failed to discard the DPoP key"])
        }
        cached = nil
    }

    private static func create() throws -> (DPoPKey, Data) {
        #if targetEnvironment(simulator)
        let privateKey = P256.Signing.PrivateKey()
        return (DPoPKey(privateKey: privateKey), privateKey.rawRepresentation)
        #else
        let privateKey = try SecureEnclave.P256.Signing.PrivateKey()
        return (DPoPKey(privateKey: privateKey), privateKey.dataRepresentation)
        #endif
    }

    private static func restore(_ representation: Data) throws -> DPoPKey {
        #if targetEnvironment(simulator)
        return DPoPKey(privateKey: try P256.Signing.PrivateKey(rawRepresentation: representation))
        #else
        return DPoPKey(privateKey: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: representation))
        #endif
    }

    private var query: [String: Any] {
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: "key",
                kSecAttrSynchronizable as String: false]
    }

    /// - Returns: The stored key, or `nil` when there is none
    private func read() throws -> Data? {
        var query = self.query
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            return result as? Data
        case errSecItemNotFound:
            return nil
        default:
            // For example before the device's first unlock. Making a new key here would replace the stored one.
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "Failed to read the DPoP key"])
        }
    }

    private func store(_ representation: Data) throws {
        SecItemDelete(query as CFDictionary)
        var query = self.query
        query[kSecValueData as String] = representation
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "Failed to store the DPoP key"])
        }
    }
}
