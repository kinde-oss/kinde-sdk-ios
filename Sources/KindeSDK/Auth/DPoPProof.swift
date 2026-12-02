import CryptoKit
import Foundation

enum Base64URL {
    static func encode(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ value: String) -> Data? {
        let base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padded = base64.padding(toLength: ((base64.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
        return Data(base64Encoded: padded)
    }
}

/// A DPoP proof (RFC 9449): a compact JWS, newly signed for every request
enum DPoPProof {
    /// - Parameters:
    ///   - key: The install's DPoP key
    ///   - method: The HTTP method of the request
    ///   - url: The request URL. Its query and fragment are left out of the proof
    ///   - nonce: The server's nonce, where one is expected
    ///   - accessToken: The access token the request sends, if any
    static func make(key: DPoPKey,
                     method: String = "POST",
                     url: URL,
                     nonce: String?,
                     accessToken: String?,
                     now: Date = Date()) throws -> String {
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        components?.query = nil
        components?.fragment = nil

        let header: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk]
        var claims: [String: Any] = [
            "jti": UUID().uuidString,
            "htm": method,
            "htu": components?.url?.absoluteString ?? url.absoluteString,
            "iat": Int(now.timeIntervalSince1970)
        ]
        if let nonce = nonce {
            claims["nonce"] = nonce
        }
        if let accessToken = accessToken {
            claims["ath"] = Base64URL.encode(Data(SHA256.hash(data: Data(accessToken.utf8))))
        }

        let signingInput = try Base64URL.encode(JSONSerialization.data(withJSONObject: header, options: [.sortedKeys]))
            + "."
            + Base64URL.encode(JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys, .withoutEscapingSlashes]))
        let signature = try key.signature(for: Data(signingInput.utf8))
        return signingInput + "." + Base64URL.encode(signature)
    }
}
