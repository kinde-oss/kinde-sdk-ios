import Foundation

/// Configuration for the Kinde authentication service
public struct Config: Decodable {
    let issuer: String
    let clientId: String
    let redirectUri: String
    let postLogoutRedirectUri: String
    let scope: String
    let audience: String?
    let authorizationFlowTimeout: TimeInterval?
    /// Bind the user's tokens to a key that never leaves the device (DPoP). Off unless set to `true`.
    let useDPoP: Bool?
    /// Prove to Kinde that requests come from a genuine build of the app on a real device (App Attest).
    /// Off unless set to `true`. It binds the user's tokens as `useDPoP` does.
    let useAppAttestation: Bool?

    /// Are the user's tokens to be bound to the install's DPoP key?
    var bindsTokens: Bool {
        return useDPoP == true || useAppAttestation == true
    }
    
    public init(issuer: String, clientId: String, redirectUri: String,
                postLogoutRedirectUri: String, scope: String, audience: String?,
                authorizationFlowTimeout: TimeInterval? = nil,
                useDPoP: Bool? = nil,
                useAppAttestation: Bool? = nil) {
        self.issuer = issuer
        self.clientId = clientId
        self.redirectUri = redirectUri
        self.postLogoutRedirectUri = postLogoutRedirectUri
        self.scope = scope
        self.audience = audience
        self.authorizationFlowTimeout = authorizationFlowTimeout
        self.useDPoP = useDPoP
        self.useAppAttestation = useAppAttestation
    }

    private static let defaultAuthorizationFlowTimeout: TimeInterval = 120

    public func getAuthorizationFlowTimeout() -> TimeInterval {
        guard let timeout = self.authorizationFlowTimeout, 
              timeout.isFinite, 
              timeout > 0 else {
            return Self.defaultAuthorizationFlowTimeout
        }
        return timeout
    }
    
    /// Get the configured Issuer URL, or `nil` if it is missing or malformed
    public func getIssuerUrl() -> URL? {
        guard let url = URL(string: self.issuer) else {
            return nil
        }
        return url
    }
     
    /// Get the configured Redirect URL, or `nil` if it is missing or malformed
    func getRedirectUrl() -> URL? {
        guard let url = URL(string: self.redirectUri) else {
            return nil
        }
        return url
    }
    
    /// Get the configured Post Logout Redirect URL, or `nil` if it is missing or malformed
    func getPostLogoutRedirectUrl() -> URL? {
        guard let url = URL(string: self.postLogoutRedirectUri) else {
            return nil
        }
        return url
    }
    
    /// Load configuration from bundled source file: (default) `KindeAuth.plist` or `kinde-auth.json`
    static func initialize(fileName: String) -> Config? {
        do {
            var configFilePath: String = ""
            let cleanedFileName = fileName.replacingOccurrences(of: ".json", with: "")
            for bundle in Bundle.allBundles {
                if let resourcePath = bundle.path(forResource: cleanedFileName, ofType: "json") {
                    configFilePath = resourcePath
                    break
                }
            }
            let jsonString = try String(contentsOfFile: configFilePath)
            let jsonData = jsonString.data(using: .utf8) ?? Data()
            let decoder = JSONDecoder()
            let config = try decoder.decode(Config.self, from: jsonData)
            if URLComponents(string: config.issuer) != nil {
                return config
            } else {
                return loadFromPlist()
            }
        } catch {
            return loadFromPlist()
        }
    }
    
    private static func loadFromPlist() -> Config? {
        var configFilePath: String = ""
        for bundle in Bundle.allBundles {
            if let resourcePath = bundle.path(forResource: "KindeAuth", ofType: "plist") {
                configFilePath = resourcePath
                break
            }
        }
        guard configFilePath.count > 0,
              let values = NSDictionary(contentsOfFile: configFilePath) as? [String: Any] else {
                return nil
        }
        
        guard let issuer = values["Issuer"] as? String,
              let clientId = values["ClientId"] as? String,
              let redirectUri = values["RedirectUri"] as? String,
              let postLogoutRedirectUri = values["PostLogoutRedirectUri"] as? String,
              let scope = values["Scope"] as? String else {
                return nil
            }
        let audience = values["Audience"] as? String
        let timeout = values["AuthorizationFlowTimeout"] as? TimeInterval
        return Config(issuer: issuer,
                      clientId: clientId,
                      redirectUri: redirectUri,
                      postLogoutRedirectUri: postLogoutRedirectUri,
                      scope: scope,
                      audience: audience,
                      authorizationFlowTimeout: timeout,
                      useDPoP: values["UseDPoP"] as? Bool,
                      useAppAttestation: values["UseAppAttestation"] as? Bool)
    }
}
