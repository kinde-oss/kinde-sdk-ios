import Foundation

/// Errors from native passkey sign-in and in-app passkey registration
public enum PasskeyError: Error, Equatable {
    /// The sign-in needs the browser, for example for MFA or choosing an organization.
    /// Fall back to the browser sign-in with `login()`.
    case redirectToWeb
    /// The passkey prompt was dismissed before a passkey was used or created
    case cancelled
    /// Kinde refused the request. `code` is the `error` of a sign-in response,
    /// or the `code` of a passkey registration response, when the response carries one.
    case server(code: String?, description: String?, statusCode: Int)
    /// The response from Kinde, or the result of the passkey prompt, was not in the expected format
    case invalidResponse
    /// There is no window to present the passkey prompt from
    case noPresentationAnchor
}

extension PasskeyError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .redirectToWeb:
            return NSLocalizedString(
                "This sign-in needs the browser.",
                comment: "Redirect To Web"
            )
        case .cancelled:
            return NSLocalizedString(
                "The passkey prompt was cancelled.",
                comment: "Passkey Prompt Cancelled"
            )
        case .server(let code, let description, let statusCode):
            return NSLocalizedString(
                description ?? "Passkey request failed with status code: \(statusCode)\(code.map { " (\($0))" } ?? "").",
                comment: "Passkey Server Error"
            )
        case .invalidResponse:
            return NSLocalizedString(
                "Invalid passkey response.",
                comment: "Invalid Passkey Response"
            )
        case .noPresentationAnchor:
            return NSLocalizedString(
                "No window is available to present the passkey prompt.",
                comment: "No Presentation Anchor"
            )
        }
    }
}
