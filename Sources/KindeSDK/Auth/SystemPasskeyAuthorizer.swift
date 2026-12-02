import AuthenticationServices
import UIKit

/// Runs the passkey prompt with AuthenticationServices
@available(iOS 16.0, *)
final class SystemPasskeyAuthorizer: PasskeyAuthorizing {

    func assertion(options: PasskeyAssertionOptions) async throws -> PasskeyAssertionResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: options.rpId)
        let request = provider.createCredentialAssertionRequest(challenge: options.challenge)
        if let userVerification = options.userVerification {
            request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: userVerification)
        }
        if !options.allowCredentials.isEmpty {
            request.allowedCredentials = options.allowCredentials.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }

        let authorization = try await perform(request)
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            throw PasskeyError.invalidResponse
        }
        return PasskeyAssertionResult(credentialId: credential.credentialID,
                                      clientDataJSON: credential.rawClientDataJSON,
                                      authenticatorData: credential.rawAuthenticatorData,
                                      signature: credential.signature,
                                      userHandle: credential.userID)
    }

    func registration(options: PasskeyCreationOptions) async throws -> PasskeyRegistrationResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: options.rpId)
        let request = provider.createCredentialRegistrationRequest(challenge: options.challenge,
                                                                   name: options.userName,
                                                                   userID: options.userId)
        request.userVerificationPreference = .required
        if let displayName = options.userDisplayName {
            request.displayName = displayName
        }
        // Earlier systems have no way to exclude credentials. The list also names passkeys on the user's
        // other devices, so it can't be used to refuse the registration here.
        if #available(iOS 17.4, *), !options.excludeCredentials.isEmpty {
            request.excludedCredentials = options.excludeCredentials.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }

        let authorization = try await perform(request)
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
              let attestationObject = credential.rawAttestationObject else {
            throw PasskeyError.invalidResponse
        }
        return PasskeyRegistrationResult(credentialId: credential.credentialID,
                                         clientDataJSON: credential.rawClientDataJSON,
                                         attestationObject: attestationObject)
    }

    @MainActor
    private func perform(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        let keyWindow = UIApplication.shared.connectedScenes
            .flatMap { ($0 as? UIWindowScene)?.windows ?? [] }
            .first { $0.isKeyWindow }
        guard let anchor = keyWindow else {
            throw PasskeyError.noPresentationAnchor
        }
        let prompt = PasskeyPrompt(request: request, anchor: anchor)
        do {
            return try await prompt.run()
        } catch let error as ASAuthorizationError where error.code == .canceled {
            throw PasskeyError.cancelled
        }
    }
}

/// One presentation of the passkey prompt
@available(iOS 16.0, *)
@MainActor
private final class PasskeyPrompt: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let controller: ASAuthorizationController
    private let anchor: ASPresentationAnchor
    private var continuation: CheckedContinuation<ASAuthorization, Error>?

    init(request: ASAuthorizationRequest, anchor: ASPresentationAnchor) {
        self.controller = ASAuthorizationController(authorizationRequests: [request])
        self.anchor = anchor
    }

    func run() async throws -> ASAuthorization {
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                controller.delegate = self
                controller.presentationContextProvider = self
                controller.performRequests()
            }
        } onCancel: {
            Task { @MainActor in
                self.controller.cancel()
            }
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        return anchor
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        continuation?.resume(returning: authorization)
        continuation = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        continuation?.resume(throwing: error)
        continuation = nil
    }
}
