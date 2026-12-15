import Foundation

/// A passkey that was added to the signed-in user's account
public struct RegisteredPasskey: Decodable, Equatable {
    /// The passkey id
    public let id: String
    /// `multi_device` if the passkey can sync to the user's other devices, `single_device` if it stays on this one
    public let credentialDeviceType: String
    /// Whether the passkey is synced now
    public let credentialBackedUp: Bool

    public init(id: String, credentialDeviceType: String, credentialBackedUp: Bool) {
        self.id = id
        self.credentialDeviceType = credentialDeviceType
        self.credentialBackedUp = credentialBackedUp
    }

    enum CodingKeys: String, CodingKey {
        case id
        case credentialDeviceType = "credential_device_type"
        case credentialBackedUp = "credential_backed_up"
    }
}
