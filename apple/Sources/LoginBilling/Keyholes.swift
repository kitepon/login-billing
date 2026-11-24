import CryptoKit
import Foundation

/// A keyhole's role (contract 1.47, docs/keyholes.md): what the device's own app states. parent: signed in with its own store's provider; child: any other.
public enum KeyholeRole: String, Codable, Equatable, Sendable { case parent, child }

/// The add statement a parent signs after the confirm screen: { key, role, issued, signer, s }.
public struct Add: Codable, Equatable, Sendable {
    public let key: String
    public let role: KeyholeRole
    public let issued: Int64
    public let signer: String
    public let s: String
    public init(key: String, role: KeyholeRole, issued: Int64, signer: String, s: String) {
        self.key = key; self.role = role; self.issued = issued; self.signer = signer; self.s = s
    }
}

/// The text builders, the signature check and the add statement of docs/keyholes.md. Nothing here logs, and no key, signature or nonce goes into an error.
public enum Keyholes {
    static let tag = "lbk1"
    static let maxAppId = 128

    /// The app id is a string the product configures: 1 to 128 characters, no "\n".
    static func validate(appId: String) throws {
        guard !appId.isEmpty, appId.count <= maxAppId, !appId.contains("\n") else { throw LoginBillingError(code: "bad_request") }
    }

    /// The signed text of a request (type `req`); the body hash of an empty body is the hash of the empty string.
    static func requestText(appId: String, key: String, method: String, path: String, body: Data, origin: String, t: Int64, nonce: String) -> String {
        [tag, "req", appId, key, method.uppercased(), path, Binding.b64u(Data(SHA256.hash(data: body))), origin, String(t), nonce].joined(separator: "\n")
    }

    /// The signed text of an add statement (type `add`).
    static func addText(appId: String, key: String, role: KeyholeRole, issued: Int64, signer: String) -> String {
        [tag, "add", appId, key, role.rawValue, String(issued), signer].joined(separator: "\n")
    }

    /// The Login-Billing-Key header value: fields in this order, single spaces.
    static func headerValue(key: String, t: Int64, nonce: String, signature: String) -> String {
        "v1 k=\(key) t=\(t) n=\(nonce) s=\(signature)"
    }

    static func newNonce() -> String {
        var generator = SystemRandomNumberGenerator()
        return Binding.b64u(Data((0..<16).map { _ in UInt8.random(in: 0...255, using: &generator) }))
    }

    /// ECDSA P-256 / SHA-256 as 64-byte r || s, base64url (CryptoKit's rawRepresentation is already r || s).
    static func sign(_ text: String, with key: P256.Signing.PrivateKey) throws -> String {
        Binding.b64u(try key.signature(for: Data(text.utf8)).rawRepresentation)
    }

    static func publicKey(of key: P256.Signing.PrivateKey) -> String { Binding.b64u(key.publicKey.x963Representation) }

    /// False for any key or signature that is not the 65-byte point / 64-byte r || s in base64url.
    public static func verify(key: String, text: String, signature: String) -> Bool {
        guard let point = Binding.fromB64u(key), point.count == 65, let raw = Binding.fromB64u(signature), raw.count == 64,
              let pub = try? P256.Signing.PublicKey(x963Representation: point),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
        return pub.isValidSignature(sig, for: Data(text.utf8))
    }

    static func signAdd(appId: String, key: String, role: KeyholeRole, issued: Int64, signer: P256.Signing.PrivateKey) throws -> Add {
        try validate(appId: appId)
        let pub = publicKey(of: signer)
        return Add(key: key, role: role, issued: issued, signer: pub, s: try sign(addText(appId: appId, key: key, role: role, issued: issued, signer: pub), with: signer))
    }

    /// The parent signs the new device's key (a 65-byte point, base64url) with its own device key after the confirm screen.
    public static func signAdd(appId: String, key: String, role: KeyholeRole, issued: Date = Date(), keys: DeviceKeys) throws -> Add {
        try validate(appId: appId)
        guard let point = Binding.fromB64u(key), point.count == 65 else { throw LoginBillingError(code: "bad_request") }
        return try signAdd(appId: appId, key: key, role: role, issued: Int64(issued.timeIntervalSince1970 * 1000), signer: try keys.privateKey())
    }

    /// True when s verifies, under add.signer, over the text rebuilt from the other fields.
    public static func verifyAdd(appId: String, _ add: Add) -> Bool {
        verify(key: add.signer, text: addText(appId: appId, key: add.key, role: add.role, issued: add.issued, signer: add.signer), signature: add.s)
    }
}
