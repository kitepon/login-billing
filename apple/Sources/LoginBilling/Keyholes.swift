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
        // 1.48: counted in UTF-16 code units, as the other parts count
        guard !appId.isEmpty, appId.utf16.count <= maxAppId, !appId.contains("\n") else { throw LoginBillingError(code: "bad_request") }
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

    /// The order n of P-256 (big-endian) and n / 2 rounded down.
    private static let order: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                         0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51]
    private static let halfOrder: [UInt8] = {
        var out = [UInt8](repeating: 0, count: 32), carry: UInt8 = 0
        for i in 0..<32 { out[i] = (order[i] >> 1) | carry; carry = order[i] << 7 }
        return out
    }()

    /// 1.48: s of a 64-byte r || s is at most n / 2.
    static func isLowS(_ raw: Data) -> Bool { raw.count == 64 && !halfOrder.lexicographicallyPrecedes(Array(raw.suffix(32))) }

    /// 1.48: a 64-byte r || s with s above n / 2 gets n - s, so one text has one signature form.
    static func lowS(_ raw: Data) -> Data {
        guard raw.count == 64, !isLowS(raw) else { return raw }
        var s = [UInt8](raw.suffix(32)), borrow = 0
        for i in stride(from: 31, through: 0, by: -1) {
            var d = Int(order[i]) - Int(s[i]) - borrow
            borrow = d < 0 ? 1 : 0
            if d < 0 { d += 256 }
            s[i] = UInt8(d)
        }
        return Data(raw.prefix(32)) + Data(s)
    }

    /// ECDSA P-256 / SHA-256 as 64-byte r || s (CryptoKit's rawRepresentation), low s, base64url: the one place r || s is built.
    static func sign(_ text: String, with key: P256.Signing.PrivateKey) throws -> String {
        Binding.b64u(lowS(try key.signature(for: Data(text.utf8)).rawRepresentation))
    }

    /// 1.48 K1: the nonce of a reply that carries an add: the plain "lbp2" nonce of the request id, bound to the signer's 65 point bytes.
    static func addNonce(id: String, signer point: Data) -> String {
        localNonce(prefix: "lbp2", id: id + "|" + Binding.b64u(Data(SHA256.hash(data: point))))
    }

    /// 1.48 K2: what the QR's h is: the hello's token alone, or token | k | r when the hello has a key. nil when only one of k and r is there.
    static func helloHash(t: String, k: String?, r: String?) -> String? {
        let text: String
        switch (k, r) {
        case (nil, nil): text = t
        case let (k?, r?): text = t + "|" + k + "|" + r
        default: return nil
        }
        return Binding.b64u(Data(SHA256.hash(data: Data(text.utf8))))
    }

    static func publicKey(of key: P256.Signing.PrivateKey) -> String { Binding.b64u(key.publicKey.x963Representation) }

    /// False for any key or signature that is not the 65-byte point / 64-byte r || s in canonical base64url, and for a high s (1.48).
    public static func verify(key: String, text: String, signature: String) -> Bool {
        guard let point = Binding.fromCanonicalB64u(key), point.count == 65, let raw = Binding.fromCanonicalB64u(signature), raw.count == 64, isLowS(raw),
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
        guard let point = Binding.fromCanonicalB64u(key), point.count == 65 else { throw LoginBillingError(code: "bad_request") }
        return try signAdd(appId: appId, key: key, role: role, issued: Int64(issued.timeIntervalSince1970 * 1000), signer: try keys.privateKey())
    }

    /// True when s verifies, under add.signer, over the text rebuilt from the other fields.
    public static func verifyAdd(appId: String, _ add: Add) -> Bool {
        guard Binding.fromCanonicalB64u(add.key)?.count == 65 else { return false } // 1.48: the key it names is canonical too
        return verify(key: add.signer, text: addText(appId: appId, key: add.key, role: add.role, issued: add.issued, signer: add.signer), signature: add.s)
    }
}
