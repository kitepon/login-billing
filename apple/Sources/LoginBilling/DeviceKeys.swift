import CryptoKit
import Foundation

/// The device's key (contract 1.47, docs/keyholes.md "The device's key"): one P-256 key per account, made the first time the device signs in to
/// that account. The private key's rawRepresentation lives in the PassStore (Keychain, this-device-only, in the part's own service by default).
/// Items: "keyhole" = hash of the account the key belongs to, "keyhole:<hash>" = the key. Signing out keeps the key; nothing here logs.
public final class DeviceKeys: @unchecked Sendable {
    private static let current = "keyhole"
    private let store: PassStore
    private let lock = NSLock()

    public init(store: PassStore = KeychainPassStore(service: "dev.kitepon.loginbilling.keyholes")) { self.store = store }

    /// hex(SHA-256(provider + ":" + subject))
    public static func accountHash(provider: String, subject: String) -> String {
        SHA256.hash(data: Data((provider + ":" + subject).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func item(_ hash: String) -> String { Self.current + ":" + hash }

    /// The kept key of the current account, nil when there is none (or the item is not a key).
    private func load() throws -> (hash: String, key: P256.Signing.PrivateKey)? {
        guard let h = try store.read(Self.current), let hash = String(data: h, encoding: .utf8),
              let raw = try store.read(item(hash)), let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
        return (hash, key)
    }

    private func drop() throws {
        if let h = try store.read(Self.current), let hash = String(data: h, encoding: .utf8) { try store.delete(item(hash)) }
        try store.delete(Self.current)
    }

    private func make(_ hash: String) throws -> P256.Signing.PrivateKey {
        let key = P256.Signing.PrivateKey()
        try store.write(item(hash), key.rawRepresentation)
        try store.write(Self.current, Data(hash.utf8))
        return key
    }

    /// The key for this account, public key as base64url. The same account goes on with the same key. Another account: `leave` runs first
    /// (with the old key still in place; its error is ignored, the key goes anyway), then the old key is deleted and a new one made.
    public func use(provider: String, subject: String, leave: () async throws -> Void) async throws -> String {
        let hash = Self.accountHash(provider: provider, subject: subject)
        if let kept = try lock.withLock({ try load() }) {
            if kept.hash == hash { return Keyholes.publicKey(of: kept.key) }
            try? await leave()
        }
        return try lock.withLock {
            // another call may have made this account's key while leave ran
            if let kept = try load(), kept.hash == hash { return Keyholes.publicKey(of: kept.key) }
            try drop()
            return Keyholes.publicKey(of: try make(hash))
        }
    }

    /// The kept key's public point (65 bytes, base64url); nil when the device has no key.
    public func publicKey() throws -> String? { try lock.withLock { try load().map { Keyholes.publicKey(of: $0.key) } } }

    func privateKey() throws -> P256.Signing.PrivateKey {
        guard let kept = try lock.withLock({ try load() }) else { throw LoginBillingError(code: "key_missing") }
        return kept.key
    }

    /// 1.48: the kept key only when it belongs to this account (hash of provider:subject), else nil. Never makes a key: a phone answering signs only with this.
    func privateKey(provider: String, subject: String) throws -> P256.Signing.PrivateKey? {
        guard let kept = try lock.withLock({ try load() }), kept.hash == Self.accountHash(provider: provider, subject: subject) else { return nil }
        return kept.key
    }

    /// The product's account deletion calls this after leave. Nothing to delete is no error.
    public func deleteKey() throws { try lock.withLock { try drop() } }
}
