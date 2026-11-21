import Foundation
import Security

/// Protected storage by account name: the pass, K, the purchase mark and the linked-device list.
public protocol PassStore: Sendable {
    func read(_ account: String) throws -> Data?
    func write(_ account: String, _ data: Data) throws
    func delete(_ account: String) throws
}

enum Account {
    static let pass = "pass"
    static let k = "k"
    static let purchaseMark = "purchaseMark"
    /// Contract 1.20: "signed" after a web sign-in; absent after a native sign-in and on an install from before 1.20.
    static let kind = "kind"
    static func devices(_ k: String) -> String { "devices:" + k }
}

extension PassStore {
    func readString(_ account: String) -> String? {
        (try? read(account)).flatMap { String(data: $0, encoding: .utf8) }
    }
    func writeString(_ account: String, _ value: String) throws { try write(account, Data(value.utf8)) }
    /// Like readString, but a read error is thrown, not read as "nothing stored".
    func readStringOrThrow(_ account: String) throws -> String? {
        try read(account).flatMap { String(data: $0, encoding: .utf8) }
    }
}

/// Every write of the pass goes through here under one lock, so an answer that arrives late cannot put back an older pass.
final class PassSlot: Sendable {
    private let store: PassStore
    private let lock = NSLock()
    init(_ store: PassStore) { self.store = store }

    func current() -> String? { lock.withLock { store.readString(Account.pass) } }
    func set(_ pass: String) throws { try lock.withLock { try store.writeString(Account.pass, pass) } }
    func delete() throws { try lock.withLock { try store.delete(Account.pass) } }
    /// A renewed pass replaces only the pass the request was sent with: if stopAllOthers or signIn wrote another one, or signOut removed it, the late answer is dropped.
    /// A failed write is ignored: the pass in the store is still valid.
    func renew(_ pass: String, ifCurrent sent: String) {
        lock.withLock { if store.readString(Account.pass) == sent { try? store.writeString(Account.pass, pass) } }
    }
    /// The server said this pass is dead: drop it, unless another pass was written meanwhile.
    func drop(ifCurrent sent: String) {
        lock.withLock { if store.readString(Account.pass) == sent { try? store.delete(Account.pass) } }
    }
}

public final class InMemoryPassStore: PassStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    public init() {}
    public func read(_ account: String) throws -> Data? { lock.withLock { items[account] } }
    public func write(_ account: String, _ data: Data) throws { lock.withLock { items[account] = data } }
    public func delete(_ account: String) throws { lock.withLock { items[account] = nil } }
}

public final class KeychainPassStore: PassStore {
    private let service: String
    private let accessGroup: String?
    public init(service: String = "dev.kitepon.loginbilling", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func query(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    private func check(_ status: OSStatus) throws {
        if status != errSecSuccess { throw LoginBillingError(code: "keychain", status: Int(status)) }
    }

    public func read(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        try check(status)
        return result as? Data
    }

    public func write(_ account: String, _ data: Data) throws {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(query(account) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            try check(SecItemAdd(query(account).merging(attributes) { $1 } as CFDictionary, nil))
        } else {
            try check(status)
        }
    }

    public func delete(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }
}

/// A pass this store device issued to another device. Kept on this device only, never sent to the server.
public struct LinkedDevice: Codable, Equatable, Sendable {
    public let passId: String
    public let deviceLabel: String
    public let date: Date
    public init(passId: String, deviceLabel: String, date: Date) {
        self.passId = passId
        self.deviceLabel = deviceLabel
        self.date = date
    }
}

struct LinkedDevices {
    let store: PassStore
    let k: String

    private static var decoder: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }
    private static var encoder: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; return e }

    /// A read or decode error is thrown: add and remove must never save over a list they could not read.
    func list() throws -> [LinkedDevice] {
        guard let data = try store.read(Account.devices(k)) else { return [] }
        return try Self.decoder.decode([LinkedDevice].self, from: data)
    }
    private func save(_ devices: [LinkedDevice]) throws {
        try store.write(Account.devices(k), Self.encoder.encode(devices))
    }
    func add(_ device: LinkedDevice) throws { try save(try list().filter { $0.passId != device.passId } + [device]) }
    func clear() throws { try store.delete(Account.devices(k)) }
    func remove(passId: String) throws { try save(try list().filter { $0.passId != passId }) }
}
