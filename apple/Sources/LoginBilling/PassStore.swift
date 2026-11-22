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
    /// Contract 1.29: the base origin of the instance that keeps this store's items.
    static let origin = "origin"
}

/// Contract 1.29 and 1.30: an instance keeps its base origin beside its items (one "origin" item in its store). Items of another origin are
/// never read for this instance: to it they are no pass (1.30). Its first write replaces them whole (pass, K, purchase mark, kind and that
/// K's device list) and stamps its own origin; a removal removes them. A store from before 0.18.6 has no origin item: it is used as before
/// and gets the item at its next write.
final class OriginStore: PassStore, @unchecked Sendable {
    let inner: PassStore
    let origin: String
    init(_ inner: PassStore, origin: String) { self.inner = inner; self.origin = origin }

    /// nil: no origin item (a store from before 0.18.6) or this origin's; else the other origin.
    private func otherOrigin() throws -> String? {
        guard let d = try inner.read(Account.origin) else { return nil }
        let o = String(decoding: d, as: UTF8.self)
        return o == origin ? nil : o
    }
    func read(_ account: String) throws -> Data? { try otherOrigin() == nil ? try inner.read(account) : nil }
    func write(_ account: String, _ data: Data) throws {
        if try otherOrigin() != nil { try removeOther() }
        if try inner.read(Account.origin) == nil { try inner.write(Account.origin, Data(origin.utf8)) }
        try inner.write(account, data)
    }
    func delete(_ account: String) throws {
        if try otherOrigin() != nil { try removeOther() }
        try inner.delete(account)
    }
    /// Everything another origin left in this store: its pass, K, purchase mark, kind, that K's device list and its origin item.
    private func removeOther() throws {
        if let k = try inner.read(Account.k).map({ String(decoding: $0, as: UTF8.self) }) { try inner.delete(Account.devices(k)) }
        for item in [Account.pass, Account.k, Account.purchaseMark, Account.kind, Account.origin] { try inner.delete(item) }
    }
}

/// Contract 1.29: in one process, an instance on a store that a live instance of another origin uses is refused when it is made (store_in_use).
/// The same origin may make it again. A Keychain store is told apart by its service and access group, a class store by its identity; a
/// value-type store the product writes itself cannot be told apart (the origin item still keeps its items from the wrong server).
enum StoreClaims {
    private final class Claim { let origin: String; weak var owner: AnyObject?; init(_ origin: String, _ owner: AnyObject) { self.origin = origin; self.owner = owner } }
    nonisolated(unsafe) private static var claims: [AnyHashable: [Claim]] = [:]
    private static let lock = NSLock()

    static func claim(_ store: PassStore, origin: String, owner: AnyObject) throws {
        let key: AnyHashable
        if let k = store as? KeychainPassStore { key = "keychain:" + k.claimKey }
        else if type(of: store) is AnyClass { key = ObjectIdentifier(store as AnyObject) }
        else { return }
        try lock.withLock {
            let live = (claims[key] ?? []).filter { $0.owner != nil }
            if live.contains(where: { $0.origin != origin }) { throw LoginBillingError(code: "store_in_use") }
            claims[key] = live + [Claim(origin, owner)]
        }
    }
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

    var claimKey: String { service + "|" + (accessGroup ?? "") }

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
