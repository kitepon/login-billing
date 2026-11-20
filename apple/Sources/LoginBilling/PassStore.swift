import Foundation
import Security

/// Protected storage by account name: the pass, K and the linked-device list.
public protocol PassStore: Sendable {
    func read(_ account: String) throws -> Data?
    func write(_ account: String, _ data: Data) throws
    func delete(_ account: String) throws
}

enum Account {
    static let pass = "pass"
    static let k = "k"
    static func devices(_ k: String) -> String { "devices:" + k }
}

extension PassStore {
    func readString(_ account: String) -> String? {
        (try? read(account)).flatMap { String(data: $0, encoding: .utf8) }
    }
    func writeString(_ account: String, _ value: String) throws { try write(account, Data(value.utf8)) }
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

    func list() -> [LinkedDevice] {
        guard let data = try? store.read(Account.devices(k)) else { return [] }
        return (try? Self.decoder.decode([LinkedDevice].self, from: data)) ?? []
    }
    private func save(_ devices: [LinkedDevice]) throws {
        try store.write(Account.devices(k), Self.encoder.encode(devices))
    }
    func add(_ device: LinkedDevice) throws { try save(list().filter { $0.passId != device.passId } + [device]) }
    func clear() throws { try store.delete(Account.devices(k)) }
    func remove(passId: String) throws { try save(list().filter { $0.passId != passId }) }
}
