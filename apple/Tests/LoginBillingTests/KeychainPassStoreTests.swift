import Foundation
import Security
import Testing
@testable import LoginBilling

/// The production store against this machine's real Keychain, under a service and account of its own; the item is deleted again.
/// The data protection keychain needs a signed test host: plain `swift test` on macOS answers errSecMissingEntitlement (-34018), and only that skips.
@Suite struct KeychainPassStoreTests {
    static let store = KeychainPassStore(service: "dev.kitepon.loginbilling.test")
    static var entitled: Bool {
        let account = "probe-" + UUID().uuidString
        defer { try? store.delete(account) }
        do { try store.write(account, Data()) } catch let e as LoginBillingError { return e.status != Int(errSecMissingEntitlement) } catch {}
        return true
    }

    @Test(.enabled(if: entitled, "needs a signed test host (errSecMissingEntitlement -34018)"))
    func writesReadsReplacesAndDeletesARealItem() throws {
        let store = Self.store, account = "test-" + UUID().uuidString
        defer { try? store.delete(account) }
        #expect(try store.read(account) == nil)
        try store.write(account, Data("one".utf8))
        #expect(try store.read(account) == Data("one".utf8))
        try store.write(account, Data("two".utf8))
        #expect(try store.read(account) == Data("two".utf8))
        try store.delete(account)
        #expect(try store.read(account) == nil)
        try store.delete(account) // nothing to delete is no error
    }
}
