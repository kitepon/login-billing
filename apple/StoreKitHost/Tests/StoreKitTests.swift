import Foundation
import StoreKit
import UIKit
import StoreKitTest
import Testing
@testable import LoginBilling

// Runs only inside the host app (apple/StoreKitHost): SKTestSession needs a process that is an app, so 'swift test' cannot run it.
// One process-wide StoreKit test session: run these one at a time.
@Suite(.serialized, .timeLimit(.minutes(1))) struct StoreKitTests {
    func settles(_ condition: () async -> Bool) async throws {
        for _ in 0..<50 where !(await condition()) { try await Task.sleep(for: .milliseconds(100)) }
        #expect(await condition())
    }

    @MainActor func waitForActive() async {
        for _ in 0..<150 where UIApplication.shared.applicationState != .active { try? await Task.sleep(for: .milliseconds(200)) }
    }

    /// A fresh session. Purchases wait for an active scene (the app is still starting when the first test runs), and StoreKit takes a moment to show cleared transactions.
    func session() async throws -> SKTestSession {
        await waitForActive()
        let url = try #require(Bundle(for: Anchor.self).url(forResource: "LoginBilling", withExtension: "storekit"))
        let s = try SKTestSession(contentsOf: url)
        s.resetToDefaultState()
        s.disableDialogs = true
        s.clearTransactions()
        try await settles { await isClear() }
        return s
    }

    func isClear() async -> Bool {
        let c = await current(), u = await unfinished()
        return c.isEmpty && u.isEmpty
    }

    func transactions(_ products: [VerificationResult<Transaction>]) -> [Transaction] {
        products.compactMap { if case .verified(let t) = $0 { t } else { nil } }
    }

    func current() async -> [Transaction] {
        var all: [VerificationResult<Transaction>] = []
        for await r in Transaction.currentEntitlements { all.append(r) }
        return transactions(all)
    }

    func unfinished() async -> [Transaction] {
        var all: [VerificationResult<Transaction>] = []
        for await r in Transaction.unfinished { all.append(r) }
        return transactions(all)
    }

    @Test func purchaseCarriesTheMarkAndFinishesAfterOK() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let stub = serverStub()
        let client = try await signedInClient(stub)

        #expect(try await client.purchase("unlock") == .purchased)

        let t = try #require(await current().first { $0.productID == "unlock" })
        #expect(t.appAccountToken == UUID(uuidString: testK))
        let sent = try #require(stub.seen.last)
        #expect(sent.path == "receipt")
        #expect((sent.json["receipts"] as? [[String: String]]) == [["store": "apple", "transactionId": String(t.id)]])
        try await settles { await unfinished().isEmpty }
    }

    @Test func aFailedSendLeavesItUnfinishedAndRefreshSendsIt() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let failing = ManagedFlag()
        let stub = serverStub { seen in
            seen.path == "receipt" && failing.value ? .init(status: 500, body: #"{"error":"internal"}"#) : nil
        }
        let client = try await signedInClient(stub)

        failing.value = true
        await #expect(throws: LoginBillingError(code: "internal", status: 500)) { try await client.purchase("unlock") }
        let t = try #require(await unfinished().first { $0.productID == "unlock" })

        failing.value = false
        try await client.refresh()
        let sent = try #require(stub.seen.last)
        #expect((sent.json["receipts"] as? [[String: String]]) == [["store": "apple", "transactionId": String(t.id)]])
        try await settles { await unfinished().isEmpty }
        #expect(await client.pass == "pass-2")
    }

    @Test func refreshSendsSubscriptionBoughtWithoutTheLibrary() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        try await session.buyProduct(identifier: "monthly")
        let stub = serverStub()
        let client = try await signedInClient(stub)

        try await client.refresh()

        let t = try #require(await current().first { $0.productID == "monthly" })
        #expect((stub.seen.last?.json["receipts"] as? [[String: String]]) == [["store": "apple", "transactionId": String(t.id)]])
    }

    /// Here and not in the package tests: the Keychain needs an app process with keychain entitlements, so a signed (ad-hoc is enough) host.
    /// Unsigned builds fail with OSStatus -34018, so it runs only with TEST_RUNNER_LB_KEYCHAIN_TEST=1 in the environment of xcodebuild.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["LB_KEYCHAIN_TEST"] != nil))
    func keychainRoundTrip() throws {
        let s = KeychainPassStore(service: "test.loginbilling." + UUID().uuidString)
        do { _ = try s.read("pass") } catch let e as LoginBillingError { Issue.record("keychain OSStatus \(e.status)"); throw e }
        #expect(try s.read("pass") == nil)
        try s.writeString("pass", "one")
        try s.writeString("pass", "two")
        #expect(s.readString("pass") == "two")
        try s.delete("pass")
        try s.delete("pass")
        #expect(try s.read("pass") == nil)
    }

    @Test func purchaseNeedsSignIn() async throws {
        let stub = serverStub()
        let client = LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { try await client.purchase("unlock") }
    }
}

final class Anchor {}

final class ManagedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    var value: Bool { get { lock.withLock { flag } } set { lock.withLock { flag = newValue } } }
}
