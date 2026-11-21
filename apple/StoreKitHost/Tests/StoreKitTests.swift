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
        for _ in 0..<40 where UIApplication.shared.applicationState != .active { try? await Task.sleep(for: .milliseconds(200)) }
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

        #expect(try await client.purchase("unlock") == .attached)

        let t = try #require(await current().first { $0.productID == "unlock" })
        #expect(t.appAccountToken == UUID(uuidString: testMark))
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
        try await settles { await current().contains { $0.productID == "monthly" } }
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
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { try await client.purchase("unlock") }
    }

    @Test func unknownProductIsACode() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let client = try await signedInClient(serverStub())
        await #expect(throws: LoginBillingError(code: "product_unknown")) { try await client.purchase("nothing") }
    }

    func receiptCalls(_ stub: Stub, with id: String) -> Int {
        stub.seen.filter { $0.path == "receipt" && receiptIds($0).contains(id) }.count
    }

    /// A consumable is finished only on "attached"; store_unreachable stays and goes again.
    @Test func aConsumableIsFinishedOnlyWhenAttached() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let result = Locked("store_unreachable")
        let stub = serverStub { $0.path == "receipt" ? .init(body: receiptJSON(results: resultsJSON($0, result.value))) : nil }
        let client = try await signedInClient(stub)

        #expect(try await client.purchase("coins") == .notConfirmed)
        let t = try #require(await unfinished().first { $0.productID == "coins" })
        #expect(receiptCalls(stub, with: String(t.id)) == 1)

        result.value = "attached"
        try await client.refresh()
        #expect(receiptCalls(stub, with: String(t.id)) == 2)
        try await settles { await unfinished().isEmpty }
    }

    /// other_account stays unfinished and is not sent again in this run.
    @Test func anOtherAccountConsumableStaysAndIsNotSentAgain() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let stub = serverStub { $0.path == "receipt" ? .init(body: receiptJSON(results: resultsJSON($0, "other_account"))) : nil }
        let client = try await signedInClient(stub)

        #expect(try await client.purchase("coins") == .otherAccount, "the server's word, no error (contract 1.13)")
        #expect(await client.otherAccountProducts == ["coins"])
        let t = try #require(await unfinished().first { $0.productID == "coins" })
        try await client.refresh()
        try await client.refresh()
        #expect(receiptCalls(stub, with: String(t.id)) == 1)
        #expect(await unfinished().contains { $0.id == t.id })
        #expect(await client.otherAccountProducts == ["coins"], "still held, still another account's")
    }

    /// A purchase made outside purchase() arrives through Transaction.updates, once, however often start() runs.
    @Test func startSendsAPurchaseMadeOutsideTheLibrary() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        let stub = serverStub()
        let client = try await signedInClient(stub)
        try await client.start()
        try await client.start()

        try await session.buyProduct(identifier: "unlock")
        let t = try #require(await settledTransaction("unlock"))
        try await settles { receiptCalls(stub, with: String(t.id)) >= 1 }
        try await settles { await unfinished().isEmpty }
        try await Task.sleep(for: .milliseconds(500))
        #expect(receiptCalls(stub, with: String(t.id)) == 1)
    }

    /// Ask to Buy: purchase() answers pending, the approval later arrives through the listener.
    @Test func aPendingPurchaseThatCompletesLaterArrivesThroughTheListener() async throws {
        let session = try await session()
        defer { withExtendedLifetime(session) {} }
        session.askToBuyEnabled = true
        let stub = serverStub()
        let client = try await signedInClient(stub)
        try await client.start()

        #expect(try await client.purchase("unlock") == .pending)
        let waiting = try #require(session.allTransactions().first { $0.pendingAskToBuyConfirmation })
        try await session.approveAskToBuyTransaction(identifier: waiting.identifier)

        let t = try #require(await settledTransaction("unlock"))
        try await settles { receiptCalls(stub, with: String(t.id)) >= 1 }
        try await settles { await unfinished().isEmpty }
    }

    func settledTransaction(_ productId: String) async -> Transaction? {
        for _ in 0..<50 {
            if let t = await current().first(where: { $0.productID == productId }) { return t }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return nil
    }
}

final class Anchor {}

final class ManagedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    var value: Bool { get { lock.withLock { flag } } set { lock.withLock { flag = newValue } } }
}
