import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.10: an iPhone, iPad or Mac logged in by an Android buyer holds a handoff pass and never buys with it.
@Suite struct HandoffPassTests {
    static let started = #"{"slotId":"\#(slot)","qrPayload":"lbq1:\#(slot)","shortCode":"ABCD-2345","takeSecret":"SECRET-TAKE","checkNumber":"42","expiresAt":"2099-01-01T00:00:00.000Z"}"#

    /// handoff/take answers pending for the first `pending` polls, then ready.
    static func receiverStub(pending: Int = 1, take: (@Sendable (Int) -> Stub.Answer?)? = nil) -> Stub {
        let polls = Locked(0)
        return serverStub { seen in
            switch seen.path {
            case "handoff/start": return .init(body: started)
            case "handoff/take":
                polls.value += 1
                if let a = take?(polls.value) { return a }
                return .init(body: polls.value > pending ? #"{"status":"ready","pass":"handoff-pass"}"# : #"{"status":"pending"}"#)
            default: return nil
            }
        }
    }

    static func receiver(_ stub: Stub, store: PassStore = InMemoryPassStore()) throws -> LoginBillingClient {
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        return client
    }

    static func loggedIn(_ client: LoginBillingClient) async throws {
        await client.setPoll(1_000_000)
        let s = try await client.startLogin(deviceLabel: "iPhone")!
        #expect(s.qrPayload == "lbq1:" + slot && s.shortCode == "ABCD-2345" && s.checkNumber == "42")
        try await client.waitForPass()
    }

    @Test func startAndTakeSpeakWireV1AndKeepAHandoffPass() async throws {
        let stub = Self.receiverStub(pending: 2)
        let client = try Self.receiver(stub)
        #expect(await client.passKind == .none)
        try await Self.loggedIn(client)
        #expect(await client.pass == "handoff-pass")
        #expect(await client.passKind == .handoff)
        #expect(stub.seen.map(\.path) == ["handoff/start", "handoff/take", "handoff/take", "handoff/take"])
        #expect(stub.seen[0].json as? [String: String] == ["deviceLabel": "iPhone"])
        #expect(stub.seen[1].json as? [String: String] == ["slotId": slot, "takeSecret": "SECRET-TAKE", "carrier": "bearer"])
        #expect(stub.seen.allSatisfy { $0.authorization == nil })
    }

    @Test func transientErrorsKeepPollingAndOtherErrorsEndTheWait() async throws {
        let flaky = Self.receiverStub(pending: 0) { n in
            switch n {
            case 1: return .init(status: 503, body: #"{"error":"internal"}"#)
            case 2: return .init(status: 429, body: #"{"error":"rate_limited"}"#)
            default: return nil
            }
        }
        let c1 = try Self.receiver(flaky)
        try await Self.loggedIn(c1)
        #expect(await c1.passKind == .handoff)

        let gone = Self.receiverStub { _ in .init(status: 410, body: #"{"error":"slot_gone"}"#) }
        let c2 = try Self.receiver(gone)
        await #expect(throws: LoginBillingError(code: "slot_gone", status: 410)) { try await Self.loggedIn(c2) }
        await #expect(throws: LoginBillingError(code: "slot_gone")) { try await c2.waitForPass() }
        #expect(await c2.pass == nil)
    }

    @Test func onePassPerDeviceStartLoginIsRefusedWhileAPassIsKept() async throws {
        let stub = Self.receiverStub()
        let store = InMemoryPassStore()
        let signedIn = try await signedInClient(stub, store: store)
        await #expect(throws: LoginBillingError(code: "signed_in")) { _ = try await signedIn.startLogin(deviceLabel: "iPhone")! }
        let handoff = try Self.receiver(stub)
        try await Self.loggedIn(handoff)
        let before = stub.seen.count
        await #expect(throws: LoginBillingError(code: "signed_in")) { _ = try await handoff.startLogin(deviceLabel: "iPhone")! }
        #expect(stub.seen.count == before)
        #expect(store.readString(Account.pass) == "pass-1")
    }

    @Test func takingAPassFirstForgetsWhatAnEarlierSignInLeft() async throws {
        let store = InMemoryPassStore()
        try store.writeString(Account.k, testK) // its pass died; K stayed for a later sign-in
        try store.writeString(Account.purchaseMark, testMark)
        try LinkedDevices(store: store, k: testK).add(LinkedDevice(passId: "p1", deviceLabel: "PC", date: Date(timeIntervalSince1970: 0)))
        let client = try Self.receiver(Self.receiverStub(), store: store)
        try await Self.loggedIn(client)
        for account in [Account.k, Account.purchaseMark, Account.devices(testK)] { #expect(try store.read(account) == nil) }
        #expect(await client.passKind == .handoff)
    }

    @Test func aHandoffPassNeverBuysNorSendsReceiptsNorActsAsAStoreDevice() async throws {
        let stub = Self.receiverStub()
        let client = try Self.receiver(stub)
        try await Self.loggedIn(client)
        let before = stub.seen.count
        let refused = LoginBillingError(code: "not_store_device")
        await #expect(throws: refused) { _ = try await client.purchase("unlock") }
        await #expect(throws: refused) { _ = try await client.approveQr("lbq1:" + slot) { _, _ in true } }
        await #expect(throws: refused) { _ = try await client.linkedDevices() }
        await #expect(throws: refused) { try await client.stop(passId: "pid") }
        await #expect(throws: refused) { try await client.stopAllOthers(authorize: { _ in "id-token" }, receipts: { [] }) }
        try await client.refresh()
        try await client.send(pendingReceipts(["5"], finished: Locked([])))
        #expect(stub.seen.count == before)
        #expect(await client.pass == "handoff-pass")
    }

    @Test func aHandoffPassCarriesRequestsAndSignsOut() async throws {
        let stub = Self.receiverStub()
        let client = try Self.receiver(stub)
        try await Self.loggedIn(client)
        #expect(await client.passHeader(for: stub.baseURL.appending(path: "me")) == "Bearer handoff-pass")
        try await client.signOut()
        #expect(stub.seen.last?.path == "signout" && stub.seen.last?.authorization == "Bearer handoff-pass")
        #expect(await client.pass == nil)
        #expect(await client.passKind == .none)
    }

    @Test func aSignInWhileTheQrWasOpenIsKeptAndTheTakenPassDropped() async throws {
        let store = InMemoryPassStore()
        let stub = Self.receiverStub(pending: 0)
        let client = try Self.receiver(stub, store: store)
        await client.setPoll(1_000_000)
        _ = try await client.startLogin(deviceLabel: "iPhone")!
        try store.writeString(Account.k, testK) // the person signed in on this device meanwhile
        try store.writeString(Account.purchaseMark, testMark)
        try store.writeString(Account.pass, "pass-1")
        try LinkedDevices(store: store, k: testK).add(LinkedDevice(passId: "p1", deviceLabel: "PC", date: Date(timeIntervalSince1970: 0)))
        await #expect(throws: LoginBillingError(code: "signed_in")) { try await client.waitForPass() }
        #expect(store.readString(Account.pass) == "pass-1")
        #expect(store.readString(Account.k) == testK && store.readString(Account.purchaseMark) == testMark)
        #expect(try await client.linkedDevices().map(\.passId) == ["p1"])
        #expect(await client.passKind == .store)
        await #expect(throws: LoginBillingError(code: "slot_gone")) { try await client.waitForPass() }
        // h16: the dropped pass is signed out best effort.
        #expect(stub.seen.map(\.path) == ["handoff/start", "handoff/take", "signout"])
        #expect(stub.seen.last?.authorization == "Bearer handoff-pass")
    }

    @Test func signInOverAHandoffPassMakesItAStorePass() async throws {
        let stub = Self.receiverStub()
        let client = try Self.receiver(stub)
        try await Self.loggedIn(client)
        try await client.signIn(idToken: "id-token", nonce: "raw-nonce")
        #expect(await client.passKind == .store)
        #expect(await client.pass == "pass-1")
    }
}

extension LoginBillingClient {
    func setPoll(_ nanoseconds: UInt64) { pollNanoseconds = nanoseconds }
}
