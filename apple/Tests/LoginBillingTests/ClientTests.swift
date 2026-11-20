import AuthenticationServices
import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

@Suite struct ClientTests {
    @Test func signInKeepsPassKAndAnswers() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        let client = try await signedInClient(stub, store: store)
        #expect(await client.pass == "pass-1")
        #expect(await client.k == testK)
        #expect(await client.entitlements.map(\.productId) == ["monthly"])
        #expect(await client.credited.first?.quantity == 3)
        #expect(store.readString(Account.pass) == "pass-1")
    }

    @Test func signInErrorCarriesOnlyTheCode() async throws {
        let stub = Stub { _ in .init(status: 401, body: #"{"error":"signin_invalid"}"#) }
        let client = LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let error = await #expect(throws: LoginBillingError.self) { try await client.signIn(idToken: "secret-token", nonce: "n", receipts: []) }
        #expect(error?.localizedDescription == "signin_invalid")
        #expect(!"\(String(reflecting: error))".contains("secret-token"))
    }

    @Test func receiptAnswerReplacesPassAndEntitlements() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        try await client.send([PendingReceipt(finished: Receipt(transactionId: "5"))])
        #expect(await client.pass == "pass-2")
        #expect(await client.entitlements.map(\.productId) == ["unlock"])
        #expect(stub.seen.last?.authorization == "Bearer pass-1")
    }

    @Test(arguments: [
        ("lbq1:" + slot, LoginBillingClient.HandoffTarget.slot(slot)),
        ("  lbq1:" + slot + "\n", .slot(slot)),
        ("abcd-efgh", .code("ABCDEFGH")),
        (" a b c d - 1 2 3 4 ", .code("ABCD1234")),
        ("ABCD1234", .code("ABCD1234")),
    ])
    func parsesQrAndShortCode(input: String, expected: LoginBillingClient.HandoffTarget) throws {
        #expect(try LoginBillingClient.parseHandoffInput(input) == expected)
    }

    @Test(arguments: ["", "lbq1:short", "lbq1:" + "!" + String(repeating: "a", count: 21), "ABCD-123", "ABCD-12345", "ABCD-12U4", "ABCD-12\u{00e9}4"])
    func rejectsBadInput(input: String) {
        #expect(throws: LoginBillingError(code: "bad_request")) { try LoginBillingClient.parseHandoffInput(input) }
    }

    @Test func approveQrConfirmedRecordsDevice() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let device = try await client.approveQr("lbq1:" + slot) { label, number in label == "Windows PC" && number == "42" }
        #expect(device?.passId == "pid-new" && device?.deviceLabel == "Windows PC")
        #expect(await client.linkedDevices().map(\.passId) == ["pid-new"])
        #expect(stub.seen.map(\.path) == ["signin", "handoff/approve", "handoff/confirm"])
        #expect(stub.seen[2].json as? [String: String] == ["slotId": slot])
    }

    @Test func approveQrByShortCode() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("abcd 1234") { _, _ in true }
        #expect(stub.seen[1].json as? [String: String] == ["shortCode": "ABCD1234"])
    }

    @Test func approveQrDeclinedNeverConfirms() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let device = try await client.approveQr("lbq1:" + slot) { _, _ in false }
        #expect(device == nil)
        #expect(await client.linkedDevices().isEmpty)
        #expect(stub.seen.map(\.path) == ["signin", "handoff/approve"])
    }

    @Test func approveQrServerErrorIsPassedOn() async throws {
        let stub = serverStub { $0.path == "handoff/approve" ? .init(status: 410, body: #"{"error":"slot_gone"}"#) : nil }
        let client = try await signedInClient(stub)
        let error = await #expect(throws: LoginBillingError.self) { try await client.approveQr("lbq1:" + slot) { _, _ in true } }
        #expect(error == LoginBillingError(code: "slot_gone", status: 410))
    }

    @Test func stopRefusesAndForgets() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        try await client.stop(passId: "pid-new")
        #expect(await client.linkedDevices().isEmpty)
        #expect(stub.seen.last?.path == "refuse" && stub.seen.last?.json as? [String: String] == ["passId": "pid-new"])
    }

    @Test func stopKeepsTheDeviceWhenTheServerFails() async throws {
        let stub = serverStub { $0.path == "refuse" ? .init(status: 400, body: #"{"error":"bad_request"}"#) : nil }
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        await #expect(throws: LoginBillingError.self) { try await client.stop(passId: "pid-new") }
        #expect(await client.linkedDevices().count == 1)
    }

    @Test func stopAllOthersReplacesPassAndEmptiesTheList() async throws {
        let stub = serverStub { $0.path == "stop-all-others" ? .init(body: #"{"ok":true,"pass":"pass-3"}"#) : nil }
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(await client.linkedDevices().count == 1)
        try await client.stopAllOthers()
        #expect(stub.seen.last?.path == "stop-all-others" && stub.seen.last?.authorization == "Bearer pass-1")
        #expect(await client.pass == "pass-3")
        #expect(await client.linkedDevices().isEmpty)
    }

    @Test func signOutDeletesThePass() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        let client = try await signedInClient(stub, store: store)
        try await client.signOut()
        #expect(stub.seen.last?.path == "signout")
        #expect(await client.pass == nil && store.readString(Account.pass) == nil && store.readString(Account.k) == nil)
        #expect(await client.entitlements.isEmpty)
    }

    @Test func signOutWithARefusedPassStillDeletesButNetworkFailureKeeps() async throws {
        let refused = serverStub { $0.path == "signout" ? .init(status: 401, body: #"{"error":"pass_refused"}"#) : nil }
        let c1 = try await signedInClient(refused)
        try await c1.signOut()
        #expect(await c1.pass == nil)

        let down = serverStub { if $0.path == "signout" { throw URLError(.timedOut) } else { return nil } }
        let c2 = try await signedInClient(down)
        await #expect(throws: LoginBillingError(code: "network")) { try await c2.signOut() }
        #expect(await c2.pass == "pass-1")
    }

    @Test func linkedDevicesAreKeptPerK() throws {
        let store = InMemoryPassStore()
        let a = LinkedDevices(store: store, k: "a"), b = LinkedDevices(store: store, k: "b")
        try a.add(LinkedDevice(passId: "1", deviceLabel: "x", date: Date(timeIntervalSince1970: 0)))
        #expect(a.list().count == 1 && b.list().isEmpty)
    }

    @Test @MainActor func appleRequestHasNoScopesAndHashedNonce() {
        let request = AppleSignIn.makeRequest(rawNonce: "abc")
        #expect(request.requestedScopes?.isEmpty ?? true)
        #expect(request.nonce == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        let a = AppleNonce.random(), b = AppleNonce.random()
        #expect(a.count == 64 && a != b)
    }
}

extension PendingReceipt {
    /// A receipt with nothing to finish, for the wire path of send().
    init(finished receipt: Receipt) { self.init(receipt: receipt, finish: {}) }
}
