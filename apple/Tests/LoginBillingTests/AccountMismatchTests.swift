import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.16: a stop from a device that holds an account applies to that account only.
@Suite struct AccountMismatchTests {
    static let mismatch = Stub.Answer(status: 409, body: #"{"error":"account_mismatch"}"#)

    @Test func aStopAnsweredWithAnotherAccountChangesNothingOnTheDevice() async throws {
        let store = InMemoryPassStore()
        let refuse = Locked(false)
        let stub = serverStub { seen in seen.path == "signin" && refuse.value ? Self.mismatch : nil }
        let client = try await signedInClient(stub, store: store)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        refuse.value = true
        await #expect(throws: LoginBillingError(code: "account_mismatch", status: 409)) {
            try await client.stopAllOthers(authorize: { _ in "other-account-token" }, receipts: { [] })
        }
        let call = try #require(stub.seen.last)
        #expect(call.json["heldK"] as? String == testK && call.json["stopOthers"] as? Bool == true)
        #expect(await client.pass == "pass-1")
        #expect(await client.k == testK)
        #expect(await client.purchaseMark == testMark)
        #expect(try await client.linkedDevices().count == 1, "the list stays")
    }

    @Test func theSignInCountStaysSoACallOfTheHeldSignInStillApplies() async throws {
        let gate = Gate()
        let stub = serverStub { seen in
            switch seen.path {
            case "signin" where seen.json["stopOthers"] as? Bool == true: return Self.mismatch
            case "receipt": gate.hold(); return .init(body: receiptJSON(results: resultsJSON(seen)))
            default: return nil
            }
        }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        let sending = Task { try await client.send(pendingReceipts(["5"], finished: finished)) }
        await gate.arrival()
        await #expect(throws: LoginBillingError(code: "account_mismatch", status: 409)) {
            try await client.stopAllOthers(authorize: { _ in "other-account-token" }, receipts: { [] })
        }
        gate.open()
        #expect(try await sending.value == ["5": "attached"], "not pass_changed: the held sign-in is still the device's")
        #expect(finished.value == ["5"])
    }

    @Test func theHeldAccountIsSentAlsoWhenThePassIsGone() async throws {
        let store = InMemoryPassStore()
        try store.writeString(Account.k, testK) // the pass expired or could not be read after a key rotation
        try store.writeString(Account.purchaseMark, testMark)
        let stub = serverStub { $0.path == "signin" ? Self.mismatch : nil }
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        await #expect(throws: LoginBillingError.self) { try await client.signIn(idToken: "t", nonce: "n", stopOthers: true) }
        #expect(stub.seen.last?.json["heldK"] as? String == testK && stub.seen.last?.json["replaces"] == nil)
        #expect(await client.k == testK)
    }

    @Test func noHeldAccountMeansNoNumberAndAPlainSignInSendsNone() async throws {
        let stub = serverStub()
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        try await client.signIn(idToken: "t", nonce: "n", stopOthers: true)
        #expect(stub.seen.last?.json["heldK"] == nil, "a new or signed-out device: the lost-phone case")
        try await client.signIn(idToken: "t", nonce: "n2")
        #expect(stub.seen.last?.json["heldK"] == nil, "a plain sign-in stays an account switch")
    }
}
