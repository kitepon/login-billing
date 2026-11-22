import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.14, SEC-061 (with O1): an answer is applied to the device only while the pass its request carried is still current.
@Suite struct LateAnswerTests {
    /// What another sign-in on this device leaves: another account's K and mark, and its pass.
    static func otherSignIn(_ store: PassStore) {
        try? store.delete(Account.pass)
        try? store.writeString(Account.k, "22222222-2222-4222-8222-222222222222")
        try? store.writeString(Account.purchaseMark, "22222222-2222-4222-8222-222222222222")
        try? store.writeString(Account.pass, "pass-B")
    }

    static func signOut(_ store: PassStore) {
        for a in [Account.pass, Account.k, Account.purchaseMark] { try? store.delete(a) }
    }

    @Test func aLateRenewalAfterSignOutAndAfterSignInIsNotWritten() async throws {
        for (meanwhile, expected) in [(Self.signOut, nil), (Self.otherSignIn, "pass-B")] as [(@Sendable (PassStore) -> Void, String?)] {
            let store = InMemoryPassStore()
            let stub = serverStub { seen in
                guard seen.path == "me" else { return nil }
                meanwhile(store)
                return .init(headers: ["Login-Billing-Pass": "pass-renewed"], body: "{}")
            }
            let client = try await signedInClient(stub, store: store)
            _ = try await client.authorizedRequest(URLRequest(url: stub.baseURL.appending(path: "me")))
            #expect(await client.pass == expected)
        }
    }

    @Test func aLateReceiptAnswerOfAnEarlierSignInChangesNothingAndSaysPassChanged() async throws {
        let gate = Gate()
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            gate.hold()
            return .init(body: receiptJSON(results: resultsJSON(seen, "other_account")))
        }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        let sending = Task { try await client.send([PendingReceipt(receipt: Receipt(transactionId: "7"), productId: "monthly", finish: { finished.append("7") })]) }
        await gate.arrival()
        try await client.signIn(idToken: "id-token", nonce: "n2") // a new sign-in; the server even gives the same pass text back
        gate.open()
        await #expect(throws: LoginBillingError(code: "pass_changed")) { try await sending.value }
        #expect(await client.pass == "pass-1")
        #expect(await client.entitlements.map(\.productId) == ["monthly"], "the sign-in's, not the late answer's")
        #expect(await client.otherAccountProducts.isEmpty, "the run's memory is not written")
        #expect(finished.value.isEmpty)
    }

    @Test func aSignOutAnsweredAfterASignInLeavesTheNewSignIn() async throws {
        let gate = Gate()
        let stub = serverStub { seen in
            guard seen.path == "signout" else { return nil }
            gate.hold()
            return .init(body: #"{"ok":true}"#)
        }
        let client = try await signedInClient(stub)
        let signingOut = Task { try await client.signOut() }
        await gate.arrival()
        try await client.signIn(idToken: "id-token", nonce: "n2")
        gate.open()
        _ = try await signingOut.value
        #expect(await client.pass == "pass-1")
        #expect(await client.k == testK)
    }

    @Test func aSignInOverAKeptPassSendsItAsReplacesAndRemovesItFirst() async throws {
        let store = FlakyStore()
        let stub = serverStub()
        let client = try await signedInClient(stub, store: store)
        #expect(stub.seen.last?.json["replaces"] == nil, "nothing was kept before the first sign-in")
        try await client.signIn(idToken: "id-token", nonce: "n2")
        #expect(stub.seen.last?.json["replaces"] as? String == "pass-1")
        store.failWrites.value = [Account.k]
        await #expect(throws: LoginBillingError.self) { try await client.signIn(idToken: "id-token", nonce: "n3") }
        #expect(await client.pass == nil, "an interrupted sign-in leaves no pass, never the kept one beside another K")
        #expect(await client.passKind == .none)
    }

    @Test func noteResponseWithoutTheSentHeaderWritesNothing() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let url = stub.baseURL.appending(path: "me")
        let renewed = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Login-Billing-Pass": "pass-2"])!
        await client.noteResponse(renewed)
        await client.noteResponse(HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil, headerFields: [:])!, errorCode: "pass_refused")
        #expect(await client.pass == "pass-1")
        await client.noteResponse(renewed, sent: "Bearer pass-1")
        #expect(await client.pass == "pass-2")
    }
}
