import Foundation
import Testing
@testable import LoginBilling

/// Audit of 0.19.1 (contract 1.15, 1.24, 1.34): every answer is applied under the sign-in guard, a signed device never sends a receipt,
/// and the updates StoreKit emits at launch go out in one call.
@Suite struct AuditRulingsTests {
    /// A signed device's stub: the second web sign-in answers another pass and another contract.
    static func twoSignInStub(_ extra: @escaping @Sendable (Stub.Seen) throws -> Stub.Answer?) -> Stub {
        let takes = Locked(0)
        return WebSignInTests.webStub { seen in
            if seen.path == "websignin/take" {
                takes.value += 1
                if takes.value > 1 { return .init(body: #"{"pass":"pass-new","k":"\#(testK)","entitlements":[{"productId":"fresh","kind":"subscription","store":"apple"}]}"#) }
            }
            return try extra(seen)
        }
    }

    static func signInAgain(_ client: LoginBillingClient) async throws {
        try await client.signInWeb(provider: "google", stopOthers: false, address: WebSignInTests.address) { _ in URL(string: WebSignInTests.address + "?result=RESULT-CODE")! }
    }

    static func receiptCalls(_ stub: Stub) -> [[String]] { stub.seen.filter { $0.path == "receipt" }.map(receiptIds) }

    // MARK: N01 (contract 1.15)

    @Test func aSignedHandoffReissueOfAnEarlierSignInChangesNothingAndSaysPassChanged() async throws {
        let gate = Gate(), first = Locked(true)
        let stub = Self.twoSignInStub { seen in
            switch seen.path {
            case "handoff/start": return .init(body: HandoffPassTests.started)
            case "handoff/take":
                if first.value { first.value = false; gate.hold() }
                return .init(body: #"{"status":"ready","pass":"pass-reissued"}"#)
            default: return nil
            }
        }
        let client = try await WebSignInTests.signedClient(stub)
        _ = try #require(try await client.startLogin(deviceLabel: "iPad"))
        let waiting = Task { try await client.waitForPass() }
        await gate.arrival()
        try await Self.signInAgain(client) // a new sign-in while the take is on its way
        gate.open()
        await #expect(throws: LoginBillingError(code: "pass_changed")) { try await waiting.value }
        #expect(await client.pass == "pass-new")
        #expect(await client.entitlements.map(\.productId) == ["fresh"], "the sign-in's, not cleared by the late take")
        // h16: the taken pass is signed out best effort.
        let out = try #require(stub.seen.last)
        #expect(out.path == "signout" && out.authorization == "Bearer pass-reissued")
    }

    @Test func aCheckAnswerOfAnEarlierSignInChangesNothingAndSaysPassChanged() async throws {
        let gate = Gate(), first = Locked(true)
        let stub = Self.twoSignInStub { seen in
            guard seen.path == "check" else { return nil }
            if first.value { first.value = false; gate.hold() }
            return .init(body: #"{"k":"\#(testK)","kind":"signed","passId":"pid-s","entitlements":[{"productId":"stale","kind":"subscription","store":"apple"}]}"#)
        }
        let client = try await WebSignInTests.signedClient(stub)
        let checking = Task { try await client.check() }
        await gate.arrival()
        try await Self.signInAgain(client)
        gate.open()
        await #expect(throws: LoginBillingError(code: "pass_changed")) { try await checking.value }
        #expect(await client.entitlements.map(\.productId) == ["fresh"])
        #expect(await client.pass == "pass-new")
    }

    // MARK: contract 1.24

    @Test func aReceiptQueuedBehindASendIsNotSentOnceThePassBecameSigned() async throws {
        let gate = Gate(), first = Locked(true)
        let store = InMemoryPassStore()
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            if first.value { first.value = false; gate.hold() }
            return .init(body: receiptJSON(results: resultsJSON(seen)))
        }
        let client = try await signedInClient(stub, store: store)
        let a = Task { try await client.send(pendingReceipts(["a"], finished: Locked([]))) }
        await gate.arrival()
        let b = Task { try await client.send(pendingReceipts(["b"], finished: Locked([]))) }
        try await Task.sleep(nanoseconds: 100_000_000) // b waits behind a
        try store.writeString(Account.kind, "signed") // the pass became a signed one meanwhile
        gate.open()
        _ = try await a.value
        #expect(try await b.value.isEmpty)
        #expect(Self.receiptCalls(stub) == [["a"]], "b sent nothing")
    }

    // MARK: contract 1.34 (the launch burst)

    @Test func updatesArrivingWhileASendIsInFlightGoOutInOneCall() async throws {
        let gate = Gate(), first = Locked(true)
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            if first.value { first.value = false; gate.hold() }
            return .init(body: receiptJSON(results: resultsJSON(seen)))
        }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        let a = Task { try await client.send(pendingReceipts(["a"], finished: finished)) }
        await gate.arrival()
        for p in pendingReceipts(["u1", "u2", "u3"], finished: finished) { Task { await client.deliver(p) } }
        try await Task.sleep(nanoseconds: 100_000_000) // all three wait behind a
        gate.open()
        _ = try await a.value
        await client.receiptLine?.value
        #expect(Self.receiptCalls(stub) == [["a"], ["u1", "u2", "u3"]])
        #expect(finished.value.sorted() == ["a", "u1", "u2", "u3"])
    }

    @Test func anUpdateAlreadyAnsweredInThisRunSendsNothingAndANewOneStillGoes() async throws {
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            return .init(body: receiptJSON(results: resultsJSON(receiptIds(seen).map { $0 == "o" ? "other_account" : "attached" })))
        }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        try await client.send(pendingReceipts(["o", "a"], finished: finished)) // o is skipped, a was attached and finished
        for p in pendingReceipts(["o", "a"], finished: finished) { await client.deliver(p) }
        await client.receiptLine?.value
        #expect(Self.receiptCalls(stub) == [["o", "a"]], "no call for what was answered")
        for p in pendingReceipts(["n"], finished: finished) { await client.deliver(p) }
        await client.receiptLine?.value
        #expect(Self.receiptCalls(stub) == [["o", "a"], ["n"]])
        #expect(finished.value == ["a", "n"])
    }
}
