import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.15: an answer of the current sign-in is applied in full; purchase() answers the server's word, never pass_changed
/// because another call of the same sign-in renewed the pass meanwhile.
@Suite struct SameSignInTests {
    static func attached(_ seen: Stub.Seen, pass: String) -> Stub.Answer {
        .init(body: #"{"pass":"\#(pass)","entitlements":[{"productId":"unlock","kind":"one_time","store":"apple"}],"credited":[],"receiptResults":\#(resultsJSON(seen))}"#)
    }

    @Test func aPurchaseAnsweredAfterAConcurrentRenewalOfTheSameSignInIsAttachedAndFinished() async throws {
        let store = InMemoryPassStore()
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            try? store.writeString(Account.pass, "pass-1-renewed") // the daily renewal, answered to another call meanwhile
            return Self.attached(seen, pass: "pass-2")
        }
        let client = try await signedInClient(stub, store: store)
        let finished = Locked<[String]>([])
        let words = try await client.send(pendingReceipts(["5"], finished: finished))
        #expect(words == ["5": "attached"])
        #expect(finished.value == ["5"])
        #expect(await client.pass == "pass-2", "the receipt answer's pass holds the attached contract")
        #expect(await client.entitlements.map(\.productId) == ["unlock"])
    }

    @Test func aPurchaseAndAConcurrentRefreshOfTheSameSignInGoOneCallAtATimeAndBothAttach() async throws {
        let calls = Locked<[String]>([])
        let stub = serverStub { seen in
            guard seen.path == "receipt" else { return nil }
            calls.append(seen.authorization ?? "-")
            Thread.sleep(forTimeInterval: 0.05) // long enough for the other call to be waiting
            return Self.attached(seen, pass: "pass-r\(calls.value.count)")
        }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        async let purchase = client.send(pendingReceipts(["5"], finished: finished))
        async let refresh = client.send(pendingReceipts(["6"], finished: finished))
        let (a, b) = try await (purchase, refresh)
        #expect(a == ["5": "attached"] && b == ["6": "attached"])
        #expect(finished.value.sorted() == ["5", "6"])
        #expect(calls.value == ["Bearer pass-1", "Bearer pass-r1"], "the second call carries the pass the first answer gave")
        #expect(await client.pass == "pass-r2")
    }
}
