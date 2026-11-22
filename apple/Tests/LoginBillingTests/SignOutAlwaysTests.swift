import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.31: a sign-out the person asks for always leaves the device signed out, and says whether the operator was told.
@Suite struct SignOutAlwaysTests {
    static let items = [Account.pass, Account.k, Account.purchaseMark, Account.kind, Account.origin, Account.devices(testK)]

    @Test func noConnectionA500AndA429SignOutAndAreNotDelivered() async throws {
        let answers: [(String, @Sendable () throws -> Stub.Answer)] = [
            ("no connection", { throw URLError(.notConnectedToInternet) }),
            ("a timeout", { throw URLError(.timedOut) }),
            ("a 500", { .init(status: 500, body: #"{"error":"internal"}"#) }),
            ("a 429", { .init(status: 429, body: #"{"error":"rate_limited"}"#) }),
        ]
        for (name, answer) in answers {
            let store = InMemoryPassStore()
            let stub = serverStub { $0.path == "signout" ? try answer() : nil }
            let client = try await signedInClient(stub, store: store)
            _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
            #expect(try await client.signOut() == .notDelivered, "\(name)")
            for item in Self.items { #expect(try store.read(item) == nil, "\(name): \(item)") }
            #expect(await client.pass == nil, "\(name)")
            #expect(await client.k == nil, "\(name)")
            #expect(await client.purchaseMark == nil, "\(name)")
        }
    }

    @Test func okAndPassRefusedAreDelivered() async throws {
        for answer in [Stub.Answer(body: #"{"ok":true}"#), Stub.Answer(status: 401, body: #"{"error":"pass_refused"}"#)] {
            let store = InMemoryPassStore()
            let client = try await signedInClient(serverStub { $0.path == "signout" ? answer : nil }, store: store)
            #expect(try await client.signOut() == .delivered)
            for item in Self.items { #expect(try store.read(item) == nil) }
        }
    }

    @Test func aSignInDuringAnUndeliveredSignOutIsLeftAsItIs() async throws {
        let gate = Gate()
        let stub = serverStub { seen in
            guard seen.path == "signout" else { return nil }
            gate.hold()
            return .init(status: 503, body: #"{"error":"internal"}"#)
        }
        let client = try await signedInClient(stub)
        let signingOut = Task { try await client.signOut() }
        await gate.arrival()
        try await client.signIn(idToken: "id-token", nonce: "n2")
        gate.open()
        #expect(try await signingOut.value == .notDelivered)
        #expect(await client.pass == "pass-1")
        #expect(await client.k == testK)
    }

    @Test func aRecordThatCannotBeRemovedStillThrowsAndIsNotSignedOut() async throws {
        let store = StuckStore()
        let client = try await signedInClient(serverStub(), store: store)
        store.stuck.value = true
        await #expect(throws: LoginBillingError(code: "pass_store_unavailable")) { try await client.signOut() }
        #expect(await client.pass == "pass-1")
    }
}

/// A Keychain whose pass item exists and, once stuck, cannot be removed.
final class StuckStore: PassStore, @unchecked Sendable {
    let inner = InMemoryPassStore()
    let stuck = Locked(false)
    func read(_ account: String) throws -> Data? { try inner.read(account) }
    func write(_ account: String, _ data: Data) throws { try inner.write(account, data) }
    func delete(_ account: String) throws {
        if stuck.value, account == Account.pass { throw LoginBillingError(code: "pass_store_unavailable") }
        try inner.delete(account)
    }
}
