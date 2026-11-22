import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.29 in the apple part: the library keeps two instances apart itself.
@Suite struct InstancesKeptApartTests {
    @Test func aSecondInstanceOfAnotherOriginOnAStoreInUseIsRefusedWhenItIsMade() async throws {
        let shared = InMemoryPassStore()
        let a = serverStub(), b = serverStub()
        let home = try LoginBillingClient(baseURL: a.baseURL, store: shared, configuration: a.configuration)
        #expect(throws: LoginBillingError(code: "store_in_use")) { _ = try LoginBillingClient(baseURL: b.baseURL, store: shared, configuration: b.configuration) }
        // Two Keychain stores of one service are one store.
        let k1 = try LoginBillingClient(baseURL: a.baseURL, store: KeychainPassStore(service: "lb-test-1.29"), configuration: a.configuration)
        #expect(throws: LoginBillingError(code: "store_in_use")) { _ = try LoginBillingClient(baseURL: b.baseURL, store: KeychainPassStore(service: "lb-test-1.29"), configuration: b.configuration) }
        // The same origin may make its instance again.
        _ = try LoginBillingClient(baseURL: a.baseURL, store: shared, configuration: a.configuration)
        #expect(await home.pass == nil)
        #expect(await k1.pass == nil)
    }

    // 1.30: another origin's items (another process, an earlier build of the app) are no pass, never sent, and replaced whole at sign-in.
    @Test func itemsOfAnotherOriginAreNoPassNeverSentAndReplacedWholeAtSignIn() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        let otherK = "3f6c1d0a-5b7e-4c8a-9d3f-1a2b3c4d5e70"
        try store.write(Account.origin, Data("https://other.example:443".utf8))
        try store.write(Account.pass, Data("pass-of-other".utf8))
        try store.write(Account.k, Data(otherK.utf8))
        try store.write(Account.purchaseMark, Data(otherK.utf8))
        try store.write(Account.kind, Data("signed".utf8))
        try store.write(Account.devices(otherK), Data("[]".utf8))
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        #expect(await client.pass == nil)
        #expect(await client.passKind == .none)
        #expect(await client.passHeader(for: stub.baseURL.appending(path: "me")) == nil)
        await #expect(throws: LoginBillingError(code: "pass_invalid", status: 401)) { _ = try await client.authorizedRequest(URLRequest(url: stub.baseURL.appending(path: "me"))) }
        #expect(stub.seen.isEmpty, "nothing of it went out")
        try await client.signIn(idToken: "id-token", nonce: "raw-nonce")
        let signin = try #require(stub.seen.first { $0.path == "signin" })
        #expect(signin.json["replaces"] == nil, "not sent as replaces either")
        #expect(await client.passKind == .store)
        #expect(try store.read(Account.origin).map { String(decoding: $0, as: UTF8.self) } == "https://" + stub.host + ":443")
        #expect(try store.read(Account.kind) == nil, "nothing of the other origin's kind left")
        #expect(try store.read(Account.devices(otherK)) == nil, "nor its device list")
        #expect(try store.read(Account.k).map { String(decoding: $0, as: UTF8.self) } == testK)
    }

    // 1.30: a sign-out over another origin's items has nothing to end at this server; the stale items are removed.
    @Test func aSignOutOverAnotherOriginsItemsSendsNoPassAndRemovesThem() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        try store.write(Account.origin, Data("https://other.example:443".utf8))
        try store.write(Account.pass, Data("pass-of-other".utf8))
        try store.write(Account.k, Data(testK.utf8))
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        try await client.signOut()
        #expect(stub.seen.allSatisfy { $0.authorization == nil }, "no pass was sent")
        #expect(try store.read(Account.pass) == nil)
        #expect(try store.read(Account.k) == nil)
        #expect(try store.read(Account.origin) == nil)
    }

    @Test func aStoreFromBefore0186IsUsedAsBeforeAndGetsTheOriginAtItsNextWrite() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        try store.write(Account.pass, Data("old-pass".utf8))
        try store.write(Account.k, Data(testK.utf8))
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        #expect(await client.passHeader(for: stub.baseURL.appending(path: "me")) == "Bearer old-pass")
        try await client.signIn(idToken: "id-token", nonce: "raw-nonce")
        #expect(try store.read(Account.origin).map { String(decoding: $0, as: UTF8.self) } == "https://" + stub.host + ":443")
        #expect(await client.passKind == .store)
    }
}
