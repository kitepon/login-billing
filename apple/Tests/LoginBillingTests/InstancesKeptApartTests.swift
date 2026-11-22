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

    @Test func itemsOfAnotherOriginAreNeitherSentNorOverwritten() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        try store.write(Account.origin, Data("https://other.example:443".utf8)) // as another process's instance left it
        try store.write(Account.pass, Data("pass-of-other".utf8))
        try store.write(Account.k, Data(testK.utf8))
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        #expect(await client.passHeader(for: stub.baseURL.appending(path: "me")) == nil)
        await #expect(throws: LoginBillingError(code: "pass_store_unavailable", detail: "other_origin")) { _ = try await client.authorizedRequest(URLRequest(url: stub.baseURL.appending(path: "me"))) }
        await #expect(throws: LoginBillingError(code: "pass_store_unavailable", detail: "other_origin")) { try await client.signIn(idToken: "id-token", nonce: "raw-nonce") }
        await #expect(throws: LoginBillingError(code: "pass_store_unavailable", detail: "other_origin")) { try await client.signOut() }
        #expect(stub.seen.isEmpty, "nothing went out")
        #expect(try store.read(Account.pass) == Data("pass-of-other".utf8))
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
