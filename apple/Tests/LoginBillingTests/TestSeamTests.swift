import Foundation
import Testing
@_spi(Testing) import LoginBilling

/// Contract 1.25 in the apple part: the test sign-in seam, reached with the SPI import alone, ends in the normal sign-in (a store pass and K).
@Suite struct TestSeamTests {
    @Test func theSpiEntrySignsInWithTheGivenTokenToAStorePass() async throws {
        let stub = serverStub()
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let asked = Locked<[String]>([])
        try await client.signIn(deviceLabel: "iPhone Simulator") { nonce in asked.append(nonce); return "dev-id-token" }
        #expect(asked.value == ["server-nonce"], "authorize gets the server's nonce")
        let signin = try #require(stub.seen.first { $0.path == "signin" })
        #expect(signin.json["idToken"] as? String == "dev-id-token")
        #expect(signin.json["provider"] as? String == "apple")
        #expect(await client.passKind == .store)
        #expect(await client.k != nil)
    }
}
