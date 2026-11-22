import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.24 in the apple part: one instance per deployment, sharing nothing; a signed (foreign) instance never sends a receipt and never buys.
@Suite struct TwoDeploymentsTests {
    @Test func aSignedPassSendsNoReceiptAtStartOrRefreshAndRefusesAPurchase() async throws {
        let stub = WebSignInTests.webStub()
        let client = try await WebSignInTests.signedClient(stub)
        let before = stub.seen.count
        try await client.start()
        try await client.refresh()
        #expect(stub.seen.count == before, "no request at start or refresh")
        await #expect(throws: LoginBillingError(code: "not_store_device")) { _ = try await client.purchase("monthly") }
        #expect(stub.seen.count == before, "no request for a purchase")
    }

    @Test func twoInstancesWithTheirOwnOriginsAndStoresLeaveEachOtherUntouched() async throws {
        let homeStub = serverStub()
        let foreignStub = WebSignInTests.webStub()
        let home = try await signedInClient(homeStub)
        let homePass = try #require(await home.pass)
        let homeK = try #require(await home.k)
        let foreign = try await WebSignInTests.signedClient(foreignStub)
        #expect(await foreign.passKind == .signed)
        #expect(await home.pass == homePass)
        #expect(await home.k == homeK)
        #expect(await home.passKind == .store)
        // Each pass goes only to its own base origin.
        #expect(await home.passHeader(for: foreignStub.baseURL.appending(path: "pc/v1/x")) == nil)
        #expect(await foreign.passHeader(for: homeStub.baseURL.appending(path: "me")) == nil)
        #expect(await foreign.passHeader(for: foreignStub.baseURL.appending(path: "me")) == "Bearer pass-signed")
        try await foreign.signOut()
        #expect(await foreign.pass == nil)
        #expect(await home.pass == homePass)
        #expect(await home.k == homeK)
        #expect(await home.purchaseMark != nil)
        #expect(foreignStub.seen.allSatisfy { $0.authorization != "Bearer \(homePass)" }, "the home pass never went to the foreign deployment")
    }
}
