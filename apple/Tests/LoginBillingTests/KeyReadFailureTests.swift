import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// A device key that cannot be read is never taken for no key: every reader passes the store's error on.
@Suite struct KeyReadFailureTests {
    let keychain = LoginBillingError(code: "keychain", status: -25308)

    @Test func theKeyholeClientPassesTheReadErrorOn() async throws {
        let store = StubbornStore(), stub = Stub { _ in .init(body: "{}") }
        let (client, _, _) = try await KeyholeClientTests.make(stub, keys: DeviceKeys(store: store))
        store.failAllReads.value = true
        #expect(throws: keychain) { _ = try client.header(method: "GET", url: stub.baseURL, body: Data()) }
        await #expect(throws: keychain) { _ = try await client.me() }
        #expect(stub.seen.isEmpty)
    }

    @Test func theTeamHeaderPassesTheReadErrorOn() throws {
        let store = StubbornStore(), stub = Stub { _ in .init(body: "{}") }
        let client = try TeamClient(origin: stub.baseURL, appId: TV.appId, store: store, session: URLSession(configuration: stub.configuration), clock: { clockNow })
        #expect(try client.header(TV.team, method: "GET", url: stub.baseURL) == nil, "no key of this team")
        try TeamKeys(appId: TV.appId, store: store).adopt(P256.Signing.PrivateKey(), team: TV.team, entry: "ENTRY", nameHash: TV.aliceHash)
        #expect(try client.header(TV.team, method: "GET", url: stub.baseURL) != nil)
        store.failAllReads.value = true
        #expect(throws: keychain) { _ = try client.header(TV.team, method: "GET", url: stub.baseURL) }
    }

    @Test func aParentPhoneDoesNotAnswerWithoutTheAddWhenItsKeyCannotBeRead() async throws {
        let store = StubbornStore(), keys = DeviceKeys(store: store)
        _ = try await keys.use(provider: "google", subject: "acct-1", leave: {})
        let (wantingKH, _) = try await LF.keyholes(.child)
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(purchases: LF.purchase(), keyholes: try LocalKeyholes(appId: LF.appId, keys: keys))
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        store.failAllReads.value = true
        #expect(await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { _ in true }) } == "keychain")
        request.close()
    }

    @Test func answerBrowserPassesTheReadErrorOn() async throws {
        let store = StubbornStore()
        let phone = try await BW.phone(stub: BW.admitted(), store: store)
        store.failAllReads.value = true
        #expect(await LF.code { _ = try await phone.form.answerBrowser(qr: BW.link(provider: "google").0, confirm: { true }) } == "keychain")
    }
}
