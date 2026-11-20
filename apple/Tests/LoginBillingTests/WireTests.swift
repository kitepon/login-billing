import Foundation
import Testing
@testable import LoginBilling

@Suite struct WireTests {
    func wire(_ stub: Stub, pass: String? = "pass-1") throws -> (WireClient, InMemoryPassStore) {
        let store = InMemoryPassStore()
        if let pass { try store.writeString(Account.pass, pass) }
        return (WireClient(baseURL: stub.baseURL, passes: PassSlot(store), configuration: stub.configuration), store)
    }

    @Test func authorizedRequestAttachesThePassKeepsARenewalAndStaysOnTheBaseOrigin() async throws {
        let stub = Stub { _ in .init(status: 200, headers: ["Login-Billing-Pass": "pass-2"], body: #"{"ok":true}"#) }
        let store = InMemoryPassStore()
        try store.writeString(Account.pass, "pass-1")
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        let (data, http) = try await client.authorizedRequest(URLRequest(url: URL(string: "https://\(stub.host)/api/me")!))
        #expect(http.statusCode == 200 && String(decoding: data, as: UTF8.self) == #"{"ok":true}"#)
        #expect(stub.seen.first?.authorization == "Bearer pass-1")
        #expect(await client.pass == "pass-2")
        await #expect(throws: LoginBillingError.self) { try await client.authorizedRequest(URLRequest(url: URL(string: "https://evil.example/api/me")!)) }
        #expect(stub.seen.count == 1)
    }

    @Test func authorizedRequestDropsADeadPassAndReturnsOtherStatuses() async throws {
        let stub = Stub { _ in .init(status: 401, body: #"{"error":"pass_refused"}"#) }
        let store = InMemoryPassStore()
        try store.writeString(Account.pass, "pass-1")
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        let (_, http) = try await client.authorizedRequest(URLRequest(url: URL(string: "https://\(stub.host)/api/me")!))
        #expect(http.statusCode == 401)
        #expect(await client.pass == nil)
    }

    @Test func passHeaderAndNoteResponseForTheProductsOwnStack() async throws {
        let stub = Stub { _ in .init() }
        let store = InMemoryPassStore()
        try store.writeString(Account.pass, "pass-1")
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
        let own = URL(string: "https://\(stub.host)/api/items")!
        let foreign = URL(string: "https://evil.example/api/items")!
        #expect(await client.passHeader(for: own) == "Bearer pass-1")
        #expect(await client.passHeader(for: foreign) == nil)
        let answer = { (url: URL, status: Int, headers: [String: String]) in HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)! }
        await client.noteResponse(answer(foreign, 200, ["Login-Billing-Pass": "evil"]))
        #expect(await client.pass == "pass-1")
        await client.noteResponse(answer(own, 200, ["Login-Billing-Pass": "pass-2"]), sent: "Bearer pass-1")
        #expect(await client.pass == "pass-2")
        await client.noteResponse(answer(own, 200, ["Login-Billing-Pass": "stale"]), sent: "Bearer pass-1")
        #expect(await client.pass == "pass-2")
        await client.noteResponse(answer(foreign, 401, [:]), errorCode: "pass_refused")
        #expect(await client.pass == "pass-2")
        await client.noteResponse(answer(own, 401, [:]), errorCode: "pass_refused", sent: "Bearer pass-2")
        #expect(await client.pass == nil)
    }

    @Test func signinNonceNeedsNoPassAndSendsAnEmptyBody() async throws {
        let stub = serverStub()
        let (w, _) = try wire(stub, pass: nil)
        let a = try await w.signinNonce()
        let seen = try #require(stub.seen.first)
        #expect(a.nonce == "server-nonce")
        #expect(seen.path == "signin/nonce" && seen.authorization == nil && seen.json.isEmpty)
    }

    @Test func signinSendsTokenAndNonceWithoutPass() async throws {
        let stub = serverStub { $0.path == "signin" ? .init(body: signinJSON(results: resultsJSON(["other_account"]))) : nil }
        let (w, _) = try wire(stub)
        let a = try await w.signin(SigninBody(idToken: "tok", nonce: "raw", receipts: [Receipt(transactionId: "7")], deviceLabel: "iPhone"))
        let seen = try #require(stub.seen.first)
        #expect(seen.path == "signin")
        #expect(seen.authorization == nil)
        #expect(seen.json["provider"] as? String == "apple")
        #expect(seen.json["idToken"] as? String == "tok")
        #expect(seen.json["nonce"] as? String == "raw")
        #expect(seen.json["deviceLabel"] as? String == "iPhone")
        let r = try #require((seen.json["receipts"] as? [[String: String]])?.first)
        #expect(r == ["store": "apple", "transactionId": "7"])
        #expect(a.k == testK && a.purchaseMark == testMark)
        #expect(a.receiptResults == [ReceiptResult(result: "other_account")])
        #expect(a.entitlements.first?.expiresAt == Date(timeIntervalSince1970: 1_796_083_200))
        #expect(a.credited == [Credited(purchaseId: "p1", productId: "coins", quantity: 3)])
    }

    @Test func authedPathsSendBearerAndBody() async throws {
        let stub = serverStub()
        let (w, _) = try wire(stub)
        _ = try await w.receipt([Receipt(transactionId: "9")])
        _ = try await w.approve(slotId: slot)
        _ = try await w.approve(shortCode: "ABCD1234")
        _ = try await w.confirm(slotId: slot)
        try await w.refuse(passId: "pid-x")
        try await w.signout()
        let seen = stub.seen
        #expect(seen.map(\.path) == ["receipt", "handoff/approve", "handoff/approve", "handoff/confirm", "refuse", "signout"])
        #expect(seen.allSatisfy { $0.authorization == "Bearer pass-1" })
        #expect(seen[1].json as? [String: String] == ["slotId": slot])
        #expect(seen[2].json as? [String: String] == ["shortCode": "ABCD1234"])
        #expect(seen[3].json as? [String: String] == ["slotId": slot])
        #expect(seen[4].json as? [String: String] == ["passId": "pid-x"])
        #expect(seen[5].json.isEmpty)
    }

    @Test func renewedPassHeaderIsStored() async throws {
        let stub = Stub { _ in .init(headers: ["login-billing-pass": "renewed"], body: #"{"issuedPassId":"p"}"#) }
        let (w, store) = try wire(stub)
        _ = try await w.confirm(slotId: slot)
        #expect(store.readString(Account.pass) == "renewed")
    }

    @Test(arguments: [
        ("bad_request", 400), ("signin_invalid", 401), ("signin_email_refused", 401), ("pass_invalid", 401), ("pass_expired", 401), ("pass_refused", 401),
        ("no_entitlement", 402), ("origin_refused", 403), ("not_store_device", 403), ("slot_gone", 410), ("rate_limited", 429), ("internal", 500),
    ])
    func errorBodyBecomesCodeAndStatus(code: String, status: Int) async throws {
        let stub = Stub { _ in .init(status: status, headers: ["Login-Billing-Pass": "must-not-store"], body: #"{"error":"\#(code)"}"#) }
        let (w, store) = try wire(stub)
        let error = await #expect(throws: LoginBillingError.self) { try await w.refuse(passId: "x") }
        #expect(error == LoginBillingError(code: code, status: status))
        #expect("\(error!)" == code)
        #expect(store.readString(Account.pass) == "pass-1")
    }

    @Test func oddAnswersAndNetworkFailureKeepOnlyCodes() async throws {
        let html = Stub { _ in .init(status: 502, body: "<html>secret-looking text</html>") }
        let (w1, _) = try wire(html)
        #expect(await #expect(throws: LoginBillingError.self) { try await w1.refuse(passId: "x") } == LoginBillingError(code: "internal", status: 502))

        let garbage = Stub { _ in .init(body: "not json") }
        let (w2, _) = try wire(garbage)
        #expect(await #expect(throws: LoginBillingError.self) { try await w2.refuse(passId: "x") } == LoginBillingError(code: "bad_response", status: 200))

        let down = Stub { _ in throw URLError(.notConnectedToInternet) }
        let (w3, _) = try wire(down)
        #expect(await #expect(throws: LoginBillingError.self) { try await w3.refuse(passId: "x") } == LoginBillingError(code: "network", status: 0))
    }

    @Test func authedPathWithoutPassNeverReachesTheNetwork() async throws {
        let stub = serverStub()
        let (w, _) = try wire(stub, pass: nil)
        #expect(await #expect(throws: LoginBillingError.self) { try await w.signout() } == LoginBillingError(code: "pass_invalid", status: 401))
        #expect(stub.seen.isEmpty)
    }
}
