import AuthenticationServices
import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

@Suite struct ClientTests {
    @Test func signInKeepsPassKAndAnswers() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        let client = try await signedInClient(stub, store: store)
        #expect(await client.pass == "pass-1")
        #expect(await client.k == testK)
        #expect(await client.purchaseMark == testMark)
        #expect(store.readString(Account.purchaseMark) == testMark)
        #expect(await client.entitlements.map(\.productId) == ["monthly"])
        #expect(await client.credited.first?.quantity == 3)
        #expect(store.readString(Account.pass) == "pass-1")
    }

    @Test func signInErrorCarriesOnlyTheCode() async throws {
        let stub = Stub { _ in .init(status: 401, body: #"{"error":"signin_invalid"}"#) }
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let error = await #expect(throws: LoginBillingError.self) { try await client.signIn(idToken: "secret-token", nonce: "n") }
        #expect(error?.localizedDescription == "signin_invalid")
        #expect(!"\(String(reflecting: error))".contains("secret-token"))
    }

    @Test func receiptAnswerReplacesPassAndEntitlements() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        try await client.send(pendingReceipts(["5"], finished: Locked([])))
        #expect(await client.pass == "pass-2")
        #expect(await client.entitlements.map(\.productId) == ["unlock"])
        #expect(stub.seen.last?.authorization == "Bearer pass-1")
    }

    @Test(arguments: [
        ("lbq1:" + slot, LoginBillingClient.HandoffTarget.slot(slot)),
        ("  lbq1:" + slot + "\n", .slot(slot)),
        ("abcd-efgh", .code("ABCDEFGH")),
        (" a b c d - 1 2 3 4 ", .code("ABCD1234")),
        ("ABCD1234", .code("ABCD1234")),
        ("abil-o123", .code("AB110123")),
    ])
    func parsesQrAndShortCode(input: String, expected: LoginBillingClient.HandoffTarget) throws {
        #expect(try LoginBillingClient.parseHandoffInput(input) == expected)
    }

    @Test(arguments: ["", "lbq1:short", "lbq1:" + "!" + String(repeating: "a", count: 21), "ABCD-123", "ABCD-12345", "ABCD-12U4", "ABCDEFGU", "ABCD-12\u{00e9}4"])
    func rejectsBadInput(input: String) {
        #expect(throws: LoginBillingError(code: "bad_request")) { try LoginBillingClient.parseHandoffInput(input) }
    }

    @Test func approveQrConfirmedRecordsDevice() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let device = try await client.approveQr("lbq1:" + slot) { label, number in label == "Windows PC" && number == "42" }
        #expect(device?.passId == "pid-new" && device?.deviceLabel == "Windows PC")
        #expect(try await client.linkedDevices().map(\.passId) == ["pid-new"])
        #expect(stub.seen.map(\.path) == ["signin", "handoff/approve", "handoff/confirm"])
        #expect(stub.seen[2].json as? [String: String] == ["slotId": slot])
    }

    @Test func approveQrByShortCode() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("abcd 1234") { _, _ in true }
        #expect(stub.seen[1].json as? [String: String] == ["shortCode": "ABCD1234"])
    }

    @Test func approveQrDeclinedNeverConfirms() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let device = try await client.approveQr("lbq1:" + slot) { _, _ in false }
        #expect(device == nil)
        #expect(try await client.linkedDevices().isEmpty)
        #expect(stub.seen.map(\.path) == ["signin", "handoff/approve"])
    }

    @Test func approveQrServerErrorIsPassedOn() async throws {
        let stub = serverStub { $0.path == "handoff/approve" ? .init(status: 410, body: #"{"error":"slot_gone"}"#) : nil }
        let client = try await signedInClient(stub)
        let error = await #expect(throws: LoginBillingError.self) { try await client.approveQr("lbq1:" + slot) { _, _ in true } }
        #expect(error == LoginBillingError(code: "slot_gone", status: 410))
    }

    @Test func stopRefusesAndForgets() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        try await client.stop(passId: "pid-new")
        #expect(try await client.linkedDevices().isEmpty)
        #expect(stub.seen.last?.path == "refuse" && stub.seen.last?.json as? [String: String] == ["passId": "pid-new"])
    }

    @Test func stopKeepsTheDeviceWhenTheServerFails() async throws {
        let stub = serverStub { $0.path == "refuse" ? .init(status: 400, body: #"{"error":"bad_request"}"#) : nil }
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        await #expect(throws: LoginBillingError.self) { try await client.stop(passId: "pid-new") }
        #expect(try await client.linkedDevices().count == 1)
    }

    @Test func stopAllOthersIsOneSignInWithStopOthersAndTheKeptPassAndEmptiesTheList() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(try await client.linkedDevices().count == 1)
        try await client.stopAllOthers(authorize: { _ in "id-token" }, receipts: { [] })
        let call = try #require(stub.seen.last)
        #expect(call.path == "signin" && call.authorization == nil, "no pass authenticates a stop (SEC-058)")
        #expect(call.json["stopOthers"] as? Bool == true && call.json["replaces"] as? String == "pass-1")
        #expect(stub.seen.map(\.path).suffix(2) == ["signin/nonce", "signin"])
        #expect(!stub.seen.contains { $0.path == "stop-all-others" })
        #expect(await client.pass == "pass-1")
        #expect(try await client.linkedDevices().isEmpty)
    }

    @Test func signOutRemovesEverythingOfTheAccount() async throws {
        let stub = serverStub()
        let store = InMemoryPassStore()
        let client = try await signedInClient(stub, store: store)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(try store.read(Account.devices(testK)) != nil)
        try await client.signOut()
        #expect(stub.seen.last?.path == "signout")
        for account in [Account.pass, Account.k, Account.purchaseMark, Account.devices(testK)] { #expect(try store.read(account) == nil) }
        #expect(await client.pass == nil)
        #expect(await client.k == nil)
        #expect(await client.purchaseMark == nil)
        #expect(try await client.linkedDevices().isEmpty)
        #expect(await client.entitlements.isEmpty)
    }

    @Test func signOutThatDidNotReachTheServerKeepsEverything() async throws {
        let store = InMemoryPassStore()
        let down = serverStub { $0.path == "signout" ? .init(status: 503, body: #"{"error":"internal"}"#) : nil }
        let client = try await signedInClient(down, store: store)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        await #expect(throws: LoginBillingError(code: "internal", status: 503)) { try await client.signOut() }
        for account in [Account.pass, Account.k, Account.purchaseMark, Account.devices(testK)] { #expect(try store.read(account) != nil) }
    }

    @Test func signOutWithARefusedPassStillDeletesButNetworkFailureKeeps() async throws {
        let refused = serverStub { $0.path == "signout" ? .init(status: 401, body: #"{"error":"pass_refused"}"#) : nil }
        let c1 = try await signedInClient(refused)
        try await c1.signOut()
        #expect(await c1.pass == nil)

        let down = serverStub { if $0.path == "signout" { throw URLError(.timedOut) } else { return nil } }
        let c2 = try await signedInClient(down)
        await #expect(throws: LoginBillingError(code: "network")) { try await c2.signOut() }
        #expect(await c2.pass == "pass-1")
        #expect(await c2.k == testK)
    }

    @Test func linkedDevicesAreKeptPerK() throws {
        let store = InMemoryPassStore()
        let a = LinkedDevices(store: store, k: "a"), b = LinkedDevices(store: store, k: "b")
        try a.add(LinkedDevice(passId: "1", deviceLabel: "x", date: Date(timeIntervalSince1970: 0)))
        #expect(try a.list().count == 1 && b.list().isEmpty)
    }

    @Test @MainActor func appleRequestHasNoScopesAndTheHashedNonce() {
        let request = AppleSignIn.makeRequest(nonce: "abc")
        #expect(request.requestedScopes?.isEmpty ?? true)
        #expect(request.nonce == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    @Test func signInAsksTheServerNonceFirstAndSendsItUnchanged() async throws {
        let stub = serverStub()
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let given = Locked<String?>(nil)
        try await client.signIn(authorize: { nonce in given.value = nonce; return "id-token" }, receipts: { [] })
        #expect(stub.seen.map(\.path) == ["signin/nonce", "signin"])
        #expect(stub.seen[0].authorization == nil)
        #expect(given.value == "server-nonce")
        #expect(stub.seen[1].json["nonce"] as? String == "server-nonce" && stub.seen[1].json["idToken"] as? String == "id-token")
        #expect(stub.seen[1].json["receipts"] == nil)
    }

    @Test func signInWithoutANonceNeverAsksApple() async throws {
        let stub = serverStub { $0.path == "signin/nonce" ? .init(status: 429, body: #"{"error":"rate_limited"}"#) : nil }
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let asked = Locked(false)
        await #expect(throws: LoginBillingError(code: "rate_limited", status: 429)) {
            try await client.signIn(authorize: { _ in asked.value = true; return "t" }, receipts: { [] })
        }
        #expect(!asked.value && stub.seen.map(\.path) == ["signin/nonce"])
    }

    // MARK: receiptResults

    func resultsByName(_ seen: Stub.Seen) -> String {
        let table = ["a": "attached", "o": "other_account", "i": "invalid", "u": "store_unreachable", "e": "ended"]
        return resultsJSON(receiptIds(seen).map { table[$0] ?? "attached" })
    }

    @Test func aTransactionIsFinishedOnlyWhenAttachedAndOnlyUnreachableOnesAreSentAgain() async throws {
        let stub = serverStub { $0.path == "receipt" ? .init(body: receiptJSON(results: self.resultsByName($0))) : nil }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        let all = pendingReceipts(["a", "o", "i", "u"], finished: finished)

        try await client.send(all)
        #expect(finished.value == ["a"])
        #expect(receiptIds(stub.seen.last!) == ["a", "o", "i", "u"])

        try await client.send(all)
        // a (a subscription stays in currentEntitlements) and u go again; other_account and invalid do not.
        #expect(receiptIds(stub.seen.last!) == ["a", "u"])
        #expect(finished.value == ["a", "a"])
    }

    @Test func anEndedTransactionIsFinishedAndAStandingRefusalIsNoError() async throws {
        let stub = serverStub { $0.path == "receipt" ? .init(body: receiptJSON(results: self.resultsByName($0))) : nil }
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        let words = try await client.send(pendingReceipts(["e", "o", "i"], finished: finished))
        #expect(finished.value == ["e"], "ended is finished; other_account and invalid stay")
        #expect(words == ["e": "ended", "o": "other_account", "i": "invalid"])
    }

    @Test func otherAccountProductsFollowTheAnswersAndAreClearedBySignInAndSignOut() async throws {
        let words = Locked(["1": "other_account", "2": "other_account", "3": "other_account"])
        let stub = serverStub { $0.path == "receipt" ? .init(body: receiptJSON(results: resultsJSON(receiptIds($0).map { words.value[$0] ?? "attached" }))) : nil }
        let client = try await signedInClient(stub)
        #expect(await client.otherAccountProducts.isEmpty)
        let receipts = [("1", "monthly"), ("2", "coins"), ("3", "monthly")].map { id, product in PendingReceipt(receipt: Receipt(transactionId: id), productId: product, finish: {}) }
        try await client.send(receipts)
        #expect(await client.otherAccountProducts == ["coins", "monthly"])
        try await client.signIn(idToken: "id-token", nonce: "raw-nonce")
        #expect(await client.otherAccountProducts.isEmpty, "a sign-in sends everything again")
        words.value["2"] = "ended"
        try await client.send(receipts)
        #expect(stub.seen.last.map(receiptIds) == ["1", "2", "3"], "nothing skipped after the sign-in")
        #expect(await client.otherAccountProducts == ["monthly"], "its contract ended")
        try await client.signOut()
        #expect(await client.otherAccountProducts.isEmpty)
    }

    @Test func signInFinishesOnlyAttachedAndSendsTheRestInChunks() async throws {
        let stub = serverStub { seen in
            guard seen.path == "signin" else { return nil }
            var results = Array(repeating: "attached", count: receiptIds(seen).count)
            results[1] = "invalid"
            return .init(body: signinJSON(results: resultsJSON(results)))
        }
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        let finished = Locked<[String]>([])
        let ids = (0..<45).map { "t\($0)" }
        try await client.signIn(idToken: "id-token", nonce: "n", pending: pendingReceipts(ids, finished: finished))
        #expect(stub.seen.map(\.path) == ["signin", "receipt", "receipt"])
        #expect(stub.seen.map { receiptIds($0).count } == [20, 20, 5])
        #expect(finished.value.count == 44 && !finished.value.contains("t1"))
    }

    @Test func refreshSendsAtMostTwentyPerCall() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let finished = Locked<[String]>([])
        try await client.send(pendingReceipts((0..<41).map { "t\($0)" }, finished: finished))
        #expect(stub.seen.dropFirst().map { receiptIds($0).count } == [20, 20, 1])
        #expect(finished.value.count == 41)
    }

    @Test func aReceiptCallWithNothingToSendStillRenews() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        try await client.send([])
        #expect(stub.seen.last?.path == "receipt" && receiptIds(stub.seen.last!).isEmpty)
        #expect(await client.pass == "pass-2")
    }

    // MARK: purchase, start, base URL

    @Test func purchaseNeedsAPassAndAMark() async throws {
        let stub = serverStub()
        let signedOut = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { try await signedOut.purchase("unlock") }

        let markOnly = InMemoryPassStore()
        try markOnly.writeString(Account.purchaseMark, testMark)
        let c1 = try LoginBillingClient(baseURL: stub.baseURL, store: markOnly, configuration: stub.configuration)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { try await c1.purchase("unlock") }

        let passOnly = InMemoryPassStore()
        try passOnly.writeString(Account.pass, "pass-1")
        try passOnly.writeString(Account.k, testK)
        let c2 = try LoginBillingClient(baseURL: stub.baseURL, store: passOnly, configuration: stub.configuration)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { try await c2.purchase("unlock") }
        #expect(stub.seen.isEmpty)
    }

    @Test(arguments: ["http://example.com/auth", "http://localhost.example.com/auth", "ftp://localhost/auth", "example.com/auth", "https:///auth"])
    func refusesABaseThatIsNotHttps(_ base: String) {
        #expect(throws: LoginBillingError(code: "bad_base_url")) { _ = try LoginBillingClient(baseURL: URL(string: base)!, store: InMemoryPassStore()) }
    }

    @Test(arguments: ["https://example.com/auth", "HTTPS://example.com", "http://localhost:3000/auth", "http://127.0.0.1/auth", "http://[::1]:8080/auth"])
    func acceptsHttpsAndLocalHttp(_ base: String) throws {
        _ = try LoginBillingClient(baseURL: URL(string: base)!, store: InMemoryPassStore())
    }

    // MARK: pass writes and linked devices

    @Test func aLateRenewedPassDoesNotReplaceANewerOne() async throws {
        let store = InMemoryPassStore()
        let stub = serverStub { seen in
            guard seen.path == "handoff/confirm" else { return nil }
            try? store.writeString(Account.pass, "pass-newer") // stopAllOthers or signIn wrote it while this answer was on its way
            return .init(headers: ["Login-Billing-Pass": "pass-stale"], body: #"{"issuedPassId":"pid-new"}"#)
        }
        let client = try await signedInClient(stub, store: store)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(await client.pass == "pass-newer")
    }

    @Test func aLateRenewedPassDoesNotComeBackAfterSignOut() async throws {
        let store = InMemoryPassStore()
        let stub = serverStub { seen in
            guard seen.path == "handoff/confirm" else { return nil }
            try? store.delete(Account.pass) // signOut ran while this answer was on its way
            return .init(headers: ["Login-Billing-Pass": "pass-stale"], body: #"{"issuedPassId":"pid-new"}"#)
        }
        let client = try await signedInClient(stub, store: store)
        _ = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(await client.pass == nil)
    }

    @Test func approveQrRecordsTheDeviceEvenWhenTheRenewedPassCannotBeWritten() async throws {
        let store = FlakyStore()
        let stub = serverStub { $0.path == "handoff/confirm" ? .init(headers: ["Login-Billing-Pass": "pass-renewed"], body: #"{"issuedPassId":"pid-new"}"#) : nil }
        let client = try await signedInClient(stub, store: store)
        store.failWrites.value = [Account.pass]
        let device = try await client.approveQr("lbq1:" + slot) { _, _ in true }
        #expect(device?.passId == "pid-new")
        #expect(try await client.linkedDevices().map(\.passId) == ["pid-new"])
        #expect(await client.pass == "pass-1")
    }

    @Test func aReadErrorOfTheDeviceListIsReportedAndNeverOverwritesIt() async throws {
        let store = FlakyStore()
        let stub = serverStub { $0.path == "handoff/confirm" ? .init(body: #"{"issuedPassId":"pid-2"}"#) : nil }
        let client = try await signedInClient(stub, store: store)
        try LinkedDevices(store: store, k: testK).add(LinkedDevice(passId: "pid-1", deviceLabel: "Mac", date: Date(timeIntervalSince1970: 0)))
        let before = try #require(try store.inner.read(Account.devices(testK)))

        store.failReads.value = [Account.devices(testK)]
        await #expect(throws: LoginBillingError.self) { try await client.linkedDevices() }
        await #expect(throws: LoginBillingError.self) { try await client.approveQr("lbq1:" + slot) { _, _ in true } }
        await #expect(throws: LoginBillingError.self) { try await client.stop(passId: "pid-1") }
        #expect(try store.inner.read(Account.devices(testK)) == before)

        store.failReads.value = []
        #expect(try await client.linkedDevices().map(\.passId) == ["pid-1"])
    }

    @Test func aDamagedDeviceListIsAnErrorNotAnEmptyList() async throws {
        let store = InMemoryPassStore()
        let client = try await signedInClient(serverStub(), store: store)
        try store.write(Account.devices(testK), Data("not json".utf8))
        await #expect(throws: (any Error).self) { try await client.linkedDevices() }
        #expect(try store.read(Account.devices(testK)) == Data("not json".utf8))
    }
}
