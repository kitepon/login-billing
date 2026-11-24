import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

// 1.43: accounts outside billing, apple part. A listed account (lowercase hex SHA-256 of provider + ":" + subject) is paid with no purchase.

private func hash(_ provider: String, _ subject: String) -> String {
    SHA256.hash(data: Data("\(provider):\(subject)".utf8)).map { String(format: "%02x", $0) }.joined()
}
private let free = LocalPaid(productId: "", until: nil, store: "free")

@Suite(.serialized, .timeLimit(.minutes(1))) struct LocalFreeAccountsTests {
    /// paidUntil on the device itself: no reply, no paid record. Upper case in the list matches, an unlisted account and a signed-out device do not.
    @Test func aKeptSignInThatIsListedIsPaidWithNoReply() async throws {
        let listed = LF.device(freeAccounts: ["0000", hash("google", "acct-1").uppercased()])
        #expect(await listed.paidUntil() == nil)
        try await listed.signInLocal("google")
        #expect(await listed.paidUntil() == free)
        let other = LF.device(sub: Locked("acct-2"), freeAccounts: [hash("google", "acct-1")])
        try await other.signInLocal("google")
        #expect(await other.paidUntil() == nil)
        let apple = LF.device(freeAccounts: [hash("google", "acct-1")]) // same subject at another provider is another account
        try await apple.signInLocal("apple")
        #expect(await apple.paidUntil() == nil)
        try await listed.signOutLocal()
        #expect(await listed.paidUntil() == nil)
    }

    /// The whole exchange: the phone holds no purchase, and its none reply carries the token that proves the account.
    @Test(arguments: [true, false]) func aPhoneWithNoPurchaseGivesAListedAccountFree(_ listed: Bool) async throws {
        let wanting = LF.device(freeAccounts: listed ? [hash("google", "acct-1")] : [hash("google", "someone-else")]), phone = try await LF.phone()
        let request = try await wanting.makeRequest(provider: "google")
        #expect(await wanting.signedIn == nil)
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .noPurchase)
        #expect(try await waiting.value == (listed ? free : nil))
        #expect(await wanting.paidUntil() == (listed ? free : nil))
        #expect(await wanting.signedIn?.subject == (listed ? "acct-1" : nil))
    }

    /// A none reply with a listed identity whose token fails: it throws, nothing is kept, and the device is not paid.
    @Test(arguments: ["another nonce", "another subject", "garbage"]) func aNoneReplyWithATokenThatFailsMakesNothingPaid(_ fault: String) async throws {
        let wanting = LF.device(freeAccounts: [hash("google", "acct-1"), hash("google", "acct-2")])
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        let nonce = fault == "another nonce" ? localNonce(prefix: "lbp2", id: "another-request") : localNonce(prefix: "lbp2", id: q.id)
        let pt = fault == "garbage" ? "a.b.c" : LF.idp.token("google", sub: fault == "another subject" ? "acct-2" : "acct-1", nonce: nonce, now: LF.now)
        let code = await LF.code { _ = try await wanting.accept(LocalReply(id: q.id, s: "none", pt: pt)) }
        #expect(code != nil && !code!.hasPrefix("other:"))
        #expect(fault != "another subject" || code == "other_account")
        #expect(await wanting.signedIn == nil)
        #expect(await wanting.paidUntil() == nil)
    }

    /// Over the wire: the failing token ends the request without a taken, so the phone reports device_refused and nothing is written.
    @Test func aFailingTokenSendsNoTaken() async throws {
        let wanting = LF.device(freeAccounts: [hash("google", "acct-1")])
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q) = try await LF.channel(request)
        try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: q.key, id: q.id, direction: "open"))
        _ = try await c.readFrame()
        let bad = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbp2", id: "other"), now: LF.now)
        try await c.send(LocalSeal.seal(JSONEncoder().encode(LocalReply(id: q.id, s: "none", pt: bad)), key: q.key, id: q.id, direction: "reply"))
        do { _ = try await waiting.value; Issue.record("awaitPaid returned") } catch let e as LoginBillingError { #expect(e.code == "other_request") }
        #expect(await wanting.paidUntil() == nil)
    }

    /// No token on a none reply: not paid, even for a listed account (as before).
    @Test func aNoneReplyWithNoTokenIsNotPaid() async throws {
        let wanting = LF.device(freeAccounts: [hash("google", "acct-1")])
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        #expect(try await wanting.accept(LocalReply(id: q.id, s: "none")) == nil)
        #expect(await wanting.paidUntil() == nil)
    }
}
