import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.63: what a taken reply came to (LocalOutcome), over the LAN (awaitOutcome) and by a return link (take): joined, the add, the purchase, the proof's refusal.
@Suite struct LocalOutcomeTests {
    enum Via: String, CaseIterable, Sendable { case lan, take }

    /// A wanting device with keyholes (a child key) and the parent's add for that key.
    private func wantingDevice(apple: AppleRules = LocalVectors.appleRules(sandbox: false)) async throws -> (LocalForm, Add) {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, _) = try await LF.keyholes(.parent)
        let add = try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys)
        return (LF.device(keyholes: wantingKH, apple: apple), add)
    }

    /// Hands the reply `make` builds to `request` as the phone would (over the LAN, or in a return link to take) and answers the outcome of that path.
    private func outcome(_ via: Via, _ wanting: LocalForm, _ request: LocalRequest, _ make: (LocalQR) -> LocalReply) async throws -> LocalOutcome {
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        switch via {
        case .lan:
            let waiting = Task { try await request.awaitOutcome() }
            let (c, q, _) = try await LF.peer(request)
            try await c.send(LocalSeal.seal(JSONEncoder().encode(make(q)), key: q.key, id: q.id, direction: "reply"))
            return try await waiting.value
        case .take:
            return try await wanting.take(try LocalReturn.link(wantingAppId: LF.appId, id: q.id, key: q.key, reply: JSONEncoder().encode(make(q))))
        }
    }

    // (1) the add is taken and the proof refused with its own code
    @Test(arguments: Via.allCases) func aRefusedProofWithAnAddIsJoinedAndRefused(_ via: Via) async throws {
        let (wanting, add) = try await wantingDevice()
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(via, wanting, request) { LF.reply($0, jws: LF.jws("another app"), add: add) }
        #expect(o == LocalOutcome(add: add, paid: nil, refused: "not_this_app") && o.joined)
        #expect(request.add == add)
        let own = LocalSignIn(provider: "google", account: DeviceKeys.accountHash(provider: "google", subject: "acct-1"))
        #expect(try await wanting.keptSignIn() == own) // 1.71: joined keeps its own sign-in also when the proof is refused
        #expect(await LF.code { _ = try await request.awaitPaid() } == (via == .take ? "not_this_app" : "request_gone")) // awaitPaid still throws the proof's own code (over the LAN the one reply was awaitOutcome's)
    }

    // (2) a device with no store rules judges every product unknown
    @Test(arguments: Via.allCases) func aDeviceWithNoProductRulesRefusesProductUnknownAndIsStillJoined(_ via: Via) async throws {
        let base = LocalVectors.appleRules(sandbox: false)
        let (wanting, add) = try await wantingDevice(apple: AppleRules(bundleIds: base.bundleIds, products: [], roots: base.roots))
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(via, wanting, request) { LF.reply($0, add: add) }
        #expect(o.joined && o.add == add && o.refused == "product_unknown" && o.paid == nil)
    }

    // (3) a paid reply with an add
    @Test(arguments: Via.allCases) func aPaidReplyWithAnAddIsJoinedAndPaid(_ via: Via) async throws {
        let (wanting, add) = try await wantingDevice()
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(via, wanting, request) { LF.reply($0, add: add) }
        #expect(o == LocalOutcome(add: add, paid: LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"), refused: nil) && o.joined)
        let own = LocalSignIn(provider: "google", account: DeviceKeys.accountHash(provider: "google", subject: "acct-1"))
        #expect(try await wanting.keptSignIn() == own)
        #expect(await wanting.paidUntil() != nil) // 1.71
        if via == .take { #expect(try await request.awaitPaid() == o.paid) } // awaitPaid answers the same purchase
    }

    // (4) a none reply with an add
    @Test(arguments: Via.allCases) func aNoneReplyWithAnAddIsJoinedWithNothingPaidAndNothingRefused(_ via: Via) async throws {
        let (wanting, add) = try await wantingDevice()
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(via, wanting, request) { LF.reply($0, s: "none", jws: nil, add: add) }
        #expect(o == LocalOutcome(add: add, paid: nil, refused: nil) && o.joined)
        let own = LocalSignIn(provider: "google", account: DeviceKeys.accountHash(provider: "google", subject: "acct-1"))
        #expect(try await wanting.keptSignIn() == own)
        #expect(await wanting.paidUntil() == nil) // 1.71: joined keeps its own sign-in, buys nothing
    }

    // (5) a form without keyholes: paid, not joined
    @Test func aFormWithoutKeyholesIsPaidAndNotJoined() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(.lan, wanting, request) { LF.reply($0) }
        #expect(o == LocalOutcome(add: nil, paid: LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"), refused: nil) && !o.joined)
    }

    // a refused proof with no add: an outcome too, not joined (the phone hears no taken, as before)
    @Test(arguments: Via.allCases) func aRefusedProofWithNoAddIsNotJoinedButRefused(_ via: Via) async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let o = try await outcome(via, wanting, request) { LF.reply($0, jws: LF.jws("another app")) }
        #expect(o == LocalOutcome(add: nil, paid: nil, refused: "not_this_app") && !o.joined)
        #expect(try await wanting.keptSignIn() == nil) // 1.37: no counted add, nothing kept
    }

    // (6) no reply taken: still thrown
    @Test func noReplyTakenStillThrows() async throws {
        let (wanting, add) = try await wantingDevice()
        let closed = try await wanting.makeRequest(provider: "google")
        closed.close()
        #expect(await LF.code { _ = try await closed.awaitOutcome() } == "request_gone")
        for via in Via.allCases {
            let request = try await wanting.makeRequest(provider: "google")
            #expect(await LF.code { _ = try await outcome(via, wanting, request) { LF.reply($0, sub: "acct-2", add: add) } } == "other_account")
            request.close()
        }
        let taken = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(taken.qr, allow: LF.allow)
        taken.close()
        #expect(await LF.code { _ = try await wanting.take(try LocalReturn.link(wantingAppId: LF.appId, id: q.id, key: q.key, reply: JSONEncoder().encode(LF.reply(q)))) } == "request_gone")
    }
}
