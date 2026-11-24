import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

extension LF {
    static let appId = "app-1"
    /// A device's keyholes with a key made (memory key store), and the key's public point.
    static func keyholes(_ role: KeyholeRole, makeKey: Bool = true) async throws -> (LocalKeyholes, pub: String) {
        let keys = DeviceKeys(store: InMemoryPassStore())
        let pub = makeKey ? try await keys.use(provider: "google", subject: "acct-1", leave: {}) : ""
        return (try LocalKeyholes(appId: appId, keys: keys), pub)
    }

    /// A raw peer of a request that has done its open and read the hello.
    static func peer(_ request: LocalRequest) async throws -> (channel: LocalChannel, q: LocalQR, hello: LocalHello) {
        let (c, q) = try await channel(request)
        try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: q.key, id: q.id, direction: "open"))
        let plain = try LocalSeal.open(body: try await c.readFrame(), key: q.key, id: q.id, direction: "hello")
        return (c, q, try JSONDecoder().decode(LocalHello.self, from: plain))
    }
}

@Suite struct LocalKeyholesTests {
    // MARK: the full exchange

    @Test(arguments: [KeyholeRole.child, .parent]) func parentPhoneSignsTheWantingDevicesKey(_ role: KeyholeRole) async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(role), (phoneKH, phonePub) = try await LF.keyholes(.parent)
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        // 1.49: the hello asks for child; parent only on a hand-over the person chose
        let request = try await wanting.makeRequest(provider: "google", handOver: role == .parent)
        #expect(request.add == nil)
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value == LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"))
        let add = try #require(request.add)
        #expect(Keyholes.verifyAdd(appId: LF.appId, add))
        #expect(add.key == wantingPub && add.role == role && add.signer == phonePub)
        #expect(add.issued == Int64(LF.now.timeIntervalSince1970 * 1000))
    }

    @Test func theHelloCarriesTheKeyAndRole() async throws {
        let (kh, pub) = try await LF.keyholes(.child)
        let request = try await LF.device(keyholes: kh).makeRequest(provider: "google")
        let hello = try await LF.peer(request).hello
        #expect(hello.k == pub && hello.r == "child" && hello.t != nil)
        request.close()
        // no keyholes, or keyholes with no key: v and t only
        let plain = try await LF.device().makeRequest(provider: "google")
        let bare = try await LF.peer(plain).hello
        #expect(bare.k == nil && bare.r == nil)
        plain.close()
        // 1.48: a device with no key yet gets one from the request's own sign-in, and the hello carries it
        let (noKey, _) = try await LF.keyholes(.child, makeKey: false)
        let keyless = try await LF.device(keyholes: noKey).makeRequest(provider: "google")
        let made = try await LF.peer(keyless).hello
        let kept = try noKey.keys.publicKey()
        #expect(made.k != nil && made.k == kept && made.r == "child")
        keyless.close()
    }

    @Test func aNoneReplyCarriesTheAddToo() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent)
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(keyholes: phoneKH)
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .noPurchase)
        #expect(try await waiting.value == nil)
        let add = try #require(request.add)
        #expect(Keyholes.verifyAdd(appId: LF.appId, add) && add.key == wantingPub && add.role == .child)
    }

    @Test func nothingIsSignedAfterADeclineOrBeforeTheConfirm() async throws {
        let (wantingKH, _) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        #expect(try await phone.answer(qr: request.qr, confirm: { false }) == .declined)
        #expect(request.add == nil)
        request.close()
    }

    // MARK: who sends no add

    @Test(arguments: ["no keyholes", "parent phone with no key"]) func thesePhonesSendNoAdd(_ kind: String) async throws {
        let (wantingKH, _) = try await LF.keyholes(.child)
        let phoneKH: LocalKeyholes? = switch kind {
        case "no keyholes": nil
        default: try await LF.keyholes(.parent, makeKey: false).0
        }
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        // 1.48: a parent whose kept key belongs to another account than its own sign-in signs nothing (its sign-in made no key of this account)
        if kind == "parent phone with no key", let keys = phoneKH?.keys { _ = try await keys.use(provider: "google", subject: "acct-9", leave: {}) }
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
        #expect(request.add == nil)
    }

    @Test func aWantingDeviceWithoutKeyholesGetsNoAdd() async throws {
        let (phoneKH, _) = try await LF.keyholes(.parent)
        let wanting = LF.device(), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
        #expect(request.add == nil)
    }

    // MARK: an add that does not fit is ignored, the paid result stays

    @Test(arguments: ["another key", "another role", "tampered", "not parsable"]) func anAddThatDoesNotFitIsIgnored(_ kind: String) async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, _) = try await LF.keyholes(.parent)
        let wanting = LF.device(keyholes: wantingKH)
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        let other = DeviceKeys(store: InMemoryPassStore())
        let otherPub = try await other.use(provider: "google", subject: "acct-2", leave: {})
        func add(_ key: String, _ role: KeyholeRole) throws -> Add { try Keyholes.signAdd(appId: LF.appId, key: key, role: role, issued: LF.now, keys: signerKH.keys) }
        var made: Add?
        switch kind {
        case "another key": made = try add(otherPub, .child)
        case "another role": made = try add(wantingPub, .parent)
        case "tampered": let good = try add(wantingPub, .child); made = Add(key: good.key, role: good.role, issued: good.issued + 1, signer: good.signer, s: good.s)
        default: break
        }
        let reply = LF.reply(q, add: made)
        var json = try JSONEncoder().encode(reply)
        if kind == "not parsable" {
            var o = try #require(try JSONSerialization.jsonObject(with: json) as? [String: Any])
            o["add"] = ["key": 7, "role": "admin"]
            json = try JSONSerialization.data(withJSONObject: o)
        }
        try await c.send(LocalSeal.seal(json, key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value?.productId == "monthly")
        #expect(request.add == nil)
    }

    @Test func aGoodAddOnAHandMadeReplyIsHanded() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, signerPub) = try await LF.keyholes(.parent)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        let reply = LF.reply(q, add: try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys))
        try await c.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value?.productId == "monthly")
        #expect(request.add?.signer == signerPub)
    }

    // MARK: a hello whose k is no key

    /// coveredK / coveredR: what the QR's h covers (the hello's own by default).
    private func helloServer(k: String?, r: String?, coveredK: String?? = nil, coveredR: String?? = nil) async throws -> (qr: String, server: LocalServer) {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token, k: k, r: r))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let ck = coveredK ?? k, cr = coveredR ?? r
        let hash = Keyholes.helloHash(t: token, k: ck, r: cr) ?? Keyholes.helloHash(t: token, k: nil, r: nil)!
        return (LocalQR(id: id, key: key, addresses: bound, port: port, hash: hash).encoded(), server)
    }

    @Test(arguments: [
        "AAAA",                                                       // not 65 bytes
        "not base64 !!",
        Binding.b64u(Data(repeating: 4, count: 65)),                  // 65 bytes, not a point of the curve
    ]) func aHelloKThatIsNotAPointIsRequestInvalid(_ k: String) async throws {
        let (phoneKH, _) = try await LF.keyholes(.parent)
        let (qr, server) = try await helloServer(k: k, r: "child")
        let phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        let asked = Locked(false)
        #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { asked.value = true; return true }) } == "request_invalid")
        #expect(!asked.value)
        server.finish(LoginBillingError(code: "request_gone"))
    }

    @Test func aHelloKWithoutAKnownRoleIsRequestInvalid() async throws {
        let (phoneKH, _) = try await LF.keyholes(.parent), (_, pub) = try await LF.keyholes(.child)
        for r in [nil, "admin"] as [String?] {
            let (qr, server) = try await helloServer(k: pub, r: r)
            let phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
            try await phone.signInLocal("google")
            #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { true }) } == "request_invalid")
            server.finish(LoginBillingError(code: "request_gone"))
        }
    }

    /// Only a phone that would sign checks k: the others carry on as before. (1.49: every phone of this account with a key signs, so only one with no keyholes is left.)
    @Test func aPhoneThatSignsNothingIgnoresTheHellosKey() async throws {
        for kh in [nil] as [LocalKeyholes?] {
            let (qr, server) = try await helloServer(k: "AAAA", r: "child")
            let phone = LF.device(purchases: LF.purchase(), keyholes: kh)
            try await phone.signInLocal("google")
            #expect(try await phone.answer(qr: qr, confirm: { false }) == .declined)
            server.finish(LoginBillingError(code: "request_gone"))
        }
    }

    // MARK: 1.48 K1: the add's token

    /// A none reply with a hand-made add: who made it and which pt it carries.
    private func noneReply(_ q: LocalQR, add: Add, pt: String?) -> LocalReply { LocalReply(id: q.id, s: "none", pt: pt, add: add) }

    private func addNonceToken(_ q: LocalQR, _ add: Add, sub: String = "acct-1", provider: String = "google") -> String {
        LF.idp.token(provider, sub: sub, nonce: Keyholes.addNonce(id: q.id, signer: Binding.fromB64u(add.signer)!), now: LF.now)
    }

    /// Someone who holds only the QR: a key in no relation to the account.
    private func strangerAdd(for key: String) async throws -> Add {
        let stranger = DeviceKeys(store: InMemoryPassStore())
        _ = try await stranger.use(provider: "google", subject: "someone-else", leave: {})
        return try Keyholes.signAdd(appId: LF.appId, key: key, role: .child, issued: LF.now, keys: stranger)
    }

    @Test func aStrangerWithOnlyTheQRGetsNoAddOnANoneReply() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        try await c.send(LocalSeal.seal(JSONEncoder().encode(noneReply(q, add: try await strangerAdd(for: wantingPub), pt: nil)), key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value == nil)         // still not_paid
        #expect(request.add == nil)
    }

    @Test(arguments: ["plain nonce", "another subject", "another provider"]) func aNoneRepliesAddIsKeptOnlyBehindThePtOfTheAccountWithTheAddNonce(_ kind: String) async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        let add = try await strangerAdd(for: wantingPub)
        let pt = switch kind {
        case "plain nonce": LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbp2", id: q.id), now: LF.now)
        case "another subject": addNonceToken(q, add, sub: "acct-2")
        default: addNonceToken(q, add, provider: "apple")
        }
        try await c.send(LocalSeal.seal(JSONEncoder().encode(noneReply(q, add: add, pt: pt)), key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value == nil)
        #expect(request.add == nil)
    }

    @Test func aNoneRepliesAddBehindTheAccountsPtWithTheAddNonceIsKept() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        let add = try await strangerAdd(for: wantingPub)
        try await c.send(LocalSeal.seal(JSONEncoder().encode(noneReply(q, add: add, pt: addNonceToken(q, add))), key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value == nil)
        #expect(request.add == add)
    }

    @Test func aPaidReplyWithAnAddAndAPlainNoncePtIsRefused() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, _) = try await LF.keyholes(.parent)
        let wanting = LF.device(keyholes: wantingKH)
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        var reply = LF.reply(q)                                   // pt with the plain nonce
        reply.add = try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys)
        try await c.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
        #expect(await LF.code { _ = try await waiting.value } == "other_request")
        #expect(request.add == nil)
        #expect(await wanting.paidUntil() == nil)
    }

    // 1.56: the add is taken once the pt has verified, before the proof is judged: a refused proof ends with its own code and leaves the add; another account's pt leaves none.
    @Test(arguments: [("a product the configuration does not name", "product_unknown"), ("another app", "not_this_app")]) func aPaidReplyWhoseProofIsRefusedStillExposesTheAdd(_ proof: String, _ code: String) async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, _) = try await LF.keyholes(.parent)
        for (sub, exposed) in [("acct-1", true), ("acct-2", false)] {
            let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
            let waiting = Task { try await request.awaitPaid() }
            let (c, q, _) = try await LF.peer(request)
            let add = try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys)
            var reply = LF.reply(q, jws: LF.jws(proof), pt: addNonceToken(q, add, sub: sub))
            reply.add = add
            try await c.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
            // 1.57: with the add taken the wanting device still sends taken (the reply was used); with no add (another account's pt) it sends nothing and closes
            let frame = try? await c.readFrame()
            #expect(await LF.code { _ = try await waiting.value } == (exposed ? code : "other_account"))
            #expect((request.add == add) == exposed)
            if exposed {
                let plain = try LocalSeal.open(body: try #require(frame), key: q.key, id: q.id, direction: "taken")
                #expect(try JSONDecoder().decode(LocalTaken.self, from: plain).taken == true)
            } else {
                #expect(frame == nil)
            }
        }
    }

    // 1.57: a refused proof after the add was taken: the phone is told taken and reports sent; the wanting device ends with the proof's own code and keeps the add.
    @Test func aPhoneWhoseProofTheWantingDeviceRefusesStillReportsSentWhenTheAddWasTaken() async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent)
        let rules = AppleRules(bundleIds: LocalVectors.appleRules(sandbox: false).bundleIds, products: ["another-product"], roots: LocalVectors.appleRules(sandbox: false).roots)
        let wanting = LF.device(keyholes: wantingKH, apple: rules), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(await LF.code { _ = try await waiting.value } == "product_unknown")
        #expect(request.add?.key == wantingPub)
    }

    @Test func aNoneReplyWithAnAddMakesThePhoneShowItsSheetAndOneWithoutDoesNot() async throws {
        let sheets = Locked(0)
        let (wantingKH, _) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent), (childKH, _) = try await LF.keyholes(.child)
        // 1.49: any phone of this account with a key signs (the server takes it only from the parent); one with no keyholes does not
        _ = childKH
        for (kh, expected) in [(phoneKH, 1), (nil, 0)] as [(LocalKeyholes?, Int)] {
            sheets.value = 0
            let phone = LF.device(keyholes: kh, sheet: { _ in sheets.value += 1 })
            try await phone.signInLocal("google")
            sheets.value = 0
            let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
            let waiting = Task { try await request.awaitPaid() }
            #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .noPurchase)
            _ = try await waiting.value
            #expect(sheets.value == expected)
            #expect((request.add != nil) == (expected == 1))
        }
    }

    @Test func aPlayProofToAnAppleRequestIsRequestInvalid() async throws {
        let request = try await LF.device().makeRequest(provider: "apple")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q, _) = try await LF.peer(request)
        let reply = LocalReply(id: q.id, s: "google", data: "{}", sig: "AAAA", pt: LF.idp.token("apple", sub: "acct-1", nonce: localNonce(prefix: "lbp2", id: q.id), now: LF.now))
        try await c.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
        #expect(await LF.code { _ = try await waiting.value } == "request_invalid")
    }

    // MARK: 1.48 K2: the QR hash

    @Test(arguments: ["parent", "child", "none"]) func aHelloWhoseKOrRDiffersFromWhatHCoversIsRequestInvalid(_ phoneKind: String) async throws {
        let (_, pub) = try await LF.keyholes(.child), (_, other) = try await LF.keyholes(.child)
        let kh: LocalKeyholes? = phoneKind == "none" ? nil : try await LF.keyholes(phoneKind == "parent" ? .parent : .child).0
        let cases: [(k: String?, r: String?, ck: String??, cr: String??)] = [
            (other, "child", pub, "child"),      // another key than h covers
            (pub, "parent", pub, "child"),       // another role
            (pub, nil, pub, "child"),            // only a k, h over all three
            (pub, nil, .some(nil), .some(nil)),  // only a k, h over the token alone
            (pub, "child", .some(nil), .some(nil)), // k and r, h over the token alone
        ]
        for c in cases {
            let (qr, server) = try await helloServer(k: c.k, r: c.r, coveredK: c.ck, coveredR: c.cr)
            let phone = LF.device(purchases: LF.purchase(), keyholes: kh)
            try await phone.signInLocal("google")
            let asked = Locked(false)
            #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { asked.value = true; return true }) } == "request_invalid")
            #expect(!asked.value)
            server.finish(LoginBillingError(code: "request_gone"))
        }
    }

    // MARK: 1.48: the key follows the sign-in; the sign-in is read again after the confirm

    @Test func signInLocalMakesTheKeyOfItsAccount() async throws {
        let (kh, _) = try await LF.keyholes(.child, makeKey: false)
        #expect(try kh.keys.publicKey() == nil)
        try await LF.device(keyholes: kh).signInLocal("google")
        let made = try kh.keys.publicKey()
        #expect(made != nil)
        let own = try kh.keys.privateKey(provider: "google", subject: "acct-1"), other = try kh.keys.privateKey(provider: "google", subject: "acct-2")
        #expect(own != nil && other == nil)
    }

    @Test func aRequestAfterAnotherAccountsSignInCarriesTheNewKeyAndLeaveRanOnce() async throws {
        let keys = DeviceKeys(store: InMemoryPassStore()), left = Locked(0)
        let kh = try LocalKeyholes(appId: LF.appId, keys: keys, leave: { left.value += 1 })
        let sub = Locked("acct-1"), wanting = LF.device(sub: sub, keyholes: kh)
        try await wanting.signInLocal("google")
        let first = try #require(try keys.publicKey())
        #expect(left.value == 0)
        sub.value = "acct-2"
        let request = try await wanting.makeRequest(provider: "google")
        let hello = try await LF.peer(request).hello
        let second = try keys.publicKey()
        #expect(hello.k != nil && hello.k != first && hello.k == second)
        #expect(left.value == 1)
        request.close()
        // the same account again: no leave, the same key
        let again = try await wanting.makeRequest(provider: "google")
        let sameKey = try await LF.peer(again).hello.k
        #expect(sameKey == hello.k && left.value == 1)
        again.close()
    }

    @Test func withNoLeaveGivenAnotherAccountDeletesTheOldKeyWithNoServerCall() async throws {
        let (kh, first) = try await LF.keyholes(.child)
        let sub = Locked("acct-2")
        try await LF.device(sub: sub, keyholes: kh).signInLocal("google")
        let now = try kh.keys.publicKey()
        #expect(now != nil && now != first)
    }

    @Test func signingOutInsideTheConfirmIsSigninRequiredAndNothingIsSent() async throws {
        let (wantingKH, _) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        #expect(await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { try? await phone.signOutLocal(); return true }) } == "signin_required")
        request.close()
        #expect(await LF.code { _ = try await request.awaitPaid() } == "request_gone")   // no reply reached the wanting device
        #expect(request.add == nil)
    }

    @Test func switchingAccountInsideTheConfirmIsOtherAccountAndNothingIsSent() async throws {
        let (wantingKH, _) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.parent)
        let request = try await LF.device(keyholes: wantingKH).makeRequest(provider: "google")
        let sub = Locked("acct-1"), phone = LF.device(sub: sub, purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        let code = await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { sub.value = "acct-2"; try? await phone.signInLocal("google"); return true }) }
        #expect(code == "other_account")
        request.close()
        #expect(await LF.code { _ = try await request.awaitPaid() } == "request_gone")
    }

    // MARK: 1.48: canonical base64url in the QR

    @Test(arguments: ["id", "k", "h"]) func aQRWithASpareBitSetIsQRInvalid(_ field: String) throws {
        func spare(_ text: String) -> String {                      // the last character with its lowest bit set: the same bytes, another spelling
            let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
            let last = alphabet.firstIndex(of: text.last!)!
            return String(text.dropLast()) + String(alphabet[last | 1])
        }
        // 16 bytes end in a character with 4 spare bits, 32 bytes in one with 2
        let id = Binding.b64u(Data(repeating: 0, count: 16)), key = Data(repeating: 0, count: 16), hash = Binding.b64u(Data(repeating: 0, count: 32))
        let good = LocalQR(id: id, key: key, addresses: ["127.0.0.1"], port: 5, hash: hash)
        _ = try LocalQR.parse(good.encoded(), allow: LF.allow)
        let bad: LocalQR = switch field {
        case "id": LocalQR(id: spare(id), key: key, addresses: ["127.0.0.1"], port: 5, hash: hash)
        case "h": LocalQR(id: id, key: key, addresses: ["127.0.0.1"], port: 5, hash: spare(hash))
        default: good
        }
        var text = bad.encoded()
        if field == "k" {
            let json = try #require(try JSONSerialization.jsonObject(with: Binding.fromB64u(String(good.encoded().dropFirst(5)))!) as? [String: Any])
            var o = json
            o["k"] = spare(Binding.b64u(key))
            text = "lbq4:" + Binding.b64u(try JSONSerialization.data(withJSONObject: o))
        }
        #expect(throws: LoginBillingError(code: "qr_invalid")) { _ = try LocalQR.parse(text, allow: LF.allow) }
    }

    // MARK: the reply's text

    @Test func theReplyNeverPrintsItsAdd() throws {
        let add = Add(key: "KEYPOINT", role: .child, issued: 1, signer: "SIGNERPOINT", s: "SIGNATURE")
        let reply = LocalReply(id: "i", s: "none", add: add)
        for text in ["\(reply)", String(reflecting: reply), String(describing: reply)] { #expect(text == "LocalReply(s: none)") }
        let json = String(decoding: try JSONEncoder().encode(LocalReply(id: "i", s: "none")), as: UTF8.self)
        #expect(!json.contains("add"))                         // nil omitted
        let back = try JSONDecoder().decode(LocalReply.self, from: JSONEncoder().encode(reply))
        #expect(back == reply)
        let hello = String(decoding: try JSONEncoder().encode(LocalHello(t: "tok")), as: UTF8.self)
        #expect(!hello.contains("\"k\"") && !hello.contains("\"r\""))
    }
}


@Suite struct LocalJoinLinkTests {
    @Test func theQrIsTheJoinLinkOfTheAppIdWithTheLbq4TextInItsFragment() async throws {
        // 1.49: the keyholes' app id when the rules name none; the bare text with neither
        let (kh, _) = try await LF.keyholes(.child)
        let request = try await LF.device(keyholes: kh).makeRequest(provider: "google")
        #expect(request.qr.hasPrefix("https://login-billing.kitepon.dev/join/\(LF.appId)#lbq4:"))
        #expect(try LocalQR.parse(request.qr, allow: { _ in true }).port > 0)
        let bare = try await LF.device().makeRequest(provider: "google")
        #expect(bare.qr.hasPrefix("lbq4:"))
        #expect(LocalQR.link(appId: "dev.example.app", "lbq4:x") == "https://login-billing.kitepon.dev/join/dev.example.app#lbq4:x")
        #expect(LocalQR.link(appId: "app id with spaces", "lbq4:x") == "lbq4:x")
        let lbq4 = LocalQR(id: Binding.b64u(Data(repeating: 1, count: 16)), key: Data(repeating: 2, count: 16), addresses: ["192.168.1.20"], port: 51234, hash: nil).encoded()
        #expect(scannerAccepts(LocalQR.link(appId: "dev.example.app", lbq4)) && scannerAccepts(lbq4))
        #expect(!scannerAccepts("https://login-billing.kitepon.dev/join/dev.example.app"))
    }
}

@Suite struct LocalConfirmRoleTests {
    /// 1.54: the phone's confirm is told the role the hello asks for, so a hand-over is told from a child's add.
    @Test(arguments: [(false, KeyholeRole.child), (true, KeyholeRole.parent)]) func theConfirmIsToldTheHellosRole(_ c: (Bool, KeyholeRole)) async throws {
        let (wantingKH, _) = try await LF.keyholes(.child), (phoneKH, _) = try await LF.keyholes(.child)
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google", handOver: c.0)
        let waiting = Task { try await request.awaitPaid() }
        let told = Locked<KeyholeRole?>(nil)
        #expect(try await phone.answer(qr: request.qr, confirm: { (role: KeyholeRole?) async -> Bool in told.value = role; return true }) == .sent)
        _ = try await waiting.value
        #expect(told.value == c.1)
        // the existing no-input confirm is unchanged
        let again = try await wanting.makeRequest(provider: "google")
        let waitingAgain = Task { try await again.awaitPaid() }
        #expect(try await phone.answer(qr: again.qr, confirm: { true }) == .sent)
        _ = try await waitingAgain.value
    }
}
