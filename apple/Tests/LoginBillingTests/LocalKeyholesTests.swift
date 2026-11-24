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
        return (try LocalKeyholes(appId: appId, role: role, keys: keys), pub)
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
        let request = try await wanting.makeRequest(provider: "google")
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
        let (noKey, _) = try await LF.keyholes(.child, makeKey: false)
        let keyless = try await LF.device(keyholes: noKey).makeRequest(provider: "google")
        let none = try await LF.peer(keyless).hello
        #expect(none.k == nil && none.r == nil)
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

    @Test(arguments: ["no keyholes", "child phone", "parent phone with no key"]) func thesePhonesSendNoAdd(_ kind: String) async throws {
        let (wantingKH, _) = try await LF.keyholes(.child)
        let phoneKH: LocalKeyholes? = switch kind {
        case "no keyholes": nil
        case "child phone": try await LF.keyholes(.child).0
        default: try await LF.keyholes(.parent, makeKey: false).0
        }
        let wanting = LF.device(keyholes: wantingKH), phone = LF.device(purchases: LF.purchase(), keyholes: phoneKH)
        try await phone.signInLocal("google")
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
        var reply = LF.reply(q)
        var json: Data
        switch kind {
        case "another key": reply.add = try add(otherPub, .child)
        case "another role": reply.add = try add(wantingPub, .parent)
        case "tampered": let good = try add(wantingPub, .child); reply.add = Add(key: good.key, role: good.role, issued: good.issued + 1, signer: good.signer, s: good.s)
        default: break
        }
        json = try JSONEncoder().encode(reply)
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
        var reply = LF.reply(q)
        reply.add = try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys)
        try await c.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
        #expect(try await waiting.value?.productId == "monthly")
        #expect(request.add?.signer == signerPub)
    }

    // MARK: a hello whose k is no key

    private func helloServer(k: String?, r: String?) async throws -> (qr: String, server: LocalServer) {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token, k: k, r: r))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let hash = Binding.b64u(Data(SHA256.hash(data: Data(token.utf8))))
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

    /// Only a phone that would sign checks k: the others carry on as before.
    @Test func aPhoneThatSignsNothingIgnoresTheHellosKey() async throws {
        let (childKH, _) = try await LF.keyholes(.child)
        for kh in [nil, childKH] as [LocalKeyholes?] {
            let (qr, server) = try await helloServer(k: "AAAA", r: "child")
            let phone = LF.device(purchases: LF.purchase(), keyholes: kh)
            try await phone.signInLocal("google")
            #expect(try await phone.answer(qr: qr, confirm: { false }) == .declined)
            server.finish(LoginBillingError(code: "request_gone"))
        }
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
