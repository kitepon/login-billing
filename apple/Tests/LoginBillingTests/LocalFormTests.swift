import CryptoKit
import Foundation
import Security
import Testing
@testable import LoginBilling

/// A throwaway identity provider: its own RSA key, its published keys, and tokens it signs. Tests only; the vectors' tokens are bound to one request id.
final class TestIdP: @unchecked Sendable {
    private let key: SecKey
    let jwks: Data

    init() {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048, kSecAttrIsPermanent as String: false]
        key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)!
        let der = [UInt8](SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(key)!, nil)! as Data)
        var i = 1
        func length() -> Int { var l = Int(der[i]); i += 1; if l & 0x80 != 0 { let c = l & 0x7F; l = 0; for _ in 0..<c { l = l << 8 | Int(der[i]); i += 1 } }; return l }
        _ = length()
        i += 1; let nl = length(); var n = Data(der[i..<i + nl]); i += nl
        i += 1; let el = length(); let e = Data(der[i..<i + el])
        while n.first == 0 { n.removeFirst() }
        jwks = try! JSONSerialization.data(withJSONObject: ["keys": [["kty": "RSA", "kid": "k1", "alg": "RS256", "n": Binding.b64u(n), "e": Binding.b64u(e)]]])
    }

    func token(_ provider: String, sub: String, nonce: String, now: Date, expiresIn: Double = 3000, aud audience: String? = nil) -> String {
        let iss = provider == "apple" ? "https://appleid.apple.com" : "https://accounts.google.com"
        let aud = audience ?? (provider == "apple" ? "dev.example.app" : "ios-client.apps.googleusercontent.com")
        func part(_ o: [String: Any]) -> String { Binding.b64u(try! JSONSerialization.data(withJSONObject: o)) }
        let iat = now.timeIntervalSince1970 - 60
        let signing = part(["alg": "RS256", "kid": "k1", "typ": "JWT"]) + "." + part(["iss": iss, "aud": aud, "sub": sub, "iat": iat, "exp": now.timeIntervalSince1970 + expiresIn, "nonce": nonce])
        let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, Data(signing.utf8) as CFData, nil)! as Data
        return signing + "." + Binding.b64u(sig)
    }
}

enum LF {
    static let idp = TestIdP()
    static let good = "a subscription, paid until its expiresDate"
    static var now: Date { LocalVectors.date(LocalVectors.section("apple")["now"] as! Double) }
    static func jws(_ name: String = good) -> String { LocalVectors.appleCases.first { $0.name == name }!.a }
    static func purchase(_ name: String = good) -> [OwnPurchase] { [OwnPurchase(productId: "monthly", jws: jws(name))] }
    static var goodUntil: Date { LocalVectors.date(LocalVectors.appleCases.first { $0.name == good }!.expect.until!) }
    /// 1.61: the networks of a phone on 127.0.0.0/8, so a dead port or a silent listener on 127.0.0.1 is "not_answering".
    // the phone is 127.0.0.2 on 127.0.0.0/8: the wanting device at 127.0.0.1 is in its network and is not its own address (1.61, 0.25.1)
    static let loopback: [LocalAddress.Network] = [("127.0.0.2", 8)]
    static func allow(_ a: String) -> Bool { a == "127.0.0.1" || LocalAddress.isPrivate(a) }

    /// One device. The provider's token carries `sub` (a box, so a test can change account between two sheets).
    static func device(sub: Locked<String> = Locked("acct-1"), store: PassStore = InMemoryPassStore(), purchases: [OwnPurchase] = [], addresses: [String] = ["127.0.0.1"],
                       clock: Locked<Date> = Locked(now), lifetime: TimeInterval = 600, openWait: TimeInterval = 5, freeAccounts: [String] = [],
                       keyholes: LocalKeyholes? = nil, log: (@Sendable (String) -> Void)? = nil, appId: String? = nil, codeWait: TimeInterval = 5, networks: [LocalAddress.Network]? = nil, connect: (@Sendable (String, UInt16, TimeInterval) async throws -> LocalChannel)? = nil, apple: AppleRules = LocalVectors.appleRules(sandbox: false),
                       audiences: [String] = ["ios-client.apps.googleusercontent.com", "dev.example.app"], appleWeb: AppleWebRules? = nil,
                       browser: @escaping @Sendable (URL) async throws -> Void = { _ in }, returnTimeout: TimeInterval = 10, jwks: @escaping @Sendable (String) async throws -> Data = { _ in idp.jwks }, sheet: @escaping @Sendable (String) -> Void = { _ in }) -> LocalForm {
        let rules = LocalRules(apple: apple, play: LocalVectors.playRules(), audiences: audiences, freeAccounts: freeAccounts, appId: appId, appleWeb: appleWeb)
        let seams = LocalSeams(jwks: jwks, identity: { provider, nonce in sheet(provider); return idp.token(provider, sub: sub.value, nonce: nonce, now: clock.value) },
                               now: { clock.value }, addresses: { addresses }, allow: { allow($0) }, networks: { networks ?? LocalAddress.networks() }, connect: connect ?? { try await LocalChannel.connect($0, port: $1, timeout: $2) }, purchases: { purchases }, lifetime: lifetime, connectTimeout: 2, openWait: openWait, helloWait: 5, takenWait: 5, codeWait: codeWait, openBrowser: browser, returnTimeout: returnTimeout)
        return LocalForm(rules: rules, store: store, seams: seams, keyholes: keyholes, log: log)
    }

    /// A phone that is already signed in (1.44 F7: answer opens no sheet of its own).
    static func phone(_ provider: String = "google", purchases: [OwnPurchase] = [], networks: [LocalAddress.Network]? = nil, codeWait: TimeInterval = 5) async throws -> LocalForm {
        let d = device(purchases: purchases, codeWait: codeWait, networks: networks)
        try await d.signInLocal(provider)
        return d
    }

    static func code(_ body: () async throws -> Void) async -> String? {
        do { try await body(); return nil } catch let e as LoginBillingError { return e.code } catch { return "other:\(error)" }
    }

    static func channel(_ request: LocalRequest) async throws -> (LocalChannel, LocalQR) {
        let q = try LocalQR.parse(request.qr, allow: allow)
        return (try await LocalChannel.connect("127.0.0.1", port: q.port, timeout: 2), q)
    }

    /// A reply for `request` with a valid token of this account unless told otherwise.
    /// 1.48 K1: with an add, the pt carries the add's nonce (the plain one otherwise).
    static func reply(_ q: LocalQR, s: String = "apple", jws: String? = jws(), pt: String? = nil, sub: String = "acct-1", provider: String = "google", add: Add? = nil) -> LocalReply {
        let nonce = add.flatMap { Binding.fromCanonicalB64u($0.signer) }.map { Keyholes.addNonce(id: q.id, signer: $0) } ?? localNonce(prefix: "lbp2", id: q.id)
        return LocalReply(id: q.id, s: s, jws: jws, pt: pt ?? idp.token(provider, sub: sub, nonce: nonce, now: now), add: add)
    }
}

@Suite struct LocalFormTests {
    // MARK: the good paths

    @Test func theKeptSignInIsReadableAsProviderAndAccountHashNeverTheSubject() async throws {
        // 1.48 11.10: a product shows "signed in" and gets the hash freeAccounts is configured with
        let d = LF.device()
        #expect(try await d.keptSignIn() == nil)
        try await d.signInLocal("google")
        let hex = SHA256.hash(data: Data("google:acct-1".utf8)).map { String(format: "%02x", $0) }.joined()
        #expect(try await d.keptSignIn() == LocalSignIn(provider: "google", account: hex))
        try await d.signOutLocal()
        #expect(try await d.keptSignIn() == nil)
    }

    @Test(arguments: ["google", "apple"]) func goodPathEndToEnd(_ provider: String) async throws {
        let wanting = LF.device(), phone = try await LF.phone(provider, purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: provider)
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        let paid = try await waiting.value
        #expect(paid == LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"))
        #expect(await wanting.paidUntil() == paid)
        #expect(try await wanting.signedIn?.provider == provider)
        try await wanting.signOutLocal()
        #expect(await wanting.paidUntil() == nil)
        #expect(try await wanting.signedIn == nil)
    }

    @Test func noPurchaseIsNotPaid() async throws {
        let wanting = LF.device(), phone = try await LF.phone()
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .noPurchase)
        #expect(try await waiting.value == nil)
        #expect(await wanting.paidUntil() == nil)
    }

    @Test func declinedSendsNothing() async throws {
        let wanting = LF.device(), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        #expect(try await phone.answer(qr: request.qr, confirm: { false }) == .declined)
        request.close()
        #expect(await LF.code { _ = try await request.awaitPaid() } == "request_gone")
    }

    /// 1.46: every wanting device signs in by itself; a hello without its token is no request of this form, and nothing is sent.
    @Test func helloWithoutTokenIsRequestInvalid() async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: nil))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: nil).encoded()
        let phone = try await LF.phone(purchases: LF.purchase())
        #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { true }) } == "request_invalid")
        server.finish(LoginBillingError(code: "request_gone"))
    }

    // MARK: refusals on the phone

    @Test func phoneRefusesAnotherAccount() async throws {
        let wanting = LF.device(sub: Locked("acct-1")), phone = LF.device(sub: Locked("acct-2"), purchases: LF.purchase())
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let asked = Locked(false)
        #expect(await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { asked.value = true; return true }) } == "other_account")
        #expect(!asked.value)
        request.close()
    }

    @Test(arguments: [true, false]) func phoneRefusesATokenThatDoesNotMatchTheQRHash(_ hashGiven: Bool) async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: hashGiven ? Binding.b64u(Data(count: 32)) : nil).encoded()
        #expect(await LF.code { _ = try await LF.device(purchases: LF.purchase()).answer(qr: qr, confirm: { true }) } == "request_invalid")
        server.finish(LoginBillingError(code: "request_gone"))
    }

    @Test func phoneRefusesATokenForAnotherRequest() async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: Binding.b64u(randomBytes(16))), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: Binding.b64u(Data(SHA256.hash(data: Data(token.utf8))))).encoded()
        #expect(await LF.code { _ = try await LF.device().answer(qr: qr, confirm: { true }) } == "other_request")
        server.finish(LoginBillingError(code: "request_gone"))
    }

    @Test func unreachableWhenNobodyListens() async throws {
        let qr = LocalQR(id: Binding.b64u(randomBytes(16)), key: randomBytes(16), addresses: ["127.0.0.1"], port: 1, hash: nil).encoded()
        #expect(await LF.code { _ = try await LF.device().answer(qr: qr, confirm: { true }) } == "unreachable_same_wifi")
    }

    @Test func noPrivateAddressFailsAtOnce() async throws {
        #expect(await LF.code { _ = try await LF.device(addresses: []).makeRequest(provider: "google") } == "unreachable_same_wifi")
    }

    @Test func phoneRefusesAPublicAddress() async throws {
        let qr = LocalQR(id: Binding.b64u(randomBytes(16)), key: randomBytes(16), addresses: ["8.8.8.8"], port: 80, hash: nil).encoded()
        #expect(await LF.code { _ = try await LF.device().answer(qr: qr, confirm: { true }) } == "qr_invalid")
    }

    // MARK: the listener

    /// A connection that does not open under the key, or whose reply is not for this request, is dropped and the listener waits on for the good phone.
    @Test func aFrameThatDoesNotOpenIsDroppedAndTheListenerWaitsOn() async throws {
        let wanting = LF.device(), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let open = Data(#"{"v":1}"#.utf8), none = { (id: String) in Data(#"{"v":1,"id":"\#(id)","s":"none"}"#.utf8) }
        func intruder() async throws -> (LocalChannel, LocalQR) { try await LF.channel(request) }
        func dropped(_ c: LocalChannel) async { #expect(await LF.code { _ = try await c.read(1) } == "connection_closed") }

        var (c, q) = try await intruder()                      // an open sealed under another key
        try await c.send(LocalSeal.seal(open, key: randomBytes(16), id: q.id, direction: "open"))
        await dropped(c)
        (c, q) = try await intruder()                          // the right key, another direction
        try await c.send(LocalSeal.seal(open, key: q.key, id: q.id, direction: "hello"))
        await dropped(c)
        (c, q) = try await intruder()                          // a good open, then a reply under another key
        try await c.send(LocalSeal.seal(open, key: q.key, id: q.id, direction: "open"))
        _ = try await c.readFrame()
        try await c.send(LocalSeal.seal(none(q.id), key: randomBytes(16), id: q.id, direction: "reply"))
        await dropped(c)
        (c, q) = try await intruder()                          // a good open, then a reply that names another request
        try await c.send(LocalSeal.seal(open, key: q.key, id: q.id, direction: "open"))
        _ = try await c.readFrame()
        try await c.send(LocalSeal.seal(none("another-request"), key: q.key, id: q.id, direction: "reply"))
        await dropped(c)

        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
    }

    /// The listener says nothing to a connection that has not opened: a read ends only by our own deadline, never with data.
    @Test func nothingIsSaidBeforeAValidOpen() async throws {
        let request = try await LF.device().makeRequest(provider: "google")
        let (c, _) = try await LF.channel(request)
        let timer = c.deadline(0.4)
        defer { timer.cancel() }
        #expect(await LF.code { _ = try await c.read(1) } == "connection_closed")
        request.close()
    }

    @Test func aLengthOver16KiBIsDroppedBeforeItsBodyIsRead() async throws {
        let request = try await LF.device().makeRequest(provider: "google")
        let (intruder, _) = try await LF.channel(request)
        try await intruder.send(Data([0, 0, 0x40, 0x01]))
        #expect(await LF.code { _ = try await intruder.read(1) } == "connection_closed")
        request.close()
    }

    @Test func atMostEightConnectionsAtOnce() async throws {
        let request = try await LF.device(openWait: 30).makeRequest(provider: "google")
        var held: [LocalChannel] = []
        for _ in 0..<LocalServer.maxConnections { held.append(try await LF.channel(request).0) }
        let (ninth, _) = try await LF.channel(request)
        #expect(await LF.code { _ = try await ninth.read(1) } == "connection_closed")
        request.close()
    }

    /// 1.36 step 3b: eight silent connections are dropped after the open wait (injected short), and then the good phone gets in.
    @Test func silentConnectionsDoNotKeepTheGoodPhoneOut() async throws {
        let wanting = LF.device(openWait: 0.5), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        var held: [LocalChannel] = []
        for _ in 0..<LocalServer.maxConnections { held.append(try await LF.channel(request).0) }
        for c in held { #expect(await LF.code { _ = try await c.read(1) } == "connection_closed") }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
    }

    /// A reply that opens ends the request whatever accept decides; the refused phone is told by a missing taken.
    @Test func aRefusedReplyEndsTheRequestAndThePhoneIsTold() async throws {
        let sub = Locked("acct-1")
        let wanting = LF.device(), phone = LF.device(sub: sub, purchases: LF.purchase())
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        sub.value = "acct-2" // the phone's fresh token (pt) is another account's
        #expect(await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { true }) } == "device_refused")
        #expect(await LF.code { _ = try await waiting.value } == "other_account")
        #expect(await LF.code { _ = try await LF.device().answer(qr: request.qr, confirm: { true }) } == "unreachable_same_wifi")
    }

    @Test func aSecondReplyIsRefused() async throws {
        let wanting = LF.device(), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        _ = try await waiting.value
        // The listener is closed: another phone finds nobody.
        #expect(await LF.code { _ = try await phone.answer(qr: request.qr, confirm: { true }) } == "unreachable_same_wifi")
        // And the open request is gone for accept itself.
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        #expect(await LF.code { _ = try await wanting.accept(LF.reply(q)) } == "request_gone")
    }

    @Test func closesAfterItsLifetime() async throws {
        let wanting = LF.device(lifetime: 0.4)
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        #expect(await LF.code { _ = try await request.awaitPaid() } == "request_expired")
        #expect(await LF.code { _ = try await wanting.accept(LF.reply(q)) } == "request_gone")
        #expect(await LF.code { _ = try await LF.device().answer(qr: request.qr, confirm: { true }) } == "unreachable_same_wifi")
    }

    @Test func closeEndsTheWait() async throws {
        let request = try await LF.device().makeRequest(provider: "apple")
        let waiting = Task { try await request.awaitPaid() }
        try await Task.sleep(nanoseconds: 100_000_000)
        request.close()
        #expect(await LF.code { _ = try await waiting.value } == "request_gone")
    }

    // MARK: accept

    @Test func acceptRefusesWhatIsNotItsOwn() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        // Each refusal consumes the open request, so each one gets its own.
        func refused(_ reply: (LocalQR) -> LocalReply, _ expected: String) async throws {
            let r = try await wanting.makeRequest(provider: "google")
            let rq = try LocalQR.parse(r.qr, allow: LF.allow)
            #expect(await LF.code { _ = try await wanting.accept(reply(rq)) } == expected, "\(expected)")
            r.close()
        }
        request.close()
        #expect(await LF.code { _ = try await wanting.accept(LF.reply(q)) } == "request_gone")
        try await refused({ LocalReply(id: "unknown", s: "apple", jws: LF.jws(), pt: $0.id) }, "request_gone")
        try await refused({ LocalReply(id: $0.id, s: "apple", jws: LF.jws()) }, "proof_invalid")
        try await refused({ LF.reply($0, pt: LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: $0.id), now: LF.now)) }, "other_request")
        try await refused({ LF.reply($0, sub: "acct-2") }, "other_account")
        try await refused({ LF.reply($0, pt: LF.idp.token("apple", sub: "acct-1", nonce: localNonce(prefix: "lbp2", id: $0.id), now: LF.now)) }, "request_invalid")
        try await refused({ LF.reply($0, pt: LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbp2", id: $0.id), now: LF.now.addingTimeInterval(-7200))) }, "request_expired")
        try await refused({ LF.reply($0, jws: "not a jws") }, "proof_invalid")
        try await refused({ LF.reply($0, jws: LF.jws("revoked")) }, "revoked")
        try await refused({ LF.reply($0, jws: LF.jws("another app")) }, "not_this_app")
        try await refused({ LF.reply($0, jws: LF.jws("a product the configuration does not name")) }, "product_unknown")
        try await refused({ LF.reply($0, jws: LF.jws("a period that has ended")) }, "ended")
        try await refused({ LF.reply($0, jws: LF.jws("a changed byte in the payload")) }, "proof_invalid")
        try await refused({ LF.reply($0, s: "bitcoin") }, "proof_invalid")
    }

    @Test func aPlayReplyCountsFromTheTokenTime() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        let play = LocalVectors.playCases.first { $0.name == "a subscription purchase" }!
        var reply = LF.reply(q, s: "google", jws: nil)
        reply.data = play.a; reply.sig = play.b
        let paid = try await wanting.accept(reply)
        #expect(paid == LocalPaid(productId: "monthly", until: LF.now.addingTimeInterval(-60 + 31 * 86_400), store: "google"))
        #expect(await wanting.paidUntil() == paid)
    }

    @Test func aChangedPlayProofIsRefused() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        let play = LocalVectors.playCases.first { $0.name == "a changed byte in the data" }!
        var reply = LF.reply(q, s: "google", jws: nil)
        reply.data = play.a; reply.sig = play.b
        #expect(await LF.code { _ = try await wanting.accept(reply) } == "proof_invalid")
    }

    @Test func noneIsNotPaidAndConsumesTheRequest() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        #expect(try await wanting.accept(LocalReply(id: q.id, s: "none")) == nil)
        #expect(await LF.code { _ = try await wanting.accept(LocalReply(id: q.id, s: "none")) } == "request_gone")
    }

    @Test func paidUntilChecksTheKeptReplyAgainstNow() async throws {
        let clock = Locked(LF.now)
        let store = InMemoryPassStore()
        let wanting = LF.device(store: store, clock: clock)
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        let paid = try await wanting.accept(LF.reply(q))
        #expect(paid?.until == LF.goodUntil)
        clock.value = LF.goodUntil.addingTimeInterval(-1)
        #expect(await wanting.paidUntil() == paid)
        clock.value = LF.goodUntil
        #expect(await wanting.paidUntil() == nil)
        // A new device object on the same store still reads it (kept on the device).
        clock.value = LF.now
        #expect(await LF.device(store: store, clock: clock).paidUntil() == paid)
    }

    // 1.40: no sign-in kept, no pay, whatever paid record remains (1.31: a sign-out that failed to delete the paid record still leaves the device unpaid).
    @Test func aPaidRecordWithoutItsSignInPaysNothing() async throws {
        let store = InMemoryPassStore()
        let wanting = LF.device(store: store)
        let request = try await wanting.makeRequest(provider: "google")
        let paid = try await wanting.accept(LF.reply(try LocalQR.parse(request.qr, allow: LF.allow)))
        let before = await wanting.paidUntil()
        #expect(paid != nil && before == paid)
        try store.delete("local.signin")
        #expect(try store.read("local.paid") != nil)
        #expect(await wanting.paidUntil() == nil)
    }

    @Test func aNewSignInOfAnotherAccountDropsTheKeptReply() async throws {
        let sub = Locked("acct-1")
        let wanting = LF.device(sub: sub)
        let request = try await wanting.makeRequest(provider: "google")
        _ = try await wanting.accept(LF.reply(try LocalQR.parse(request.qr, allow: LF.allow)))
        #expect(await wanting.paidUntil() != nil)
        sub.value = "acct-2"
        try await wanting.signInLocal("google")
        #expect(await wanting.paidUntil() == nil)
    }

    @Test func nothingSensitiveInAReplyDescription() {
        let r = LocalReply(id: "id", s: "apple", jws: "SECRET-PROOF", pt: "SECRET-TOKEN")
        #expect(!"\(r) \(String(reflecting: r))".contains("SECRET"))
    }
}

/// 0.22.1: one listener serves every address of the request (macOS refused a second address-bound listener on the same port, and the QR lost the address silently).
@Suite struct LocalTwoAddressesTests {
    static func helloOver(_ address: String, _ request: LocalRequest) async throws -> Bool {
        let q = try LocalQR.parse(request.qr, allow: { _ in true })
        let c = try await LocalChannel.connect(address, port: q.port, timeout: 2)
        defer { c.cancel() }
        try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: q.key, id: q.id, direction: "open"))
        return (try? LocalSeal.open(body: try await c.readFrame(), key: q.key, id: q.id, direction: "hello")) != nil
    }

    @Test func bothAddressesAreInTheQrAndEachIsServed() async throws {
        let request = try await LF.device(addresses: ["127.0.0.1", "::1"]).makeRequest(provider: "google")
        #expect(try LocalQR.parse(request.qr, allow: { _ in true }).addresses == ["127.0.0.1", "::1"])
        #expect(try await Self.helloOver("::1", request))
        #expect(try await Self.helloOver("127.0.0.1", request))
    }

    @Test func fiveAddressesWithTheLanLastPutTheLanInTheQr() async throws {
        let ordered = LocalAddress.byReach([("10.0.0.22", "br-1a2b3c"), ("10.0.0.18", "docker0"), ("10.0.0.23", "br-4d5e6f"), ("10.0.0.19", "veth01"), ("127.0.0.1", "enp46s0")], route: ["127.0.0.1"])
        let lines = Locked<[String]>([])
        let request = try await LF.device(addresses: ordered, log: { line in lines.value.append(line) }).makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: { _ in true })
        #expect(q.addresses.count == 4 && q.addresses.first == "127.0.0.1")
        #expect(try await Self.helloOver("127.0.0.1", request))
        #expect(lines.value == ["login-billing local: 1 private addresses left out of the QR (at most 4)"])
    }

    @Test func moreThanFourAddressesGiveFourInTheQrAndACountInTheLog() async throws {
        let lines = Locked<[String]>([])
        let request = try await LF.device(addresses: ["127.0.0.1", "::1", "10.0.0.1", "10.0.0.2", "10.0.0.3"], log: { line in lines.value.append(line) }).makeRequest(provider: "google")
        #expect(try LocalQR.parse(request.qr, allow: { _ in true }).addresses.count == 4)
        #expect(lines.value == ["login-billing local: 1 private addresses left out of the QR (at most 4)"])
    }

    @Test func aConnectionToAnAddressThatIsNotTheRequestsIsClosedBeforeAnything() async throws {
        let request = try await LF.device(addresses: ["::1"]).makeRequest(provider: "google")
        #expect(try LocalQR.parse(request.qr, allow: { _ in true }).addresses == ["::1"])
        #expect(try await Self.helloOver("::1", request))
        #expect(!(try await Self.helloOver("127.0.0.1", request)))
    }
}

/// 1.52 (0.22.3): "start here" on a device in no entry: the request's own sign-in is kept with no second sheet, and the request ends.
@Suite struct LocalKeepSignInTests {
    @Test func keepSignInKeepsTheRequestsSignInWithNoSecondIdentityCall() async throws {
        let sheets = Locked(0)
        let d = LF.device(sheet: { _ in sheets.value += 1 })
        let request = try await d.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await d.keptSignIn() == nil)
        try await request.keepSignIn()
        #expect(sheets.value == 1)
        #expect(try await d.keptSignIn()?.provider == "google")
        #expect(await LF.code { _ = try await waiting.value } == "request_gone")
        #expect(await LF.code { try await request.keepSignIn() } == "request_gone")
    }
}
