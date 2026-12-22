import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

// 1.38: the repairs of the audit of 0.20.0 (contract section 10, "Rulings on the one audit"), apple part.

/// A store whose delete of chosen accounts fails, like a locked Keychain.
final class StubbornStore: PassStore, @unchecked Sendable {
    let inner = InMemoryPassStore()
    let failDeletes = Locked<Set<String>>([])
    let failReads = Locked<Set<String>>([])
    let failAllReads = Locked(false)
    func read(_ account: String) throws -> Data? {
        if failAllReads.value || failReads.value.contains(account) { throw LoginBillingError(code: "keychain", status: -25308) }
        return try inner.read(account)
    }
    func write(_ account: String, _ data: Data) throws { try inner.write(account, data) }
    func delete(_ account: String) throws {
        if failDeletes.value.contains(account) { throw LoginBillingError(code: "keychain", status: -25244) }
        try inner.delete(account)
    }
}

/// Holds the first published-keys read after it is armed, so a test can act while an accept is on its way.
final class KeysHold: @unchecked Sendable {
    private let armed = Locked(false), arrived = Locked(false), released = Locked(false)
    func arm() { armed.value = true }
    func release() { released.value = true }
    func arrival() async { while !arrived.value { try? await Task.sleep(nanoseconds: 2_000_000) } }
    func pass() async {
        guard armed.value else { return }
        armed.value = false; arrived.value = true
        while !released.value { try? await Task.sleep(nanoseconds: 2_000_000) }
    }
}

/// Answers every request with a redirect to /target (counted) or, at /target, 200 with a body of `size` bytes.
final class RedirectingProtocol: URLProtocol, @unchecked Sendable {
    static let hits = Locked<[String]>([])
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!
        Self.hits.append(url.path)
        if url.path == "/target" {
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(#"{"keys":[]}"#.utf8))
            client?.urlProtocolDidFinishLoading(self)
        } else {
            let to = URL(string: "https://elsewhere.test/target")!
            let moved = HTTPURLResponse(url: url, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: ["Location": to.absoluteString])!
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: to), redirectResponse: moved)
            // The delegate may refuse the redirect: then the 302 itself is the answer and must end.
            client?.urlProtocol(self, didReceive: moved, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
        }
    }
    override func stopLoading() {}
}

/// Answers 200 with `size` bytes.
final class SizedProtocol: URLProtocol, @unchecked Sendable {
    static let size = Locked(0)
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(repeating: 0x20, count: Self.size.value))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// LF.code, but "timeout" when the call has not ended after `seconds` (a request that was never ended would wait for ever).
func within(_ seconds: Double, _ body: @escaping @Sendable () async throws -> Void) async -> String? {
    await withTaskGroup(of: String?.self) { group in
        group.addTask { await LF.code(body) }
        group.addTask { try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000)); return "timeout" }
        let first = await group.next()!
        group.cancelAll()
        return first
    }
}

@Suite(.serialized, .timeLimit(.minutes(1))) struct LocalRepairsTests {
    // MARK: item 1: L3 (h21)

    @Test func aReplyAfterASignOutIsDiscarded() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        try await wanting.signOutLocal()
        #expect(await LF.code { _ = try await wanting.accept(LF.reply(q)) } == "request_gone")
        #expect(await wanting.paidUntil() == nil)
        #expect(try await wanting.signedIn == nil)
        #expect(await LF.code { _ = try await request.awaitPaid() } == "request_gone")
    }

    /// Nothing kept: a sign-in as B (not the kept same-provider account, here none) ends a request made as A.
    @Test func aReplyAfterASignInOfAnotherSubjectIsDiscarded() async throws {
        let sub = Locked("acct-1")
        let wanting = LF.device(sub: sub)
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        sub.value = "acct-2"
        try await wanting.signInLocal("google")
        #expect(await LF.code { _ = try await wanting.accept(LF.reply(q)) } == "request_gone")
        #expect(await wanting.paidUntil() == nil)
        #expect(try await wanting.signedIn?.subject == "acct-2")
    }

    /// Only a changed account drops the open requests: with A kept, more requests of A and A signing in again leave the first one standing.
    @Test func aSignInOfTheSameSubjectKeepsOpenRequests() async throws {
        let wanting = LF.device()
        try await wanting.signInLocal("google")
        let first = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(first.qr, allow: LF.allow)
        _ = try await wanting.makeRequest(provider: "google")
        try await wanting.signInLocal("google")
        #expect(try await wanting.accept(LF.reply(q))?.productId == "monthly")
    }

    // MARK: 1.37: a request's token replaces the kept sign-in at accept, not at makeRequest

    /// A kept with a paid record; a request made as B and closed without a reply leaves A and its record alone.
    @Test func aRequestMadeAsAnotherSubjectChangesNothingUntilItsReplyIsAccepted() async throws {
        let sub = Locked("acct-1")
        let wanting = LF.device(sub: sub)
        let first = try await wanting.makeRequest(provider: "google")
        let paid = try await wanting.accept(LF.reply(try LocalQR.parse(first.qr, allow: LF.allow)))
        sub.value = "acct-2"
        let request = try await wanting.makeRequest(provider: "google")
        request.close()
        #expect(try await wanting.signedIn?.subject == "acct-1")
        #expect(await wanting.paidUntil() == paid)
    }

    /// A kept; a request made as B and its reply accepted: B is kept and the period is B's reply's.
    @Test func aReplyForAnotherSubjectReplacesTheSignInAtAccept() async throws {
        let sub = Locked("acct-1")
        let wanting = LF.device(sub: sub)
        let first = try await wanting.makeRequest(provider: "google")
        _ = try await wanting.accept(LF.reply(try LocalQR.parse(first.qr, allow: LF.allow)))
        sub.value = "acct-2"
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        let play = LocalVectors.playCases.first { $0.name == "a subscription purchase" }!
        var reply = LF.reply(q, s: "google", jws: nil, sub: "acct-2")
        reply.data = play.a; reply.sig = play.b
        #expect(try await wanting.accept(reply)?.store == "google")
        #expect(try await wanting.signedIn?.subject == "acct-2")
        #expect(await wanting.paidUntil()?.store == "google")
    }

    /// A kept; a request made as A and its reply accepted: the sign-in is unchanged and another open request of A still stands.
    @Test func aReplyForTheKeptSubjectLeavesTheSignInAndOtherRequests() async throws {
        let wanting = LF.device()
        try await wanting.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google"), other = try await wanting.makeRequest(provider: "google")
        #expect(try await wanting.accept(LF.reply(try LocalQR.parse(request.qr, allow: LF.allow)))?.productId == "monthly")
        #expect(try await wanting.signedIn?.subject == "acct-1")
        #expect(try await wanting.accept(LF.reply(try LocalQR.parse(other.qr, allow: LF.allow)))?.productId == "monthly")
    }

    /// A sign-out while makeRequest is on its way to the published keys: no request comes out of it.
    @Test func aSignOutWhileARequestIsBeingMadeEndsIt() async throws {
        let hold = KeysHold()
        let wanting = LF.device(jwks: { _ in await hold.pass(); return LF.idp.jwks })
        hold.arm()
        let making = Task { try await wanting.makeRequest(provider: "google") }
        await hold.arrival()
        try await wanting.signOutLocal()
        hold.release()
        #expect(await LF.code { _ = try await making.value } == "request_gone")
        #expect(try await wanting.signedIn == nil)
    }

    /// The reply is already being checked (on its way to the published keys) when the sign-out or the other account's sign-in comes in.
    @Test(arguments: ["a sign-out", "a sign-out and the same account again", "another account"])
    func aReplyBeingCheckedWhenTheAccountChangesIsDiscarded(_ change: String) async throws {
        let hold = KeysHold(), sub = Locked("acct-1")
        let wanting = LF.device(sub: sub, jwks: { _ in await hold.pass(); return LF.idp.jwks })
        let request = try await wanting.makeRequest(provider: "google")
        let q = try LocalQR.parse(request.qr, allow: LF.allow)
        hold.arm()
        let accepting = Task { try await wanting.accept(LF.reply(q)) }
        await hold.arrival()
        switch change {
        case "a sign-out": try await wanting.signOutLocal()
        case "a sign-out and the same account again": try await wanting.signOutLocal(); try await wanting.signInLocal("google")
        default: sub.value = "acct-2"; try await wanting.signInLocal("google")
        }
        hold.release()
        #expect(await LF.code { _ = try await accepting.value } == "request_gone")
        #expect(await wanting.paidUntil() == nil)
    }

    // MARK: item 2: uniform rules

    /// A reply that opens under the key but does not parse (or has no id) is dropped; the listener waits on for the good phone.
    @Test(arguments: ["not json", #"{"v":1,"s":"none"}"#, #"{"v":2,"id":"x","s":"none"}"#])
    func aReplyThatDoesNotParseIsDroppedAndTheListenerWaitsOn(_ body: String) async throws {
        let wanting = LF.device(), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q) = try await LF.channel(request)
        try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: q.key, id: q.id, direction: "open"))
        _ = try await c.readFrame()
        try await c.send(LocalSeal.seal(Data(body.utf8), key: q.key, id: q.id, direction: "reply"))
        #expect(await LF.code { _ = try await c.read(1) } == "connection_closed")
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
    }

    /// A none reply is taken: the wanting device answers taken, closes the listener, and reports not paid.
    @Test func aNoneReplyIsTakenAndTheListenerCloses() async throws {
        let wanting = LF.device()
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        let (c, q) = try await LF.channel(request)
        try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: q.key, id: q.id, direction: "open"))
        _ = try await c.readFrame()
        try await c.send(LocalSeal.seal(JSONEncoder().encode(LocalReply(id: q.id, s: "none")), key: q.key, id: q.id, direction: "reply"))
        let taken = try LocalSeal.open(body: try await c.readFrame(), key: q.key, id: q.id, direction: "taken")
        #expect(try JSONDecoder().decode(LocalTaken.self, from: taken).taken)
        #expect(try await waiting.value == nil)
        #expect(await wanting.paidUntil() == nil)
        #expect(await LF.code { _ = try await LF.channel(request) } == "unreachable_same_wifi")
    }

    /// The phone with no purchase: taken comes back for its none reply, so it reports noPurchase (not device_refused).
    @Test func thePhoneReportsNoPurchaseWhenTakenComesBackForNone() async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: Binding.b64u(Data(SHA256.hash(data: Data(token.utf8))))).encoded()
        let phone = try await LF.phone()
        let answering = Task { try await phone.answer(qr: qr, confirm: { true }) }
        let (reply, channel) = try await server.firstReply()
        #expect(reply.s == "none")
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalTaken()), key: key, id: id, direction: "taken"))
        #expect(try await answering.value == .noPurchase)
    }

    // MARK: item 4: notes

    /// A sign-in that cannot be read is an error, never "signed out": the paid record stays.
    @Test func anUnreadableSignInDeletesNothingAndIsNotSigninRequired() async throws {
        let store = StubbornStore(), wanting = LF.device(store: store)
        let request = try await wanting.makeRequest(provider: "google")
        _ = try await wanting.accept(LF.reply(try LocalQR.parse(request.qr, allow: LF.allow)))
        let paid = await wanting.paidUntil()
        store.failReads.value = ["local.signin"]
        #expect(await LF.code { try await wanting.signInLocal("google") } == "keychain")
        #expect(await LF.code { _ = try await wanting.keptSignIn() } == "keychain")
        #expect(await LF.code { _ = try await wanting.answer(qr: request.qr, confirm: { true }) } == "keychain")
        #expect(await wanting.paidUntil() == nil)
        store.failReads.value = []
        #expect(await wanting.paidUntil() == paid && paid != nil)
    }

    /// The old account's paid record goes first: when its delete fails, the new sign-in is not written.
    @Test func signInDeletesTheOldPaidRecordBeforeWritingTheNewSignIn() async throws {
        let sub = Locked("acct-1"), store = StubbornStore()
        let wanting = LF.device(sub: sub, store: store)
        let request = try await wanting.makeRequest(provider: "google")
        _ = try await wanting.accept(LF.reply(try LocalQR.parse(request.qr, allow: LF.allow)))
        #expect(await wanting.paidUntil() != nil)
        store.failDeletes.value = ["local.paid"]
        sub.value = "acct-2"
        #expect(await LF.code { try await wanting.signInLocal("google") } == "keychain")
        #expect(try await wanting.signedIn?.subject == "acct-1")
        store.failDeletes.value = []
        try await wanting.signInLocal("google")
        #expect(await wanting.paidUntil() == nil)
        #expect(try await wanting.signedIn?.subject == "acct-2")
    }

    /// Two key holders deliver at the same moment: the loser must not cancel the winner's connection.
    @Test func onlyTheWinningDeliveryShutsTheOthersDown() async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: nil))
        let arrived = Locked(0)
        server.beforeDeliver = { arrived.value += 1; while arrived.value < 2 { try? await Task.sleep(nanoseconds: 2_000_000) } }
        let (port, _) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let waiting = Task { try await server.firstReply() }
        var clients: [String: LocalChannel] = [:]
        for name in ["A", "B"] {
            let c = try await LocalChannel.connect("127.0.0.1", port: port, timeout: 2)
            try await c.send(LocalSeal.seal(Data(#"{"v":1}"#.utf8), key: key, id: id, direction: "open"))
            _ = try await c.readFrame()
            clients[name] = c
        }
        for (name, c) in clients { try await c.send(LocalSeal.seal(JSONEncoder().encode(LocalReply(id: id, s: "apple", jws: name)), key: key, id: id, direction: "reply")) }
        let (reply, channel) = try await waiting.value
        try await Task.sleep(nanoseconds: 300_000_000) // the loser's delivery runs beside the winner's
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalTaken()), key: key, id: id, direction: "taken"))
        let winner = clients[reply.jws!]!
        let taken = try LocalSeal.open(body: try await winner.readFrame(), key: key, id: id, direction: "taken")
        #expect(try JSONDecoder().decode(LocalTaken.self, from: taken).taken)
        channel.cancel()
    }

    /// A hello whose token is of another provider than the phone's own sign-in: other_account, with no sheet and the sign-in kept.
    @Test func thePhoneRefusesAHelloOfAnotherProviderBeforeAnySheet() async throws {
        let sheets = Locked<[String]>([])
        let phone = LF.device(purchases: LF.purchase(), sheet: { sheets.append($0) })
        try await phone.signInLocal("google")
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("apple", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: Binding.b64u(Data(SHA256.hash(data: Data(token.utf8))))).encoded()
        let asked = Locked(false)
        #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { asked.value = true; return true }) } == "other_account")
        #expect(!asked.value)
        #expect(sheets.value == ["google"])
        #expect(try await phone.signedIn?.provider == "google")
        server.finish(LoginBillingError(code: "request_gone"))
    }

    // MARK: 1.44 F2 and F7

    /// F2: a reply whose check ends after the request's 10 minutes (short here) writes nothing: awaitPaid says request_expired and nothing is paid.
    @Test func anAcceptThatFinishesAfterTheLifetimeWritesNothing() async throws {
        let hold = KeysHold()
        let wanting = LF.device(lifetime: 1.5, jwks: { _ in await hold.pass(); return LF.idp.jwks })
        let phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        hold.arm()
        let waiting = Task { try await request.awaitPaid() }
        let answering = Task { try await phone.answer(qr: request.qr, confirm: { true }) }
        await hold.arrival()                                    // the reply is delivered and is being checked
        try await Task.sleep(nanoseconds: 2_000_000_000)        // past the lifetime
        hold.release()
        #expect(await LF.code { _ = try await waiting.value } == "request_expired")
        #expect(await wanting.paidUntil() == nil)
        #expect(try await wanting.signedIn == nil)
        _ = await LF.code { _ = try await answering.value }     // the phone is refused: no taken
    }

    /// F7: a QR whose hash does not match the hello's token is request_invalid; the hello has a token and the QR another hash.
    @Test func aHelloTokenThatDoesNotMatchTheQRHashIsRequestInvalid() async throws {
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: Binding.b64u(Data(count: 32))).encoded()
        let phone = try await LF.phone()
        #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { true }) } == "request_invalid")
        server.finish(LoginBillingError(code: "request_gone"))
    }

    /// F7: a phone that is not signed in answers signin_required and opens no sheet; the product signs in first.
    @Test func aPhoneThatIsNotSignedInAnswersSigninRequiredAndOpensNoSheet() async throws {
        let sheets = Locked<[String]>([])
        let phone = LF.device(purchases: LF.purchase(), sheet: { sheets.append($0) })
        let id = Binding.b64u(randomBytes(16)), key = randomBytes(16)
        let token = LF.idp.token("google", sub: "acct-1", nonce: localNonce(prefix: "lbl2", id: id), now: LF.now)
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: token))
        let (port, bound) = try await server.start(addresses: ["127.0.0.1"], lifetime: 30)
        let qr = LocalQR(id: id, key: key, addresses: bound, port: port, hash: Binding.b64u(Data(SHA256.hash(data: Data(token.utf8))))).encoded()
        let asked = Locked(false)
        #expect(await LF.code { _ = try await phone.answer(qr: qr, confirm: { asked.value = true; return true }) } == "signin_required")
        #expect(!asked.value)
        #expect(sheets.value.isEmpty)
        #expect(try await phone.signedIn == nil)
        server.finish(LoginBillingError(code: "request_gone"))
    }

    @Test func theKeysAreCappedAt256KiB() async throws {
        let sized = URLSessionConfiguration.ephemeral; sized.protocolClasses = [SizedProtocol.self]
        SizedProtocol.size.value = 256 * 1024
        #expect(try await JWKSCache(session: URLSession(configuration: sized)).keys("apple").count == 256 * 1024)
        SizedProtocol.size.value = 256 * 1024 + 1
        #expect(await LF.code { _ = try await JWKSCache(session: URLSession(configuration: sized)).keys("apple") } == "network")
    }

    @Test func theKeysFollowNoRedirect() async throws {
        let redirecting = URLSessionConfiguration.ephemeral; redirecting.protocolClasses = [RedirectingProtocol.self]
        RedirectingProtocol.hits.value = []
        #expect(await LF.code { _ = try await JWKSCache(session: URLSession(configuration: redirecting)).keys("google") } == "network")
        #expect(!RedirectingProtocol.hits.value.contains("/target"))
    }

    @Test func anIdentityTokenWithAnEmptySubjectIsInvalid() throws {
        let id = "request-1", nonce = localNonce(prefix: "lbl2", id: id)
        let good = LF.idp.token("google", sub: "acct-1", nonce: nonce, now: LF.now)
        #expect(try verifyIdentityToken(good, provider: "google", jwks: LF.idp.jwks, audiences: ["ios-client.apps.googleusercontent.com"], expectedNonce: nonce, now: LF.now).sub == "acct-1")
        let empty = LF.idp.token("google", sub: "", nonce: nonce, now: LF.now)
        #expect(throws: LoginBillingError(code: "request_invalid")) { try verifyIdentityToken(empty, provider: "google", jwks: LF.idp.jwks, audiences: ["ios-client.apps.googleusercontent.com"], expectedNonce: nonce, now: LF.now) }
    }

    @Test func playDaysBelowOneIsRefused() async {
        await #expect(processExitsWith: .failure) { _ = LocalRules(apple: AppleRules(bundleIds: [], products: []), audiences: [], playDays: 0) }
        await #expect(processExitsWith: .failure) { _ = LocalRules(apple: AppleRules(bundleIds: [], products: []), audiences: [], playDays: -3) }
        #expect(LocalRules(apple: AppleRules(bundleIds: [], products: []), audiences: [], playDays: 1).playDays == 1)
    }
}
