import Foundation
import Network
import Testing
@testable import LoginBilling

/// Contract 1.60: the join code and the return link: the shared vectors (vectors/code/cases.json), the PC path (taken over the LAN) and the same-phone path (return link, take).
enum CodeVectors {
    nonisolated(unsafe) static let root: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/code/cases.json").path) { dir.deleteLastPathComponent() }
        return try! JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/code/cases.json"))) as! [String: Any]
    }()
    static func list(_ key: String) -> [[String: Any]] { root[key] as! [[String: Any]] }
}

/// A listener on 127.0.0.1 that stands in for a wanting device: `handle` gets every connection.
final class Peer: @unchecked Sendable {
    let listener: NWListener
    let port: UInt16
    private init(_ listener: NWListener, _ port: UInt16) { self.listener = listener; self.port = port }

    static func start(_ handle: @escaping @Sendable (LocalChannel) async -> Void = { _ in }) async throws -> Peer {
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { c in c.start(queue: .global()); Task { await handle(LocalChannel(c)) } }
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let once = Once()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: once { continuation.resume(returning: listener.port!.rawValue) }
                case .failed(let e), .waiting(let e): once { continuation.resume(throwing: e) }
                default: break
                }
            }
            listener.start(queue: .global())
        }
        return Peer(listener, port)
    }

    /// A port nothing listens on.
    static func deadPort() async throws -> UInt16 {
        let peer = try await start()
        peer.listener.cancel()
        try await Task.sleep(nanoseconds: 100_000_000)
        return peer.port
    }
}

@Suite struct JoinCodeTests {
    static let parent = "dev.example.parent", wanting = "dev.example.wanting"

    private func text(_ c: [String: Any]) -> String { c["qr"] as! String }
    private func name(_ c: [String: Any]) -> Comment { Comment(rawValue: c["name"] as! String) }

    /// The code of `request`, read as the phone reads it (the tests listen on 127.0.0.1), and the same code naming `port` as its only port (127.0.0.1).
    private func read(_ request: LocalRequest) throws -> LocalCode { try LocalCode.parse(request.code!, allow: LF.allow) }
    private func moved(_ c: LocalCode, to port: UInt16) throws -> String {
        LocalCode.make(parentAppId: Self.parent, id: c.qr.id, key: c.qr.key, addresses: ["127.0.0.1"], port: port, token: c.token, deviceKey: c.deviceKey, role: c.role, wantingAppId: c.wantingAppId)!
    }
    private func returnLink(_ c: LocalCode, key: Data? = nil, _ reply: Data) throws -> String { try LocalReturn.link(wantingAppId: Self.wanting, id: c.qr.id, key: key ?? c.qr.key, reply: reply) }

    // MARK: the shared vectors

    @Test func theParserTakesExactlyTheOkCasesOfTheVectors() async throws {
        let codes = CodeVectors.list("codes")
        #expect(codes.contains { $0["ok"] as! Bool } && codes.contains { !($0["ok"] as! Bool) })
        for c in codes {
            if c["ok"] as! Bool {
                let p = try LocalCode.parse(text(c))
                #expect(p.qr.id == c["id"] as? String, name(c))
                #expect(Binding.b64u(p.qr.key) == c["k"] as? String, name(c))
                #expect(p.qr.addresses == c["a"] as? [String], name(c))
                #expect(Int(p.qr.port) == c["p"] as? Int, name(c))
                #expect(p.token == c["t"] as? String, name(c))
                #expect(p.deviceKey == c["dk"] as? String, name(c))
                #expect(p.role == c["r"] as? String, name(c))
                #expect(p.wantingAppId == c["w"] as? String, name(c))
                #expect(LocalCode.accepts(text(c)) && isLibraryQR(text(c)) && scannerAccepts(text(c)) && !LocalReturn.accepts(text(c)), name(c))
            } else {
                #expect(await LF.code { _ = try LocalCode.parse(text(c)) } == "qr_invalid", name(c))
                #expect(!LocalCode.accepts(text(c)) && !isLibraryQR(text(c)), name(c))
            }
        }
    }

    @Test func theReturnParserTakesExactlyTheOkCasesAndTheSealedVectorOpens() async throws {
        for c in CodeVectors.list("returns") {
            if c["ok"] as! Bool {
                let r = try LocalReturn.parse(text(c))
                #expect(r.id == c["id"] as? String, name(c))
                #expect(Binding.b64u(r.sealed) == c["sealed"] as? String, name(c))
                #expect(LocalReturn.accepts(text(c)) && isLibraryQR(text(c)) && scannerAccepts(text(c)) && !LocalCode.accepts(text(c)), name(c))
            } else {
                #expect(await LF.code { _ = try LocalReturn.parse(text(c)) } == "qr_invalid", name(c))
                #expect(!LocalReturn.accepts(text(c)) && (!isLibraryQR(text(c)) || LocalCode.accepts(text(c))), name(c)) // the last case is a valid code
            }
        }
        let s = CodeVectors.root["sealed"] as! [String: Any]
        let key = Binding.fromB64u(s["key"] as! String)!, id = s["id"] as! String, body = Binding.fromB64u(s["sealed"] as! String)!
        #expect(String(decoding: try LocalSeal.open(body: body, key: key, id: id, direction: "reply"), as: UTF8.self) == s["plain"] as? String)
        for (k, i, d) in [(randomBytes(16), id, "reply"), (key, Binding.b64u(randomBytes(16)), "reply"), (key, id, "taken")] {
            #expect(await LF.code { _ = try LocalSeal.open(body: body, key: k, id: i, direction: d) } == "sealed_invalid")
        }
        // what the phone makes opens the same way
        let link = try LocalReturn.link(wantingAppId: Self.wanting, id: id, key: key, reply: Data("plain".utf8))
        let made = try LocalReturn.parse(link)
        #expect(String(decoding: try LocalSeal.open(body: made.sealed, key: key, id: id, direction: "reply"), as: UTF8.self) == "plain")
    }

    // MARK: the code of a request

    @Test func makeRequestGivesTheCodeToTheParentAppAndNamesItsOwnAppForTheReturn() async throws {
        let request = try await LF.device(appId: Self.wanting).makeRequest(provider: "google", parentAppId: Self.parent)
        #expect(request.code!.hasPrefix("https://login-billing.kitepon.dev/join/\(Self.parent)#lbc1:"))
        let c = try read(request), q = try LocalQR.parse(request.qr, allow: LF.allow)
        #expect(c.wantingAppId == Self.wanting && c.qr.id == q.id && c.qr.key == q.key && c.qr.addresses == q.addresses && c.qr.port == q.port && c.deviceKey == nil && c.role == nil)
        // with no parent app id the code is addressed to the device's own app; with no app id at all there is no code
        #expect(try await LF.device(appId: Self.wanting).makeRequest(provider: "google").code!.hasPrefix("https://login-billing.kitepon.dev/join/\(Self.wanting)#lbc1:"))
        #expect(try await LF.device().makeRequest(provider: "google").code == nil)
        #expect(try await LF.device().makeRequest(provider: "google", parentAppId: Self.parent).code != nil)
    }

    // MARK: 1.62: a hosted form: the QR opens the product's app, the return link the app that is running

    @Test func aGivenWantingAppIdIsTheCodesWAndTheReturnLinksAppWhileTheQrStaysTheProducts() async throws {
        let hosted = "dev.example.hosted"
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase(), networks: LF.loopback)
        let request = try await wanting.makeRequest(provider: "google", parentAppId: Self.parent, wantingAppId: hosted)
        let c = try read(request)
        #expect(c.wantingAppId == hosted)
        #expect(request.qr.hasPrefix("https://login-billing.kitepon.dev/join/\(Self.wanting)#lbq4:")) // the QR link: the product's app
        #expect(request.code!.hasPrefix("https://login-billing.kitepon.dev/join/\(Self.parent)#lbc1:")) // the code's link: the parent
        let dead = try moved(c, to: try await Peer.deadPort())
        guard case .returnLink(let link, _) = try await phone.answer(qr: dead, confirm: { true }) else { Issue.record("no return link"); return }
        #expect(link.hasPrefix("https://login-billing.kitepon.dev/join/\(hosted)#lbr1:"))
        #expect(try await wanting.take(link).paid?.productId == "monthly")
        // absent: as 0.25.2; given with no product app id: the code names it
        #expect(try read(try await LF.device(appId: Self.wanting).makeRequest(provider: "google", parentAppId: Self.parent)).wantingAppId == Self.wanting)
        #expect(try read(try await LF.device().makeRequest(provider: "google", parentAppId: Self.parent)).wantingAppId == nil)
        #expect(try read(try await LF.device().makeRequest(provider: "google", parentAppId: Self.parent, wantingAppId: hosted)).wantingAppId == hosted)
    }

    @Test func aWantingAppIdThatIsNoAppIdIsRefusedAtMakeRequestNeverDropped() async throws {
        for bad in ["", "a b", "a/b", "a#b", "a\nb", String(repeating: "a", count: 129), "dev.example\u{e9}"] {
            #expect(await LF.code { _ = try await LF.device(appId: Self.wanting).makeRequest(provider: "google", parentAppId: Self.parent, wantingAppId: bad) } == "bad_request")
        }
        let longest = "dev.example.h" + String(repeating: "x", count: 115)
        #expect(try read(try await LF.device(appId: Self.wanting).makeRequest(provider: "google", wantingAppId: longest)).wantingAppId == longest) // 128 fits
    }

    // MARK: the PC path: the code pasted on the phone, taken over the LAN

    @Test func aCodeAnsweredOnTheSameNetworkIsTakenOverTheLan() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google", parentAppId: Self.parent)
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.code!, confirm: { true }) == .sent)
        #expect(try await waiting.value == LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"))
        #expect(await wanting.paidUntil()?.productId == "monthly")
        let c = try read(request)
        #expect(await LF.code { _ = try await wanting.take(try returnLink(c, Data("{}".utf8))) } == "request_gone") // the request is used up
    }

    @Test func aCodeAnsweredWithNoPurchaseIsNoPurchaseOverTheLan() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone()
        let request = try await wanting.makeRequest(provider: "google")
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.code!, confirm: { true }) == .noPurchase)
        #expect(try await waiting.value == nil)
    }

    @Test func declinedAndSignedOutSendNothing() async throws {
        let wanting = LF.device(appId: Self.wanting)
        let request = try await wanting.makeRequest(provider: "google")
        #expect(try await LF.phone(purchases: LF.purchase()).answer(qr: request.code!, confirm: { false }) == .declined)
        #expect(await LF.code { _ = try await LF.device(purchases: LF.purchase()).answer(qr: request.code!, confirm: { true }) } == "signin_required")
        let other = LF.device(sub: Locked("acct-2"), purchases: LF.purchase())
        try await other.signInLocal("google")
        #expect(await LF.code { _ = try await other.answer(qr: request.code!, confirm: { true }) } == "other_account")
        request.close()
    }

    // MARK: the same-phone path: no taken over the LAN, then the return link, then take

    @Test func withNothingListeningTheAnswerIsAReturnLinkAndTakeSucceedsOnce() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase(), networks: LF.loopback)
        let request = try await wanting.makeRequest(provider: "google", parentAppId: Self.parent)
        let waiting = Task { try await request.awaitPaid() }
        let dead = try moved(try read(request), to: try await Peer.deadPort())
        guard case .returnLink(let link, let cause) = try await phone.answer(qr: dead, confirm: { true }) else { Issue.record("no return link"); return }
        #expect(cause == "not_answering") // 1.61: the address is in the phone's own network and nothing answered
        #expect(link.hasPrefix("https://login-billing.kitepon.dev/join/\(Self.wanting)#lbr1:") && LocalReturn.accepts(link) && isLibraryQR(link))
        let paid = LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple")
        #expect(try await wanting.take(link).paid == paid)
        #expect(try await waiting.value == paid) // awaitPaid answers the same
        #expect(await wanting.paidUntil() == paid)
        #expect(await LF.code { _ = try await wanting.take(link) } == "request_gone") // a second take
        // a return link is take's, never answer's
        #expect(await LF.code { _ = try await phone.answer(qr: link, confirm: { true }) } == "qr_invalid")
    }

    @Test func takeWithNoAwaitPaidWaitingAnswersTheSameToAwaitPaidAfterwards() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let dead = try moved(try read(request), to: try await Peer.deadPort())
        guard case .returnLink(let link, _) = try await phone.answer(qr: dead, confirm: { true }) else { Issue.record("no return link"); return }
        let paid = try await wanting.take(link).paid
        #expect(paid?.productId == "monthly")
        #expect(try await request.awaitPaid() == paid)
    }

    @Test func aSuspendedListenerThatNeverAnswersEndsInTheReturnLinkToo() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = LF.device(purchases: LF.purchase(), codeWait: 0.4, networks: LF.loopback)
        try await phone.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let silent = try await Peer.start { _ in try? await Task.sleep(nanoseconds: 20_000_000_000) } // accepts the connection and never reads: the app is suspended
        defer { silent.listener.cancel() }
        let started = Date()
        guard case .returnLink(let link, let cause) = try await phone.answer(qr: try moved(try read(request), to: silent.port), confirm: { true }) else { Issue.record("no return link"); return }
        #expect(cause == "not_answering")
        #expect(Date().timeIntervalSince(started) < 3, "waited about codeWait, not the 10 s of a QR")
        #expect(try await wanting.take(link).paid?.productId == "monthly")
    }

    @Test func aWantingDeviceThatClosesAfterTheReplyIsDeviceRefusedNotALink() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let c = try read(request)
        let refusing = try await Peer.start { channel in
            _ = try? await channel.readFrame()
            if let hello = try? LocalSeal.seal(Data("{\"v\":1}".utf8), key: c.qr.key, id: c.qr.id, direction: "hello") { try? await channel.send(hello) }
            _ = try? await channel.readFrame()
            channel.cancel()
        }
        defer { refusing.listener.cancel() }
        #expect(await LF.code { _ = try await phone.answer(qr: try moved(c, to: refusing.port), confirm: { true }) } == "device_refused")
        request.close()
    }

    @Test func noWantingAppIdMeansNoLink() async throws {
        let request = try await LF.device().makeRequest(provider: "google", parentAppId: Self.parent)
        let c = try read(request)
        #expect(c.wantingAppId == nil)
        let dead = try moved(c, to: try await Peer.deadPort())
        #expect(await LF.code { _ = try await LF.phone(purchases: LF.purchase(), networks: LF.loopback).answer(qr: dead, confirm: { true }) } == "not_answering") // 1.61
        #expect(await LF.code { _ = try await LF.phone(purchases: LF.purchase(), networks: []).answer(qr: dead, confirm: { true }) } == "unreachable_same_wifi")
        request.close()
    }

    // MARK: take's refusals

    @Test func takeRefusesAnotherRequestsReplyAnotherKeyAnotherAccountAndGarbage() async throws {
        let wanting = LF.device(appId: Self.wanting)
        let request = try await wanting.makeRequest(provider: "google"), other = try await LF.device(appId: Self.wanting).makeRequest(provider: "google")
        let c = try read(request), o = try read(other)
        let good = try JSONEncoder().encode(LocalReply(id: c.qr.id, s: "none"))
        #expect(await LF.code { _ = try await wanting.take("not a link") } == "qr_invalid")
        #expect(await LF.code { _ = try await wanting.take(request.code!) } == "qr_invalid") // a code is not a return
        #expect(await LF.code { _ = try await wanting.take(try LocalReturn.link(wantingAppId: Self.wanting, id: o.qr.id, key: o.qr.key, reply: good)) } == "request_gone") // another device's request
        #expect(await LF.code { _ = try await wanting.take(try returnLink(c, key: o.qr.key, good)) } == "sealed_invalid") // sealed under another key
        #expect(await LF.code { _ = try await wanting.take(try returnLink(c, Data("{}".utf8))) } == "request_invalid")
        #expect(await LF.code { _ = try await wanting.take(try returnLink(c, Data(#"{"v":2,"id":"\#(c.qr.id)","s":"none"}"#.utf8))) } == "request_invalid")
        #expect(await LF.code { _ = try await wanting.take(try returnLink(c, Data(#"{"v":1,"id":"\#(o.qr.id)","s":"none"}"#.utf8))) } == "request_gone") // names another request
        // none of those used the request up: a good reply is still taken
        #expect(try await wanting.take(try returnLink(c, good)).paid == nil)
        other.close()
    }

    @Test func aReplyOfAnotherAccountIsOtherAccountAndTheRequestIsGone() async throws {
        let wanting = LF.device(appId: Self.wanting)
        let request = try await wanting.makeRequest(provider: "google")
        let c = try read(request)
        let link = try returnLink(c, try JSONEncoder().encode(LF.reply(c.qr, sub: "acct-2")))
        #expect(await LF.code { _ = try await wanting.take(link) } == "other_account")
        #expect(await LF.code { _ = try await wanting.take(link) } == "request_gone")
        #expect(await LF.code { _ = try await request.awaitPaid() } == "other_account") // awaitPaid answers the same
    }

    @Test func takeOnAClosedOrSignedOutRequestIsRequestGone() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let link = try await linkOf(request, phone)
        request.close()
        #expect(await LF.code { _ = try await wanting.take(link) } == "request_gone")
        let second = try await wanting.makeRequest(provider: "google")
        let link2 = try await linkOf(second, phone)
        try await wanting.signOutLocal()
        #expect(await LF.code { _ = try await wanting.take(link2) } == "request_gone")
    }

    @Test func aReplyThatCameOverTheLanFirstMakesTakeRequestGone() async throws {
        let wanting = LF.device(appId: Self.wanting), phone = try await LF.phone(purchases: LF.purchase())
        let request = try await wanting.makeRequest(provider: "google")
        let c = try read(request)
        let link = try returnLink(c, try JSONEncoder().encode(LF.reply(c.qr)))
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.code!, confirm: { true }) == .sent)
        #expect(try await waiting.value?.productId == "monthly")
        #expect(await LF.code { _ = try await wanting.take(link) } == "request_gone")
    }

    private func linkOf(_ request: LocalRequest, _ phone: LocalForm) async throws -> String {
        guard case .returnLink(let link, _) = try await phone.answer(qr: try moved(try read(request), to: try await Peer.deadPort()), confirm: { true }) else { throw LoginBillingError(code: "no_link") }
        return link
    }
}
