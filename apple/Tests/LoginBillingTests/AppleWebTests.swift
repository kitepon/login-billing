import Foundation
import Testing
@testable import LoginBilling

/// 1.58: Apple's web sign-in on a Mac (the part of 1.46), against the cases of the desktop part's tests (desktop/tests/Program.cs, "1.46"): a fake browser that goes to the
/// loopback as the library's return page does, and the token checks of the shared token rules.
enum AW {
    static let services = "dev.example.app.web"
    static let returnURL = URL(string: "https://login.example.test/return")!
    static let rules = AppleWebRules(servicesId: services, returnURL: returnURL)
    static let audiences = ["ios-client.apps.googleusercontent.com", "dev.example.app", services]

    typealias Browser = @Sendable (URL) async throws -> Void

    static func query(_ url: URL) -> [String: String] {
        Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
    }

    /// Where the state says the return goes: the loopback's port and path.
    static func target(_ q: [String: String]) -> (port: Int, path: String) {
        let state = q["state"]!, dot = state.lastIndex(of: ".")!
        return (Int(state[state.index(after: dot)...])!, "/" + state[..<dot])
    }

    static func escape(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")) ?? "" }

    /// What the library's return page does: POST the fields as a form to 127.0.0.1 (to: another path or a body type, for the cases that are not the return).
    @discardableResult
    static func post(_ q: [String: String], _ fields: [String: String], type: String = "application/x-www-form-urlencoded", to path: String? = nil, languages: String = "en") async throws -> (status: Int, page: String) {
        let t = target(q)
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(t.port)\(path ?? t.path)")!)
        request.httpMethod = "POST"
        request.setValue(type, forHTTPHeaderField: "Content-Type")
        // URLSession would send the Mac's own language otherwise
        request.setValue(languages, forHTTPHeaderField: "Accept-Language")
        request.httpBody = Data(fields.map { escape($0.key) + "=" + escape($0.value) }.joined(separator: "&").utf8)
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        return ((response as! HTTPURLResponse).statusCode, String(decoding: data, as: UTF8.self))
    }

    static func get(_ q: [String: String], _ suffix: String) async throws -> Int {
        let t = target(q)
        let (_, response) = try await URLSession(configuration: .ephemeral).data(from: URL(string: "http://127.0.0.1:\(t.port)\(t.path)\(suffix)")!)
        return (response as! HTTPURLResponse).statusCode
    }

    /// A request written by hand; answers its status line.
    static func raw(_ port: Int, _ request: String) async throws -> String {
        let c = try await LocalChannel.connect("127.0.0.1", port: UInt16(port), timeout: 2)
        defer { c.cancel() }
        try await c.send(Data(request.utf8))
        let data: Data = await withCheckedContinuation { k in c.connection.receive(minimumIncompleteLength: 1, maximumLength: 256) { d, _, _, _ in k.resume(returning: d ?? Data()) } }
        return String(decoding: data, as: UTF8.self).components(separatedBy: "\r\n")[0]
    }

    /// An Apple token of the web sign-in as Apple would make it (apple: false: a Google one).
    static func token(_ q: [String: String], aud: String = services, nonce: String? = nil, sub: String = "iphone-sub", apple: Bool = true) -> String {
        LF.idp.token(apple ? "apple" : "google", sub: sub, nonce: nonce ?? q["nonce"]!, now: LF.now, aud: aud)
    }

    /// The person's browser: Apple answers with `fields` of the real state, and the page passes them on.
    static func returns(_ fields: @escaping @Sendable ([String: String]) -> [String: String]) -> Browser {
        { url in let q = query(url); try await post(q, fields(q)) }
    }

    static func good(sub: String = "iphone-sub") -> Browser { returns { ["id_token": token($0, sub: sub), "state": $0["state"]!] } }

    static func fail(_ body: () async throws -> Void) async -> LoginBillingError? {
        do { try await body(); return nil } catch let e as LoginBillingError { return e } catch { return LoginBillingError(code: "other:\(error)") }
    }

    static func device(_ browser: @escaping Browser, log: (@Sendable (String) -> Void)? = nil, returnTimeout: TimeInterval = 10, store: PassStore = InMemoryPassStore()) -> LocalForm {
        LF.device(store: store, log: log, audiences: audiences, appleWeb: rules, browser: browser, returnTimeout: returnTimeout)
    }

    static func signIn(_ browser: @escaping Browser) async -> LoginBillingError? { await fail { try await device(browser).signInLocal("apple") } }
}

@Suite struct AppleWebTests {
    // MARK: the authorize address and the good paths

    @Test func theBrowserGoesToAppleWithTheDocumentedParametersAndTheSignInIsKept() async throws {
        let seen = Locked<URL?>(nil)
        let store = InMemoryPassStore()
        let local = AW.device({ url in seen.value = url; try await AW.good()(url) }, store: store)
        try await local.signInLocal("apple")
        let url = try #require(seen.value), q = AW.query(url)
        #expect(url.absoluteString.hasPrefix("https://appleid.apple.com/auth/authorize?") && url.absoluteString.contains("response_type=code%20id_token"))
        #expect(q["response_type"] == "code id_token" && q["response_mode"] == "fragment" && q["scope"] == nil)
        #expect(q["client_id"] == AW.services && q["redirect_uri"] == AW.returnURL.absoluteString && (q["nonce"] ?? "").count >= 16)
        let t = AW.target(q)
        #expect(t.port > 0 && q["state"] == String(t.path.dropFirst()) + "." + String(t.port))
        let kept = try await local.signedIn
        #expect(kept?.provider == "apple" && kept?.subject == "iphone-sub")
    }

    @Test func aRequestIsMadeWithTheNonceOfTheRequestAndAnIPhoneAnswersIt() async throws {
        let nonce = Locked("")
        let wanting = AW.device({ url in nonce.value = AW.query(url)["nonce"]!; try await AW.good(sub: "acct-1")(url) })
        let phone = LF.device(purchases: LF.purchase(), audiences: AW.audiences)
        try await phone.signInLocal("apple")
        let request = try await wanting.makeRequest(provider: "apple")
        #expect(nonce.value == localNonce(prefix: "lbl2", id: try LocalQR.parse(request.qr, allow: LF.allow).id))
        let waiting = Task { try await request.awaitPaid() }
        #expect(try await phone.answer(qr: request.qr, confirm: { true }) == .sent)
        #expect(try await waiting.value == LocalPaid(productId: "monthly", until: LF.goodUntil, store: "apple"))
        #expect(try await wanting.signedIn?.provider == "apple")
    }

    @Test func anotherAppleSubjectEndsTheOpenRequest() async throws {
        let sub = Locked("acct-1")
        let wanting = AW.device({ url in try await AW.good(sub: sub.value)(url) })
        let request = try await wanting.makeRequest(provider: "apple")
        let waiting = Task { try await request.awaitPaid() }
        try await wanting.signInLocal("apple") // the same account leaves it open
        sub.value = "apple-other"
        try await wanting.signInLocal("apple")
        #expect(await LF.code { _ = try await waiting.value } == "request_gone")
        #expect(try await wanting.signedIn?.subject == "apple-other")
    }

    @Test func withoutAppleWebTheNativeSheetStaysAndTheBrowserIsNeverOpened() async throws {
        let opened = Locked(0), sheets = Locked(0)
        let local = LF.device(browser: { _ in opened.value += 1 }, sheet: { _ in sheets.value += 1 })
        try await local.signInLocal("apple")
        let kept = try await local.signedIn
        #expect(opened.value == 0 && sheets.value == 1 && kept?.provider == "apple")
        // and with it, Google still signs in by its own sheet
        let web = LF.device(audiences: AW.audiences, appleWeb: AW.rules, browser: { _ in opened.value += 1 }, sheet: { _ in sheets.value += 1 })
        try await web.signInLocal("google")
        #expect(opened.value == 0 && sheets.value == 2)
    }

    // MARK: what Apple's return can say

    @Test func cancelAndOtherErrorsCarryOnlyAppleSCodeWord() async throws {
        #expect(await AW.signIn(AW.returns { ["error": "user_cancelled_authorize", "state": $0["state"]!] })?.code == "signin_cancelled")
        let failed = await AW.signIn(AW.returns { ["error": "invalid_request", "state": $0["state"]!] })
        #expect(failed?.code == "signin_failed" && failed?.detail == "invalid_request")
        let odd = await AW.signIn(AW.returns { ["error": "Bad Code <b>!", "state": $0["state"]!] })
        #expect(odd?.code == "signin_failed" && odd?.detail == nil)
    }

    @Test func aReturnWithNoIdTokenIsSigninFailed() async throws {
        #expect(await AW.signIn(AW.returns { ["state": $0["state"]!] })?.code == "signin_failed")
        #expect(await AW.signIn(AW.returns { ["id_token": "", "state": $0["state"]!] })?.code == "signin_failed")
    }

    @Test(arguments: [
        ("a token for another nonce", "other_request"), ("a token whose audience is not the Services ID", "request_invalid"), ("a token that is not Apple's", "request_invalid"),
        ("a token whose audience is another configured client", "request_invalid"), ("a token with an empty subject", "request_invalid"),
    ]) func theTokenIsCheckedAsTheDevicesOwn(_ kind: String, _ code: String) async throws {
        let error = await AW.signIn(AW.returns { q in
            let id: String = switch kind {
            case "a token for another nonce": AW.token(q, nonce: "another-nonce")
            case "a token whose audience is not the Services ID": AW.token(q, aud: "dev.example.app")
            case "a token that is not Apple's": AW.token(q, apple: false)
            case "a token whose audience is another configured client": AW.token(q, aud: "ios-client.apps.googleusercontent.com")
            default: AW.token(q, sub: "")
            }
            return ["id_token": id, "state": q["state"]!]
        })
        #expect(error?.code == code)
    }

    @Test func noReturnAtAllIsReturnNotReceived() async throws {
        let quiet = AW.device({ _ in }, returnTimeout: 0.4)
        #expect(await AW.fail { try await quiet.signInLocal("apple") }?.code == "return_not_received")
    }

    @Test func aBrowserThatCannotBeOpenedEndsTheSignInWithItsCode() async throws {
        let error = await AW.signIn({ _ in throw LoginBillingError(code: "not_supported") })
        #expect(error?.code == "not_supported")
    }

    @Test func eachReturnWritesOneLineWithNoTokenAndNoSubject() async throws {
        let lines = Locked<[String]>([])
        let local = AW.device({ url in try await AW.good()(url) }, log: { lines.append($0) })
        try await local.signInLocal("apple")
        let bad = AW.device(AW.returns { ["error": "Bad <b>", "state": $0["state"]!] }, log: { lines.append($0) })
        _ = await AW.fail { try await bad.signInLocal("apple") }
        // the time is the device's clock (seams.now, the vectors' now), UTC, to the millisecond
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let at = formatter.string(from: LF.now)
        #expect(at.wholeMatch(of: /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/) != nil)
        #expect(lines.value == ["login-billing apple return \(at) fields=id_token,state", "login-billing apple return \(at) fields=state,error error=other"])
        #expect(!lines.value.joined().contains("iphone-sub") && !lines.value.joined().contains("eyJ"))
    }

    // MARK: the loopback

    @Test func whatIsNotTheReturnGetsItsAnswerAndTheRealReturnIsTaken() async throws {
        let statuses = Locked<[String]>([]), shown = Locked("")
        let browser: AW.Browser = { url in
            let q = AW.query(url), t = AW.target(q)
            let type = "Content-Type: application/x-www-form-urlencoded\r\n"
            func add(_ name: String, _ value: Any) { statuses.append("\(name) \(value)") }
            add("other state", try await AW.post(q, ["id_token": AW.token(q), "state": "another.1"]).status)
            add("other path", try await AW.post(q, ["state": q["state"]!], to: "/not-the-path").status)
            add("text/plain", try await AW.post(q, ["state": q["state"]!], type: "text/plain").status)
            add("no length", try await AW.raw(t.port, "POST \(t.path) HTTP/1.1\r\nHost: x\r\n\(type)\r\n"))
            add("too long", try await AW.raw(t.port, "POST \(t.path) HTTP/1.1\r\nHost: x\r\n\(type)Content-Length: 16385\r\n\r\n"))
            add("put", try await AW.raw(t.port, "PUT \(t.path) HTTP/1.1\r\nHost: x\r\n\(type)Content-Length: 0\r\n\r\n"))
            add("get another state", try await AW.get(q, "?error=x&state=another.1"))
            add("get id_token no state", try await AW.get(q, "?id_token=x"))
            add("get id_token another state", try await AW.get(q, "?id_token=x&state=another.1"))
            add("get error no state", try await AW.get(q, "?error=x"))
            add("get no query", try await AW.get(q, ""))
            add("post no state", try await AW.post(q, ["id_token": AW.token(q)]).status)
            // a body that stops short is dropped, and the real return after it is taken
            let stalled = try await LocalChannel.connect("127.0.0.1", port: UInt16(t.port), timeout: 2)
            defer { stalled.cancel() }
            try await stalled.send(Data("POST \(t.path) HTTP/1.1\r\nHost: x\r\n\(type)Content-Length: 100\r\n\r\nid_token=".utf8))
            let page = try await AW.post(q, ["id_token": AW.token(q), "state": q["state"]!])
            add("after a stalled body", page.status)
            shown.value = page.page
        }
        let local = AW.device(browser)
        try await local.signInLocal("apple")
        #expect(statuses.value == ["other state 404", "other path 404", "text/plain 400", "no length HTTP/1.1 400 Bad Request", "too long HTTP/1.1 400 Bad Request", "put HTTP/1.1 404 Not Found",
                                   "get another state 404", "get id_token no state 404", "get id_token another state 404", "get error no state 404", "get no query 404", "post no state 404", "after a stalled body 200"])
        #expect(try await local.signedIn?.provider == "apple")
        #expect(shown.value.contains("You are signed in.") && shown.value.contains("<html lang=\"en\" dir=\"ltr\">") && !shown.value.contains("Apple:"))
    }

    @Test func aGetWithTheStateIsTheReturnToo() async throws {
        let local = AW.device({ url in
            let q = AW.query(url), t = AW.target(q)
            let suffix = "?id_token=" + AW.escape(AW.token(q)) + "&state=" + AW.escape(q["state"]!)
            let (_, response) = try await URLSession(configuration: .ephemeral).data(from: URL(string: "http://127.0.0.1:\(t.port)\(t.path)\(suffix)")!)
            #expect((response as! HTTPURLResponse).statusCode == 200)
        })
        try await local.signInLocal("apple")
        #expect(try await local.signedIn?.provider == "apple")
    }

    @Test func theReturnPageFollowsAcceptLanguage() async throws {
        let page = Locked("")
        let local = AW.device({ url in
            let q = AW.query(url)
            page.value = try await AW.post(q, ["id_token": AW.token(q), "state": q["state"]!], languages: "xx, fr-CA;q=0.9, en;q=0.8").page
        })
        try await local.signInLocal("apple")
        #expect(page.value.contains("<html lang=\"fr-CA\" dir=\"ltr\">") && page.value.contains(GeneratedWords.returnPage["fr-CA"]![1]))
    }

    @Test func theErrorPageShowsAppleSCodeEscaped() async throws {
        let page = Locked("")
        let error = await AW.signIn({ url in
            let q = AW.query(url)
            page.value = try await AW.post(q, ["error": "invalid_<b>request", "state": q["state"]!]).page
        })
        #expect(error?.code == "signin_failed")
        #expect(page.value.contains("Apple: invalid_&lt;b&gt;request") && !page.value.contains("<b>"))
    }

    @Test func theListenerClosesAfterTheReturn() async throws {
        let port = Locked(0)
        let local = AW.device({ url in let q = AW.query(url); port.value = AW.target(q).port; try await AW.good()(url) })
        try await local.signInLocal("apple")
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(await AW.fail { _ = try await LocalChannel.connect("127.0.0.1", port: UInt16(port.value), timeout: 1) } != nil)
    }
}
