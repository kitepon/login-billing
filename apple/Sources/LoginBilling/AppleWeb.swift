import Foundation
import Network
#if os(macOS)
import AppKit
#endif

// Apple's web sign-in for a Mac app that cannot hold the Sign in with Apple entitlement (contract 1.58, as the desktop part since 1.46; docs/local-form.md
// "Apple's web sign-in on a device that is not Apple's"). The system browser goes to Apple; Apple returns to the library's static page, which posts id_token, state and
// error to a loopback address of this Mac. The token is checked by the caller (LocalForm.identify). Nothing here logs a token, a code or a subject.

/// 1.58: what the product configures for Apple's web sign-in. The Services ID must be among LocalRules.audiences; returnURL is the library's return page,
/// registered as a Return URL on that Services ID.
public struct AppleWebRules: Sendable, Equatable {
    public let servicesId: String
    public let returnURL: URL
    /// Product configuration, never attacker input: an empty Services ID or a return address that is not https is a programming error.
    public init(servicesId: String, returnURL: URL) {
        precondition(!servicesId.isEmpty && returnURL.scheme?.lowercased() == "https" && returnURL.host != nil, "appleWeb needs a Services ID and an https return address")
        self.servicesId = servicesId; self.returnURL = returnURL
    }
}

enum AppleWeb {
    static let authorizeURL = "https://appleid.apple.com/auth/authorize"
    /// How long the person has to sign in at Apple.
    static let returnSeconds: TimeInterval = 600

    /// What Apple's error says when it is a code word (lower case and underscores, 1 to 64 characters); nil otherwise.
    static func errorCode(_ text: String) -> String? {
        (1...64).contains(text.utf8.count) && text.utf8.allSatisfy { ($0 >= 97 && $0 <= 122) || $0 == 95 } ? text : nil
    }

    /// The one log line for a return, as desktop's: the UTC time (ISO 8601, fractional seconds to the millisecond), which fields arrived and Apple's code ("other" when it is no code word); no value of any field.
    static func returnLine(_ back: [String: String], at: Date) -> String {
        let time = ISO8601DateFormatter()
        time.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let fields = ["id_token", "state", "error"].filter { !(back[$0] ?? "").isEmpty }
        let error = (back["error"] ?? "").isEmpty ? "" : " error=" + (errorCode(back["error"]!) ?? "other")
        return "login-billing apple return " + time.string(from: at) + " fields=" + (fields.isEmpty ? "none" : fields.joined(separator: ",")) + error
    }

    private static func escape(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")) ?? ""
    }

    /// The browser goes to Apple (response_type "code id_token", response_mode fragment, no scope, nonce as given, state = the loopback's path and port); Apple's return comes
    /// back by the library's page to this Mac. Returns Apple's id_token as it came. Errors: signin_cancelled, signin_failed (detail: Apple's code word), return_not_received.
    static func token(_ rules: AppleWebRules, nonce: String, openBrowser: @Sendable (URL) async throws -> Void, timeout: TimeInterval, now: @Sendable () -> Date, log: (@Sendable (String) -> Void)?) async throws -> String {
        let loopback = LoopbackReturn()
        defer { loopback.close() }
        try await loopback.start()
        let query = [("client_id", rules.servicesId), ("redirect_uri", rules.returnURL.absoluteString), ("response_type", "code id_token"), ("response_mode", "fragment"), ("state", loopback.state), ("nonce", nonce)]
        guard let url = URL(string: authorizeURL + "?" + query.map { $0.0 + "=" + escape($0.1) }.joined(separator: "&")) else { throw LoginBillingError(code: "bad_request") }
        let waiting = Task { await loopback.wait(timeout: timeout) }
        do { try await openBrowser(url) } catch { waiting.cancel(); throw error }
        guard let back = await waiting.value else { throw LoginBillingError(code: "return_not_received") }
        log?(returnLine(back, at: now()))
        if let error = back["error"] {
            if error == "user_cancelled_authorize" { throw LoginBillingError(code: "signin_cancelled") }
            throw LoginBillingError(code: "signin_failed", detail: errorCode(error))
        }
        guard let token = back["id_token"], !token.isEmpty else { throw LoginBillingError(code: "signin_failed") }
        return token
    }

    /// The system browser on a Mac; any other platform has no use for this path.
    static func openSystemBrowser(_ url: URL) async throws {
        #if os(macOS)
        guard await MainActor.run(body: { NSWorkspace.shared.open(url) }) else { throw LoginBillingError(code: "signin_failed") }
        #else
        throw LoginBillingError(code: "not_supported")
        #endif
    }
}

/// The loopback return (as desktop/LoopbackReturn.cs): a listener on 127.0.0.1 only, a free port and a random path made for this sign-in. Only a GET or a form POST
/// (application/x-www-form-urlencoded, at most 16 KiB, a Content-Length required) to that path with the awaited state is the return; it is answered with a small page
/// that loads nothing from outside, then the listener closes. Any other request gets 404 (400 for a bad POST body) and the wait goes on; a connection that has not sent
/// its whole request within 5 s (in all, not per read) is dropped.
final class LoopbackReturn: @unchecked Sendable {
    static let maxHead = 8192, maxForm = 16384
    static let requestSeconds: TimeInterval = 5

    let path: String
    /// "<path>.<port>": what the return page reads back out of Apple's state.
    private(set) var state = ""
    private let queue = DispatchQueue(label: "dev.kitepon.loginbilling.apple-web")
    private let lock = NSLock()
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var finished = false
    private var result: [String: String]?
    private var waiter: CheckedContinuation<[String: String]?, Never>?

    init() { path = Binding.b64u(randomBytes(16)) }

    /// Listens on 127.0.0.1 and sets `state`.
    func start() async throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        guard let listener = try? NWListener(using: parameters) else { throw LoginBillingError(code: "signin_failed") }
        listener.newConnectionHandler = { [weak self] connection in self?.take(connection) }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let once = Once()
            listener.stateUpdateHandler = { s in
                switch s {
                case .ready: once { continuation.resume() }
                case .waiting, .failed, .cancelled: once { listener.cancel(); continuation.resume(throwing: LoginBillingError(code: "signin_failed")) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
        guard let port = listener.port?.rawValue else { listener.cancel(); throw LoginBillingError(code: "signin_failed") }
        lock.withLock { self.listener = listener }
        state = path + "." + String(port)
    }

    /// The return's fields, or nil when none came within `timeout`, or the wait was cancelled or closed.
    func wait(timeout: TimeInterval) async -> [String: String]? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let done = lock.withLock { () -> Bool in
                    if finished { return true }
                    waiter = continuation
                    return false
                }
                if done { continuation.resume(returning: lock.withLock { result }) }
                else { queue.asyncAfter(deadline: .now() + timeout) { [weak self] in self?.complete(nil) } }
            }
        } onCancel: { complete(nil) }
    }

    func close() { complete(nil) }

    private func complete(_ fields: [String: String]?) {
        let (first, waiting, listening, open): (Bool, CheckedContinuation<[String: String]?, Never>?, NWListener?, [NWConnection]) = lock.withLock {
            guard !finished else { return (false, nil, nil, []) }
            finished = true; result = fields
            defer { waiter = nil; listener = nil; connections = [:] }
            return (true, waiter, listener, Array(connections.values))
        }
        guard first else { return }
        listening?.cancel()
        open.forEach { $0.cancel() }
        waiting?.resume(returning: fields)
    }

    private func take(_ connection: NWConnection) {
        connection.stateUpdateHandler = { [weak self, weak connection] s in
            guard let self, let connection else { return }
            switch s {
            case .ready:
                connection.stateUpdateHandler = nil
                // Only a connection to 127.0.0.1 itself is served.
                let local = connection.currentPath?.localEndpoint.flatMap { endpoint -> String? in
                    if case .hostPort(let host, _) = endpoint { return LocalServer.canonical(host) } else { return nil }
                }
                let admitted = self.lock.withLock { () -> Bool in
                    guard local == "127.0.0.1", !self.finished else { return false }
                    self.connections[ObjectIdentifier(connection)] = connection
                    return true
                }
                guard admitted else { return connection.cancel() }
                Task { await self.serve(connection) }
            case .failed, .cancelled: connection.stateUpdateHandler = nil; connection.cancel()
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + Self.requestSeconds) { if connection.state != .ready { connection.cancel() } }
    }

    private func receive(_ connection: NWConnection) async -> Data? {
        await withCheckedContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in continuation.resume(returning: data) }
        }
    }

    /// The texts of the return page, in the order of GeneratedWords.returnPage after the title.
    private enum Page: Int { case signedIn = 1, ended, notFound, badRequest }

    private func respond(_ connection: NWConnection, _ status: Int, _ page: Page, _ languages: String, apple: String? = nil) async {
        let id = Locales.match(languages)
        let words = GeneratedWords.returnPage[id]!
        let extra = apple.map { "<p>Apple: " + Self.html($0) + "</p>" } ?? ""
        let body = Data(("<!doctype html><html lang=\"\(id)\" dir=\"ltr\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><link rel=\"icon\" href=\"data:,\"><title>\(words[0])</title>"
            + "<style>body{margin:0;padding:24px;font:18px/1.6 system-ui,sans-serif;background:#F8F5EF;color:#111B35;overflow-wrap:anywhere}p{max-width:30em;margin:0 auto 12px}</style><p>\(words[page.rawValue])</p>" + extra).utf8)
        let reason = status == 200 ? "OK" : status == 400 ? "Bad Request" : "Not Found"
        let head = Data("HTTP/1.1 \(status) \(reason)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(body.count)\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".utf8)
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            connection.send(content: head + body, completion: .contentProcessed { _ in continuation.resume() })
        }
        connection.cancel()
    }

    /// One connection: its whole request within 5 s, then 404 / 400 and on, or the return.
    private func serve(_ connection: NWConnection) async {
        let timer = DispatchWorkItem { connection.cancel() }
        queue.asyncAfter(deadline: .now() + Self.requestSeconds, execute: timer)
        defer { timer.cancel(); lock.withLock { connections[ObjectIdentifier(connection)] = nil } }
        var buffer = Data()
        let end = Data("\r\n\r\n".utf8)
        var split = buffer.range(of: end)
        while split == nil {
            if buffer.count > Self.maxHead { return await respond(connection, 404, .notFound, "") }
            guard let more = await receive(connection) else { return connection.cancel() } // a spare socket of the browser: not the return
            buffer += more
            split = buffer.range(of: end)
        }
        let lines = String(decoding: buffer[..<split!.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        var rest = Data(buffer[split!.upperBound...])
        // the header may come on several lines (RFC 9110 5.3); it only picks the page's language
        let languages = lines.dropFirst().compactMap { line -> String? in
            let kv = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            return kv.count == 2 && kv[0].trimmingCharacters(in: .whitespaces).lowercased() == "accept-language" ? kv[1].trimmingCharacters(in: .whitespaces) : nil
        }.joined(separator: ",")
        let first = lines[0].split(separator: " ", omittingEmptySubsequences: false)
        guard first.count == 3, first[2].hasPrefix("HTTP/"), first[0] == "GET" || first[0] == "POST" else { return await respond(connection, 404, .notFound, languages) }
        let target = first[1].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        guard Self.same(String(target[0]), "/" + path) else { return await respond(connection, 404, .notFound, languages) }
        let post = first[0] == "POST"
        var query = target.count > 1 ? String(target[1]) : ""
        if post {
            var type: String?, size: String?
            for line in lines.dropFirst() {
                let kv = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                guard kv.count == 2 else { continue }
                switch kv[0].trimmingCharacters(in: .whitespaces).lowercased() {
                case "content-type": type = kv[1].trimmingCharacters(in: .whitespaces)
                case "content-length": size = kv[1].trimmingCharacters(in: .whitespaces)
                default: break
                }
            }
            guard let size, !size.isEmpty, size.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }), let count = Int(size), count <= Self.maxForm,
                  type?.split(separator: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() == "application/x-www-form-urlencoded" else { return await respond(connection, 400, .badRequest, languages) }
            while rest.count < count {
                guard let more = await receive(connection) else { return connection.cancel() }
                rest += more
            }
            query = String(decoding: rest.prefix(count), as: UTF8.self)
        }
        let fields = Self.parse(query)
        // Every return needs its own state, GET and POST alike.
        guard fields["state"] == state else { return await respond(connection, 404, .notFound, languages) }
        // Apple's error code is shown on the screen at that moment, and kept nowhere.
        let failed = !(fields["error"] ?? "").isEmpty
        let signedIn = !failed && (!(fields["code"] ?? "").isEmpty || !(fields["id_token"] ?? "").isEmpty)
        await respond(connection, 200, signedIn ? .signedIn : .ended, languages, apple: post && failed ? String(fields["error"]!.prefix(64)) : nil)
        complete(fields)
    }

    private static func same(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        return x.count == y.count && zip(x, y).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    private static func html(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;").replacingOccurrences(of: "'", with: "&#39;")
    }

    private static func parse(_ query: String) -> [String: String] {
        var fields: [String: String] = [:]
        func decode(_ s: Substring) -> String { let plain = s.replacingOccurrences(of: "+", with: " "); return plain.removingPercentEncoding ?? plain }
        for pair in query.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            fields[decode(kv[0])] = kv.count > 1 ? decode(kv[1]) : ""
        }
        return fields
    }
}
