import Foundation

/// What a home server answered for this app's session (selfhosted-form.md section 3). Holds no token.
public struct HomeSession: Sendable, Equatable {
    public let sessionId: String
    public let state: String
    public let entitlements: [Entitlement]
}

/// scheme://host[:port] of url: lowercase host, default port dropped, no path (contract 1.20); nil when it is not http(s) with a host.
public func homeAudience(of url: URL) -> String? {
    guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
          let host = url.host?.lowercased(), !host.isEmpty else { return nil }
    let shown = host.contains(":") ? "[" + host + "]" : host
    let port = url.port.flatMap { $0 == (scheme == "https" ? 443 : 80) ? nil : ":\($0)" } ?? ""
    return scheme + "://" + shown + port
}

/// One call at a time, in order: an actor alone would let a second call in at every await.
private actor CallLock {
    private var held = false
    private var waiting: [CheckedContinuation<Void, Never>] = []
    func acquire() async {
        if !held { held = true; return }
        await withCheckedContinuation { waiting.append($0) }
    }
    func release() { if waiting.isEmpty { held = false } else { waiting.removeFirst().resume() } }
}

/// The home calls of the apple part (contract 1.21 section 9, selfhosted-form.md section 6; docs/function-diagram.md "Home calls"): this app's one
/// session at one user's own home server. The store is the product's (one record under the account "home": base, token, session id, ticketFor,
/// last proof). Only a definite 401 deletes the record.
public final class HomeConnection: Sendable {
    private struct Record: Codable {
        let base: String, token: String, sessionId: String, ticketFor: String, provedAt: Int64
    }
    private struct Proved: Decodable {
        let token: String?, sessionId: String, state: String, entitlements: [Entitlement]
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            token = try c.decodeIfPresent(String.self, forKey: .token)
            sessionId = try c.decode(String.self, forKey: .sessionId)
            state = try c.decodeIfPresent(String.self, forKey: .state) ?? "none"
            entitlements = try c.decodeIfPresent([Entitlement].self, forKey: .entitlements) ?? []
        }
        enum Keys: String, CodingKey { case token, sessionId, state, entitlements }
    }
    private struct Nonce: Decodable { let nonce: String }
    private struct ErrorBody: Decodable { let error: String }

    private static let account = "home"
    private let store: PassStore
    private let proveStart: @Sendable (String, String, String?) async throws -> String
    private let reproveEvery: TimeInterval
    private let now: @Sendable () -> Date
    private let session: URLSession
    private let lock = CallLock()

    /// proveStart is the client part's: the one-use code at the operator for the audience (contract 1.20).
    public convenience init(client: LoginBillingClient, store: PassStore, reproveEvery: TimeInterval = 7 * 86400, now: @escaping @Sendable () -> Date = { Date() }, configuration: URLSessionConfiguration = .ephemeral) {
        self.init(proveStart: { try await client.proveStart(audience: $0, nonce: $1, ticketFor: $2) }, store: store, reproveEvery: reproveEvery, now: now, configuration: configuration)
    }

    init(proveStart: @escaping @Sendable (String, String, String?) async throws -> String, store: PassStore, reproveEvery: TimeInterval = 7 * 86400, now: @escaping @Sendable () -> Date = { Date() }, configuration: URLSessionConfiguration = .ephemeral) {
        self.store = store
        self.proveStart = proveStart
        self.reproveEvery = reproveEvery
        self.now = now
        self.session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    }

    deinit { session.finishTasksAndInvalidate() }

    private func record() -> Record? { store.readString(Self.account).flatMap { try? JSONDecoder().decode(Record.self, from: Data($0.utf8)) } }
    private func keep(_ r: Record) throws { try store.writeString(Self.account, String(decoding: try JSONEncoder().encode(r), as: UTF8.self)) }
    private func millis() -> Int64 { Int64(now().timeIntervalSince1970 * 1000) }
    private func valid(_ ticketFor: String?) -> Bool { ticketFor.map { !$0.isEmpty && $0.utf8.count <= 64 } ?? true }

    private func serial<T>(_ body: () async throws -> T) async throws -> T {
        await lock.acquire()
        do {
            let value = try await body()
            await lock.release()
            return value
        } catch {
            await lock.release()
            throw error
        }
    }

    /// Signs this app in at the home server mounted at baseURL with its own pass (kind: the product's app kind; setupCode only at the first binding).
    public func connectHome(_ baseURL: URL, kind: String, setupCode: String? = nil, ticketFor: String? = nil) async throws -> HomeSession {
        try await serial {
            var base = baseURL.absoluteString
            while base.hasSuffix("/") { base.removeLast() }
            // The audience is the address this app itself connects to, never one a server answered.
            guard let audience = URL(string: base).flatMap(homeAudience(of:)), valid(ticketFor) else { throw LoginBillingError(code: "bad_request") }
            if let old = record() { try? await end(old) }
            let tv = ticketFor ?? Binding.b64u(Data((0..<16).map { _ in UInt8.random(in: 0...255) }))
            let nonce: Nonce = try await call(base, nil, "POST", "login/nonce", [:])
            let code = try await proveStart(audience, nonce.nonce, tv)
            var body = ["code": code, "audience": audience, "nonce": nonce.nonce, "kind": kind, "ticketFor": tv]
            if let setupCode { body["setupCode"] = setupCode }
            let p: Proved = try await call(base, nil, "POST", "login/prove", body)
            guard let token = p.token else { throw LoginBillingError(code: "internal") }
            try keep(Record(base: base, token: token, sessionId: p.sessionId, ticketFor: tv, provedAt: millis()))
            return HomeSession(sessionId: p.sessionId, state: p.state, entitlements: p.entitlements)
        }
    }

    /// "Bearer <token>" for a URL of the home server's own origin, else nil: the token goes nowhere else.
    public func homeHeader(_ url: URL) -> String? {
        guard let r = record(), let at = homeAudience(of: url), at == URL(string: r.base).flatMap(homeAudience(of:)) else { return nil }
        return "Bearer " + r.token
    }

    /// Proves again when reproveEvery has passed since the last proof, or ticketFor changed; nil when nothing was due or there is no session.
    public func reproveIfDue(ticketFor: String? = nil) async throws -> HomeSession? {
        try await serial {
            guard let r = record() else { return nil }
            guard valid(ticketFor) else { throw LoginBillingError(code: "bad_request") }
            let tv = ticketFor ?? r.ticketFor
            if tv == r.ticketFor && Double(millis() - r.provedAt) < reproveEvery * 1000 { return nil }
            guard let audience = URL(string: r.base).flatMap(homeAudience(of:)) else { throw LoginBillingError(code: "bad_request") }
            let nonce: Nonce = try await call(r.base, nil, "POST", "login/nonce", [:])
            let code = try await proveStart(audience, nonce.nonce, tv)
            let p: Proved = try await call(r.base, r, "POST", "session/prove", ["code": code, "audience": audience, "nonce": nonce.nonce, "ticketFor": tv])
            try keep(Record(base: r.base, token: r.token, sessionId: r.sessionId, ticketFor: tv, provedAt: millis()))
            return HomeSession(sessionId: p.sessionId, state: p.state, entitlements: p.entitlements)
        }
    }

    /// Ends this app's session at the home server (the sign-out); the record stays when the server could not say so, for a retry.
    public func endHomeSession() async throws {
        try await serial { if let r = record() { try await end(r) } }
    }

    /// 2xx, 401 (call deletes it) and 404 end the record; any other answer keeps it.
    private func end(_ r: Record) async throws {
        do { _ = try await send(r.base, r, "DELETE", "sessions/" + r.sessionId, nil) } catch let e as LoginBillingError where e.status == 404 {}
        try store.delete(Self.account)
    }

    private func call<T: Decodable>(_ base: String, _ r: Record?, _ method: String, _ path: String, _ body: [String: String]) async throws -> T {
        let (data, status) = try await send(base, r, method, path, body)
        do { return try JSONDecoder().decode(T.self, from: data) } catch { throw LoginBillingError(code: "internal", status: status) }
    }

    /// One home wire call under base; with r its token goes as the Bearer, and a definite 401 deletes the record. Redirects are never followed.
    private func send(_ base: String, _ r: Record?, _ method: String, _ path: String, _ body: [String: String]?) async throws -> (Data, Int) {
        guard let url = URL(string: base + "/" + path) else { throw LoginBillingError(code: "bad_request") }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(body)
        }
        if let r { request.setValue("Bearer " + r.token, forHTTPHeaderField: "Authorization") }
        let data: Data, response: URLResponse
        // URLError text can carry the URL; only the code leaves this function.
        do { (data, response) = try await session.data(for: request) } catch { throw LoginBillingError(code: "network") }
        guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
        if http.statusCode == 401 && r != nil { try? store.delete(Self.account) }
        guard (200..<300).contains(http.statusCode) else {
            throw LoginBillingError(code: (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error ?? "internal", status: http.statusCode)
        }
        return (data, http.statusCode)
    }
}
