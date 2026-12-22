import CryptoKit
import Foundation

/// scheme://host[:port] of url: lowercase host, default port dropped, no path (contract 1.20); nil when it is not http(s) with a host.
public func homeAudience(of url: URL) -> String? {
    guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
          let host = url.host?.lowercased(), !host.isEmpty else { return nil }
    let shown = host.contains(":") ? "[" + host + "]" : host
    let port = url.port.flatMap { $0 == (scheme == "https" ? 443 : 80) ? nil : ":\($0)" } ?? ""
    return scheme + "://" + shown + port
}

/// Contract 1.76 (11.8): plain http is for loopback and private-LAN hosts only (RFC1918, 169.254/16, fc00::/7, fe80::/10, *.local). Reads the host text, never resolves a name.
func isLocalNetworkHost(_ rawHost: String) -> Bool {
    let h = rawHost.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    if h == "localhost" || h == "127.0.0.1" || h == "::1" { return true }
    func privateV4(_ a: UInt8, _ b: UInt8) -> Bool { a == 10 || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168) || (a == 169 && b == 254) }
    var v4 = in_addr(), v6 = in6_addr()
    if inet_pton(AF_INET, h, &v4) == 1 { let b = withUnsafeBytes(of: &v4) { Array($0) }; return privateV4(b[0], b[1]) }
    if inet_pton(AF_INET6, h, &v6) == 1 {
        let b = withUnsafeBytes(of: &v6) { Array($0) }
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF { return privateV4(b[12], b[13]) }
        return (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
    }
    return h.count > ".local".count && h.hasSuffix(".local")
}

/// Contract 11.8: the team routes carry secrets, so their plain http is for loopback only.
func teamAudience(_ origin: URL) throws -> String {
    let host = (origin.host ?? "").lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    guard origin.scheme?.lowercased() == "https" || ["localhost", "127.0.0.1", "::1"].contains(host) else { throw LoginBillingError(code: "bad_request") }
    return try serverAudience(origin)
}

/// The signed audience of a server's base URL, for KeyholeClient (and, through teamAudience, TeamClient): https, or (1.76, 11.8) http to a loopback or private-LAN host; else bad_request.
func serverAudience(_ origin: URL) throws -> String {
    guard let audience = homeAudience(of: origin), origin.scheme?.lowercased() == "https" || isLocalNetworkHost(origin.host ?? "") else { throw LoginBillingError(code: "bad_request") }
    return audience
}

/// What the server answers to keys/start, keys/accept: the entry (b64u) and the caller's role.
public struct KeyholeEntry: Decodable, Equatable, Sendable {
    public let entry: String
    public let role: KeyholeRole
}

struct KeyholeRecovery: Decodable {
    let entry: String
    let role: KeyholeRole
    let parents: [String]

    var result: KeyholeEntry { KeyholeEntry(entry: entry, role: role) }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        entry = try fields.decode(String.self, forKey: .entry)
        role = try fields.decode(KeyholeRole.self, forKey: .role)
        if let set = try fields.decodeIfPresent([String].self, forKey: .parents) {
            parents = set
        } else {
            parents = try fields.decode(String?.self, forKey: .parent).map { [$0] } ?? []
        }
    }

    private enum CodingKeys: String, CodingKey { case entry, role, parent, parents }
}

/// The client of the keyholes routes (contract 1.47, docs/keyholes.md): every call is a signed request (Login-Billing-Key) to the product's base.
/// The key is never sent to another origin. Nothing here logs; no key, signature or nonce goes into an error.
public final class KeyholeClient: @unchecked Sendable {
    private struct ErrorBody: Decodable { let error: String; let now: Int64? }
    private struct Removed: Decodable { let removed: Int }
    private struct Empty: Codable {}

    private let base: URL
    private let audience: String
    private let appId: String
    private let keys: DeviceKeys
    private let session: URLSession
    private let clock: @Sendable () -> Int64
    private let lock = NSLock()
    private var offset: Int64 = 0

    /// origin is the product's base URL for the keyholes routes (scheme://host[:port] and the product's prefix); routes are POSTed to <origin>/keys/...
    /// and the signed origin is its scheme://host[:port]. No session given: an ephemeral one that never follows a redirect.
    public convenience init(origin: URL, appId: String, keys: DeviceKeys, session: URLSession? = nil) throws {
        try self.init(origin: origin, appId: appId, keys: keys, session: session, clock: { Int64(Date().timeIntervalSince1970 * 1000) })
    }

    init(origin: URL, appId: String, keys: DeviceKeys, session: URLSession?, clock: @escaping @Sendable () -> Int64) throws {
        try Keyholes.validate(appId: appId)
        let audience = try serverAudience(origin)
        self.base = origin; self.audience = audience; self.appId = appId; self.keys = keys; self.clock = clock
        self.session = session ?? URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
    }

    /// The Login-Billing-Key value for a product's own HTTP stack: only for the configured origin, and nil when the device has no key. A key store that cannot be read throws, so it is never taken for no key.
    public func header(method: String, url: URL, body: Data) throws -> String? {
        guard let key = try keys.keptKey() else { return nil }
        return header(method: method, url: url, body: body, key: key)
    }

    private func header(method: String, url: URL, body: Data, key: P256.Signing.PrivateKey) -> String? {
        guard homeAudience(of: url) == audience,
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return nil }
        let path = (parts.percentEncodedPath.isEmpty ? "/" : parts.percentEncodedPath) + (parts.percentEncodedQuery.map { "?" + $0 } ?? "")
        let pub = Keyholes.publicKey(of: key), t = clock() + lock.withLock { offset }, nonce = Keyholes.newNonce()
        let text = Keyholes.requestText(appId: appId, key: pub, method: method, path: path, body: body, origin: audience, t: t, nonce: nonce)
        guard let s = try? Keyholes.sign(text, with: key) else { return nil }
        return Keyholes.headerValue(key: pub, t: t, nonce: nonce, signature: s)
    }

    /// 1.48 11.10: for a product that signs its own calls with `header`: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms,
    /// from the JSON body { "error": "time_off", "now": ... }); every later header is signed with that clock. Then sign the call again with a new header, once.
    public func useServerTime(_ nowMs: Int64) { lock.withLock { offset = nowMs - clock() } }

    /// The first device of an entry, its one parent. Answers the new entry. 1.49: call it only when the person chooses "start here" on the first device; the library never calls it.
    public func start() async throws -> KeyholeEntry { try await post("keys/start", ["role": "parent"]) }

    /// The entry and current server-side role of this device's registered key.
    public func me() async throws -> KeyholeEntry { try await post("keys/me", Empty()) }

    func recovery(key: String) async throws -> KeyholeRecovery {
        try await post("keys/recovery", Empty(), signing: { try self.requireKey(key) })
    }

    func recover(_ snapshot: KeyholeRecovery, key: String, provider: String, subject: String) async throws -> KeyholeEntry {
        struct Body: Encodable {
            let snapshot: KeyholeRecovery
            func encode(to encoder: Encoder) throws {
                var fields = encoder.container(keyedBy: CodingKeys.self)
                try fields.encode(snapshot.entry, forKey: .entry)
                if snapshot.parents.count <= 1 {
                    try fields.encode(snapshot.parents.first, forKey: .parent)
                } else {
                    try fields.encode(snapshot.parents, forKey: .parents)
                }
            }
            enum CodingKeys: String, CodingKey { case entry, parent, parents }
        }
        return try await post("keys/recover", Body(snapshot: snapshot), signing: {
            guard let bound = try self.keys.privateKey(provider: provider, subject: subject),
                  Keyholes.publicKey(of: bound) == key else { throw LoginBillingError(code: "account_changed") }
            return bound
        })
    }

    private func requireKey(_ pub: String) throws -> P256.Signing.PrivateKey {
        let key = try keys.privateKey()
        guard Keyholes.publicKey(of: key) == pub else { throw LoginBillingError(code: "account_changed") }
        return key
    }

    /// The wanting device sends the parent's add (the reply's `add`). Answers the entry the key went into.
    public func sendAdd(_ add: Add) async throws -> KeyholeEntry { try await post("keys/accept", ["add": add]) }

    /// 1.57: a parent phone admits a browser: sends the add it signed for the browser's key (role child) to keys/admit; the browser's key becomes a child of this phone's entry.
    /// 1.59: with the browser's own consent from its QR, unchanged; the server refuses an admit the browser did not consent to (consent_invalid).
    public func admit(_ add: Add, _ consent: AdmitConsent) async throws {
        struct Body: Encodable { let add: Add; let consent: AdmitConsent }
        _ = try await post("keys/admit", Body(add: add, consent: consent)) as Empty
    }

    /// A parent removes every other keyhole of its entry; answers how many.
    public func signOutOthers() async throws -> Int { (try await post("keys/others", Empty()) as Removed).removed }

    /// Removes this device's own keyhole, then deletes the key, also when the server cannot be reached (that error is thrown after the key is gone).
    /// A device without a key has nothing to leave.
    public func leave() async throws {
        guard (try keys.publicKey()) != nil else { return }
        if DeviceKeys.inSwitch {
            // An account switch: signed now, while the old key is there; sent once, and any failure leaves the keyhole on the server.
            let request = try signed(url: base.appending(path: "keys/leave"), body: try JSONEncoder().encode(Empty()))
            try keys.deleteKey()
            let sending = Task.detached { [session] in _ = try? await session.data(for: request) }
            Task.detached { try? await Task.sleep(nanoseconds: 10_000_000_000); sending.cancel() }
            return
        }
        let sent: Result<Empty, Error>
        do { sent = .success(try await post("keys/leave", Empty())) } catch { sent = .failure(error) }
        try keys.deleteKey()
        _ = try sent.get()
    }

    private func signed(url: URL, body: Data, key: P256.Signing.PrivateKey? = nil) throws -> URLRequest {
        let value = try key.map { header(method: "POST", url: url, body: body, key: $0) } ?? header(method: "POST", url: url, body: body)
        guard let value else { throw LoginBillingError(code: "not_signed_in") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(value, forHTTPHeaderField: "Login-Billing-Key")
        request.httpBody = body
        return request
    }

    /// One retry on time_off: the offset becomes the server's now minus this clock, and the call is signed again with a new nonce.
    private func post<B: Encodable, R: Decodable>(_ route: String, _ body: B, signing: (() throws -> P256.Signing.PrivateKey)? = nil) async throws -> R {
        let bytes = try JSONEncoder().encode(body), url = base.appending(path: route)
        for attempt in 0..<2 {
            let request = try signed(url: url, body: bytes, key: try signing?())
            let data: Data, response: URLResponse
            do { (data, response) = try await session.data(for: request) } catch { throw LoginBillingError(code: "request_failed") }
            guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
            if (200..<300).contains(http.statusCode) {
                do { return try JSONDecoder().decode(R.self, from: data) } catch { throw LoginBillingError(code: "bad_response", status: http.statusCode) }
            }
            let failure = try? JSONDecoder().decode(ErrorBody.self, from: data)
            if attempt == 0, http.statusCode == 401, failure?.error == "time_off", let now = failure?.now {
                lock.withLock { offset = now - clock() }
                continue
            }
            throw LoginBillingError(code: failure?.error ?? "internal", status: http.statusCode)
        }
        throw LoginBillingError(code: "time_off", status: 401)
    }
}
