import AuthenticationServices
import CommonCrypto
import CryptoKit
import Foundation
#if canImport(StoreKit)
import StoreKit
#endif

// The team model's client (contract 1.64 section 12, docs/team.md): the calls of a TeamClient, the device-side keys of a membership and the shared texts.
// Nothing here logs. No token, key, scalar, password, signature or nonce goes into an error: errors are codes only.

/// A secret held as bytes that can be zeroed: R's scalar while a call runs, and the data keys while the product uses them.
/// Copies the platform makes (CryptoKit's key objects, Data temporaries, the answer's JSON) are not reachable and are not zeroed.
final class TeamSecret: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [UInt8]
    init(_ bytes: [UInt8]) { held = bytes }
    deinit { wipe() } // a secret nobody wiped is zeroed when the last reference goes
    var bytes: [UInt8] { lock.withLock { held } }
    var isZero: Bool { lock.withLock { held.allSatisfy { $0 == 0 } } }
    func wipe() { lock.withLock { held.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } } }
}

/// The team's primitives: PBKDF2, AES-256-GCM as nonce || ciphertext || tag, and the name rule. Pure.
enum TeamCrypto {
    static let iterations = 600_000

    /// 12.5: SHA-256("lbt1/slot|" + appId + "|" + team): the team's token on both stores.
    static func slot(appId: String, team: String) -> Data { Data(SHA256.hash(data: Data(("lbt1/slot|" + appId + "|" + team).utf8))) }

    /// Apple's appAccountToken: the first 16 bytes of the slot as a UUID with version 5 and the variant bits set.
    static func appleToken(appId: String, team: String) -> UUID {
        var b = Array(slot(appId: appId, team: team).prefix(16))
        b[6] = (b[6] & 0x0f) | 0x50; b[8] = (b[8] & 0x3f) | 0x80
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    static func random(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    static func sha(_ prefix: String, _ rest: Data = Data()) -> Data { Data(SHA256.hash(data: Data(prefix.utf8) + rest)) }

    /// PBKDF2-HMAC-SHA256, 32 bytes, over utf8(NFKC(password)) (CommonCrypto: a system framework, CryptoKit has no PBKDF2).
    static func pbkdf2(_ password: String, salt: String) throws -> Data {
        let pw = Array(password.precomposedStringWithCompatibilityMapping.utf8).map { Int8(bitPattern: $0) }, s = Array(salt.utf8)
        var out = [UInt8](repeating: 0, count: 32)
        guard CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pw.count, s, s.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations), &out, out.count) == Int32(kCCSuccess) else {
            throw LoginBillingError(code: "internal")
        }
        return Data(out)
    }

    /// nonce(12) || ciphertext || tag(16), AES-256-GCM under a 32-byte key with the aad text.
    static func seal(_ plain: Data, key: Data, nonce: Data, aad: String) throws -> Data {
        guard key.count == 32, let n = try? AES.GCM.Nonce(data: nonce), let box = try? AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: n, authenticating: Data(aad.utf8)),
              let combined = box.combined else { throw LoginBillingError(code: "internal") }
        return combined
    }

    static func open(_ blob: Data, key: Data, aad: String) -> Data? {
        guard key.count == 32, let box = try? AES.GCM.SealedBox(combined: blob) else { return nil }
        return try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(aad.utf8))
    }

    private static let spaces: [ClosedRange<UInt32>] = [0x09...0x0D, 0x20...0x20, 0x85...0x85, 0xA0...0xA0, 0x1680...0x1680, 0x2000...0x200A, 0x2028...0x2029, 0x202F...0x202F, 0x205F...0x205F, 0x3000...0x3000]

    /// norm(name): NFKC, every run of White_Space one U+0020, trimmed, no control character, ASCII A-Z lower-cased, 1 to 32 code points; else name_invalid.
    static func norm(_ name: String) throws -> String {
        var out = String.UnicodeScalarView(), space = false
        for c in name.precomposedStringWithCompatibilityMapping.unicodeScalars {
            if spaces.contains(where: { $0.contains(c.value) }) { space = true; continue }
            if space, !out.isEmpty { out.append(" ") }
            space = false
            out.append(c)
        }
        guard !out.contains(where: { $0.value <= 0x1F || (0x7F...0x9F).contains($0.value) }) else { throw LoginBillingError(code: "name_invalid") }
        let lower = String.UnicodeScalarView(out.map { (65...90).contains($0.value) ? Unicode.Scalar($0.value + 32)! : $0 })
        guard (1...32).contains(lower.count) else { throw LoginBillingError(code: "name_invalid") }
        return String(lower)
    }

    static func nameHash(appId: String, team: String, name: String) throws -> String {
        Binding.b64u(sha("lbt1/name|" + appId + "|" + team + "|" + (try norm(name))))
    }
}

/// The texts every part rebuilds byte for byte (vectors/team/cases.json).
enum TeamTexts {
    /// 12.5: the until statement's signed text (type until).
    static func until(appId: String, team: String, until: Int64, issued: Int64, signer: String) -> String {
        [Keyholes.tag, "until", appId, team, String(until), String(issued), signer].joined(separator: "\n")
    }

    /// The token nonce of a provider proof: op is create, join, recover, cancel or rekey; q the QR's q (join, recover) or the request's own header nonce; key the request's signing key.
    static func tokenNonce(op: String, q: String, key: String) -> String { localNonce(prefix: "lbt1", id: op + "|" + q + "|" + key) }

    /// The sub of an identity token, read from its payload without checking it (the server checks).
    static func sub(of token: String) throws -> String {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let json = Binding.fromB64u(String(parts[1])), let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              let sub = o["sub"] as? String, !sub.isEmpty else { throw LoginBillingError(code: "token_invalid") }
        return sub
    }

    /// The two canonical 22-character parts after the last "#<tag>" or after a leading "<tag>"; nil for anything else.
    static func link(_ text: String, tag: String) -> (String, String)? {
        let rest: Substring
        if let r = text.range(of: "#" + tag, options: .backwards) { rest = text[r.upperBound...] }
        else if text.hasPrefix(tag) { rest = text.dropFirst(tag.count) }
        else { return nil }
        let p = rest.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard p.count == 2, p.allSatisfy({ Binding.fromCanonicalB64u($0)?.count == 16 }) else { return nil }
        return (p[0], p[1])
    }
}

/// The team QR / join link: https://login-billing.kitepon.dev/join/<appId>#lbt1:<team>.<q>
public struct TeamLink: Equatable, Sendable {
    public let team: String
    public let q: String

    /// The product hands a scanned lbt1 text to TeamClient.join, never to LocalForm.answer.
    public static func parse(_ text: String) throws -> TeamLink {
        guard let (team, q) = TeamTexts.link(text, tag: "lbt1:") else { throw LoginBillingError(code: "qr_invalid") }
        return TeamLink(team: team, q: q)
    }

    /// What the scanner takes: the library's join link or the bare lbt1: text, never any other URL.
    static func accepts(_ text: String) -> Bool {
        guard (try? parse(text)) != nil else { return false }
        return text.hasPrefix("lbt1:") || LocalQR.fragment(of: text)?.hasPrefix("lbt1:") == true
    }
}

/// The invite URL: <the product's page URL>#lbi1:<team>.<secret>
public struct TeamInviteLink: Equatable, Sendable {
    public let team: String
    public let secret: String

    public static func parse(_ text: String) throws -> TeamInviteLink {
        guard let (team, secret) = TeamTexts.link(text, tag: "lbi1:") else { throw LoginBillingError(code: "invite_invalid") }
        return TeamInviteLink(team: team, secret: secret)
    }
}

/// The self-only device-add link (12.3): <the product's page URL>#lbs1:<team>.<replacement>, or bare lbs1:
public struct TeamSelfDeviceLink: Equatable, Sendable {
    public let team: String
    public let replacement: String

    public static func parse(_ text: String) throws -> TeamSelfDeviceLink {
        guard let (team, replacement) = TeamTexts.link(text, tag: "lbs1:") else { throw LoginBillingError(code: "qr_invalid") }
        return TeamSelfDeviceLink(team: team, replacement: replacement)
    }
}

public enum TeamRole: String, Codable, Equatable, Sendable { case representative, administrator, member }
public enum TeamProvider: String, Sendable { case google, apple }

/// What a person proves: a password, or a provider with the callback that returns the identity token for the nonce it is given (Google: scope openid; Apple: none).
public enum TeamProof: Sendable {
    case password(String)
    case provider(TeamProvider, signIn: @Sendable (String) async throws -> String)
}

/// 0.27.2 (12.3): ready proofs for the team calls, so a product never writes a sign-in whose nonce differs from what the server checks. Each gives the nonce it is asked for to the provider exactly as it is
/// (the token's nonce claim is then that same text, which the server's check compares), with no scope beyond openid (Google) or none (Apple).
extension TeamProof {
    /// Sign in with Apple, native. The nonce goes into the request as given, not hashed (Apple puts into the token what the request carries).
    public static func apple(anchor: @escaping @MainActor () -> ASPresentationAnchor) -> TeamProof {
        .provider(.apple, signIn: { nonce in try await AppleSignIn.authorize(anchor: anchor, nonce: nonce) })
    }

    /// Google for an iOS OAuth client: `clientId` is that iOS client's id (its reversed form is the URL scheme in the app's Info.plist) and goes into the server's `audiences.google`.
    public static func google(clientId: String, anchor: @escaping @MainActor () -> ASPresentationAnchor) -> TeamProof {
        .provider(.google, signIn: { nonce in try await GoogleSignIn.idToken(clientId: clientId, nonce: nonce, anchor: anchor) })
    }
}

/// One verified entitlement of the device's own store account as the team's date needs it (12.5): the appAccountToken it carries and when it ends.
public struct TeamPurchase: Sendable, Equatable {
    public let appAccountToken: UUID?
    public let expiration: Date?
    public init(appAccountToken: UUID?, expiration: Date?) { self.appAccountToken = appAccountToken; self.expiration = expiration }
}

public struct TeamJoined: Decodable, Equatable, Sendable { public let team: String, entry: String, role: TeamRole }
public struct TeamEntry: Equatable, Sendable { public let team: String, entry: String }
public struct TeamInvite: Decodable, Equatable, Sendable { public let id: String, team: String, secret: String }
public struct TeamInviteInfo: Decodable, Equatable, Sendable { public let id: String, member: String, created: Int64 }

/// The representative's signed writable-until statement (12.5).
public struct UntilStatement: Codable, Equatable, Sendable {
    public let until: Int64, issued: Int64
    public let signer: String, s: String
    /// "migration" (12.9): the operator's date, with no signature (issued, signer and s are then empty).
    public let source: String?
    public init(until: Int64, issued: Int64, signer: String, s: String, source: String? = nil) { self.until = until; self.issued = issued; self.signer = signer; self.s = s; self.source = source }

    private enum Key: String, CodingKey { case until, issued, signer, s, source }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        until = try c.decode(Int64.self, forKey: .until)
        issued = try c.decodeIfPresent(Int64.self, forKey: .issued) ?? 0
        signer = try c.decodeIfPresent(String.self, forKey: .signer) ?? ""
        s = try c.decodeIfPresent(String.self, forKey: .s) ?? ""
        source = try c.decodeIfPresent(String.self, forKey: .source)
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        try c.encode(until, forKey: .until); try c.encode(issued, forKey: .issued); try c.encode(signer, forKey: .signer); try c.encode(s, forKey: .s)
        try c.encodeIfPresent(source, forKey: .source)
    }
}

/// 12.9: one member as the representative and administrators see it in team/me: `claimed` is false until the person took the place (no keys).
public struct TeamMember: Decodable, Equatable, Sendable { public let member: String; public let role: TeamRole; public let claimed: Bool }

public struct TeamMe: Decodable, Equatable, Sendable {
    public let team: String, entry: String
    public let role: TeamRole
    public let until: UntilStatement?
    public let writableUntil: Int64?
    public let writable: Bool
    public let representativeKeys: [String]
    /// Answered to the representative and administrators only (12.9).
    public var members: [TeamMember]? = nil
}

/// A device's keys for its memberships (12.1): one key D per membership, apart from the account keys (DeviceKeys), in the PassStore as "team:<label>"
/// with label = lower-case hex SHA-256("lbt1:" + appId + ":" + team + ":" + entry). The entry is the server's, so a new D waits in the pending slot
/// "team:pending" and is adopted under its label from the answer. "teamref:<team>" says which entry of the team this device is in, and its name hash (not a secret).
final class TeamKeys: @unchecked Sendable {
    struct Membership: Codable, Equatable { let entry: String, nameHash: String }
    private static let pending = "team:pending"
    private let store: PassStore
    private let appId: String

    init(appId: String, store: PassStore) { self.appId = appId; self.store = store }

    static func label(appId: String, team: String, entry: String) -> String {
        SHA256.hash(data: Data(("lbt1:" + appId + ":" + team + ":" + entry).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func item(_ team: String, _ entry: String) -> String { "team:" + Self.label(appId: appId, team: team, entry: entry) }
    private func ref(_ team: String) -> String { "teamref:" + team }

    func makePending() throws -> P256.Signing.PrivateKey {
        let key = P256.Signing.PrivateKey()
        try store.write(Self.pending, key.rawRepresentation)
        return key
    }

    /// Drops the pending slot when it still holds this key.
    func discardPending(_ key: P256.Signing.PrivateKey) throws {
        if try store.read(Self.pending) == key.rawRepresentation { try store.delete(Self.pending) }
    }

    func adopt(_ key: P256.Signing.PrivateKey, team: String, entry: String, nameHash: String) throws {
        let old = try membership(team)
        try store.write(item(team, entry), key.rawRepresentation)
        do { try store.write(ref(team), JSONEncoder().encode(Membership(entry: entry, nameHash: nameHash))) }
        catch { try? store.delete(item(team, entry)); throw error }
        if let old, old.entry != entry { try? store.delete(item(team, old.entry)) }
        try? discardPending(key) // the entry stands (1.79); the slot is written over by the next one
    }

    /// The pending slot, whatever team it was made for: it does not name one.
    func emptyPending() throws { try store.delete(Self.pending) }

    func membership(_ team: String) throws -> Membership? {
        try store.read(ref(team)).flatMap { try? JSONDecoder().decode(Membership.self, from: $0) }
    }

    func key(_ team: String) throws -> (key: P256.Signing.PrivateKey, membership: Membership) {
        guard let m = try membership(team), let raw = try store.read(item(team, m.entry)), let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) else {
            throw LoginBillingError(code: "not_member") // no key of this membership on the device (as the web and Kotlin parts say)
        }
        return (key, m)
    }

    func forget(_ team: String) throws {
        if let m = try membership(team) { try store.delete(item(team, m.entry)) }
        try store.delete(ref(team))
    }
}

/// The client of the team routes (contract 1.64, docs/team.md): every call is a signed request (Login-Billing-Key) from the membership's own device key D to the product's base.
/// The key is never sent to another origin. Nothing here logs; no token, key, scalar, password, signature or nonce goes into an error.
public final class TeamClient: @unchecked Sendable {
    private struct ErrorBody: Decodable { let error: String; let now: Int64? }
    private struct Empty: Codable {}
    /// The answer of team/leave ({} or { deleted: true }) and team/delete.
    private struct Deleted: Decodable { let deleted: Bool? }
    private struct Sealed { let kind: String, v: String, kauth: String?, token: String?, rblob: String, add: Add }
    /// The body of create, join, cancel-recovery and rekey: team (create, join), q (join) and nameHash (create, join) only where the route takes them.
    private struct Enrol: Encodable {
        var team: String?, q: String?, ticket: String?
        let add: Add
        var nameHash: String?
        let kind: String, v: String
        var kauth: String?, token: String?
        let rblob: String
    }

    private let base: URL
    private let audience: String
    private let appId: String
    private let keys: TeamKeys
    private let session: URLSession
    private let clock: @Sendable () -> Int64
    private let lock = NSLock()
    private var offset: Int64 = 0
    private var dataKeyList: [String: [Int: TeamSecret]] = [:]
    private var wipedAll = 0
    private var wipedTeam: [String: Int] = [:]
    private func wipeMark(_ team: String) -> [Int] { [wipedAll, wipedTeam[team, default: 0]] } // under lock
    /// Tests only: told of every secret the client makes, to check it is zeroed.
    var onSecret: (@Sendable (TeamSecret) -> Void)?

    /// origin is the product's base URL for the team routes (scheme://host[:port] and the product's prefix). The team's device keys live in store, apart from the account keys.
    public convenience init(origin: URL, appId: String, store: PassStore = KeychainPassStore(service: "dev.kitepon.loginbilling.team"), session: URLSession? = nil) throws {
        try self.init(origin: origin, appId: appId, store: store, session: session, clock: { Int64(Date().timeIntervalSince1970 * 1000) })
    }

    init(origin: URL, appId: String, store: PassStore, session: URLSession?, clock: @escaping @Sendable () -> Int64) throws {
        try Keyholes.validate(appId: appId)
        let audience = try teamAudience(origin)
        self.base = origin; self.audience = audience; self.appId = appId; self.clock = clock
        self.keys = TeamKeys(appId: appId, store: store)
        self.session = session ?? URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
    }

    /// 0.27.2 (12.3): for a product's own route that it checks with teams.verify: the Login-Billing-Key value of this membership's device key for a request of `method` to `url` with `body`, signed now
    /// with the clock offset this client keeps (learned from a time_off). nil for another origin than the configured one, and while the device holds no key of `team`; a key store that cannot be read throws. The header is single-use: sign each request again.
    public func header(_ team: String, method: String, url: URL, body: Data = Data()) throws -> String? {
        guard homeAudience(of: url) == audience else { return nil }
        let key: P256.Signing.PrivateKey
        do { key = try keys.key(team).key } catch let e as LoginBillingError where e.code == "not_member" { return nil }
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return nil }
        let path = (parts.percentEncodedPath.isEmpty ? "/" : parts.percentEncodedPath) + (parts.percentEncodedQuery.map { "?" + $0 } ?? "")
        let pub = Keyholes.publicKey(of: key), t = now(), nonce = Keyholes.newNonce()
        guard let s = try? Keyholes.sign(Keyholes.requestText(appId: appId, key: pub, method: method, path: path, body: body, origin: audience, t: t, nonce: nonce), with: key) else { return nil }
        return Keyholes.headerValue(key: pub, t: t, nonce: nonce, signature: s)
    }

    /// For a product that signs its own calls with `header`: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms); every later header and call uses that clock. Then sign the call again with a new header, once.
    public func useServerTime(_ nowMs: Int64) { lock.withLock { offset = nowMs - clock() } }

    // MARK: links

    public static func parseTeamLink(_ text: String) throws -> TeamLink { try TeamLink.parse(text) }
    public static func parseInvite(_ text: String) throws -> TeamInviteLink { try TeamInviteLink.parse(text) }
    public static func parseSelfDeviceLink(_ text: String) throws -> TeamSelfDeviceLink { try TeamSelfDeviceLink.parse(text) }

    // MARK: new memberships

    /// Makes a team; the caller becomes its representative. The team id is made here (the name hash, the key salt and R's aad all hold it).
    public func create(_ name: String, proof: TeamProof) async throws -> TeamJoined {
        try await enrol(op: "create", team: Binding.b64u(TeamCrypto.random(16)), q: nil, name: name, proof: proof)
    }

    /// 12.9 (0.27.2): a member of a migrated team takes its pre-registered place. `ticket` is what the product's server gave this app after its own check of the person's old login (teams.claimTicket);
    /// `name` is the user name registered at the migration; `proof` sets the password or the provider as at join. Answers the team, the member's entry (the id the migration gave) and its role.
    public func claim(_ team: String, ticket: String, name: String, proof: TeamProof) async throws -> TeamJoined {
        guard Binding.fromCanonicalB64u(team)?.count == 16, Binding.fromCanonicalB64u(ticket)?.count == 16 else { throw LoginBillingError(code: "qr_invalid") }
        return try await enrol(op: "claim", team: team, q: ticket, name: name, proof: proof)
    }

    /// The lbt1 link as is, or (0.27.2, 12.2 same-phone path) the fixed lbi1 invite URL: then this asks the server for the current q itself (team/qr, unsigned), as the invite page does.
    /// The invite's refusals are the server's: invite_invalid, team_not_paid.
    private func linkOf(_ text: String) async throws -> TeamLink {
        guard text.contains("#lbi1:") || text.hasPrefix("lbi1:") else { return try TeamLink.parse(text) }
        let inv = try TeamInviteLink.parse(text)
        guard let url = URL(string: base.absoluteString.hasSuffix("/") ? base.absoluteString + "team/qr" : base.absoluteString + "/team/qr") else { throw LoginBillingError(code: "bad_request") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(["team": inv.team, "invite": inv.secret])
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: request) } catch { throw LoginBillingError(code: "request_failed") }
        guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
        guard (200..<300).contains(http.statusCode) else {
            throw LoginBillingError(code: (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error ?? "internal", status: http.statusCode)
        }
        struct Q: Decodable { let q: String }
        guard let q = (try? JSONDecoder().decode(Q.self, from: data))?.q, Binding.fromCanonicalB64u(q)?.count == 16 else { throw LoginBillingError(code: "bad_response", status: http.statusCode) }
        return TeamLink(team: inv.team, q: q)
    }

    /// Joins the team of an lbt1 link (the QR or the same-phone link) as a member, or of the fixed lbi1 invite URL (0.27.2: the current q is fetched from team/qr).
    public func join(_ link: String, name: String, proof: TeamProof) async throws -> TeamJoined {
        let l = try await linkOf(link)
        return try await enrol(op: "join", team: l.team, q: l.q, name: name, proof: proof)
    }

    /// A new device of an existing member: the name and the proof open R, which signs this device's key in. Answers the team and the member's entry.
    /// 12.3 (0.27.1): with `removeOthers` R also signs keys/others before it is wiped (a lost device): the server holds it for recoveryHoldHours after this recovery, an older device can cancel it, and the device recovered here stays.
    /// `link` is what `join` takes, or (1.77) the member's own lbs1 link from a surviving device.
    public func recover(_ link: String, name: String, proof: TeamProof, removeOthers: Bool = false) async throws -> TeamEntry {
        if let own = try? TeamSelfDeviceLink.parse(link) {
            return try await recoverWith(own.team, name: name, proof: proof, removeOthers: removeOthers) { _ in ("replacement", own.replacement) }
        }
        let l = try await linkOf(link)
        return try await recoverWith(l.team, name: name, proof: proof, removeOthers: removeOthers) { _ in ("q", l.q) }
    }

    /// From a surviving device: a replacement reference for this device's own membership, bound to `key` when given; without it the product makes the lbs1 link of it (12.3, 1.77).
    public func authorizeReplacement(_ team: String, key: String? = nil) async throws -> String {
        struct Answer: Decodable { let replacement: String }
        let answer: Answer = try await signed(team, "team/recover/authorize", key.map { ["team": team, "key": $0] } ?? ["team": team])
        guard Binding.fromCanonicalB64u(answer.replacement)?.count == 16 else { throw LoginBillingError(code: "bad_response") }
        return answer.replacement
    }

    /// On the replacement: exchange the pending public key for the surviving device's reference, then prove the existing membership.
    public func recoverSponsored(_ team: String, name: String, proof: TeamProof,
                                 authorize: @Sendable (String) async throws -> String, removeOthers: Bool = false) async throws -> TeamEntry {
        guard Binding.fromCanonicalB64u(team)?.count == 16 else { throw LoginBillingError(code: "qr_invalid") }
        return try await recoverWith(team, name: name, proof: proof, removeOthers: removeOthers) { key in
            let reference = try await authorize(key)
            guard Binding.fromCanonicalB64u(reference)?.count == 16 else { throw LoginBillingError(code: "replacement_invalid") }
            return ("replacement", reference)
        }
    }

    private func recoverWith(_ team: String, name: String, proof: TeamProof, removeOthers: Bool,
                             authorize: (String) async throws -> (field: String, reference: String)) async throws -> TeamEntry {
        let nameHash = try TeamCrypto.nameHash(appId: appId, team: team, name: name)
        try Self.check(proof)
        let d = try keys.makePending(), pub = Keyholes.publicKey(of: d)
        var adopted = false
        defer { if !adopted { try? keys.discardPending(d) } }
        struct Begin: Decodable { let kind: String, v: String }
        struct Opened: Decodable { let entry: String, rpub: String, rblob: String }
        let (field, reference) = try await authorize(pub)
        var body = ["team": team, field: reference, "nameHash": nameHash]
        let begin: Begin = try await post("team/recover/begin", body, key: d)
        // An unknown invite-based name answers a password kind. A proof of another kind fails like a wrong proof.
        guard begin.kind == Self.kind(proof), let v = Binding.fromCanonicalB64u(begin.v), v.count == 32 else { throw LoginBillingError(code: "recover_failed") }
        var proved = try await prove(proof, op: "recover", team: team, nameHash: nameHash, v: begin.v, q: reference, signer: pub)
        defer { proved.kenc.resetBytes(in: 0..<proved.kenc.count) }
        body["kauth"] = proved.kauth
        body["token"] = proved.token
        let opened: Opened = try await post("team/recover", body, key: d)
        try await openR(opened.rblob, kenc: proved.kenc, team: team, rpub: opened.rpub) { (r: P256.Signing.PrivateKey) async throws -> Void in
            let add = try Keyholes.signAdd(appId: appId, key: pub, role: .child, issued: now(), signer: r)
            let accepted: KeyholeEntry = try await post("keys/accept", ["add": add], key: d)
            guard accepted.entry == opened.entry else { throw LoginBillingError(code: "bad_response") }
            try keys.adopt(d, team: team, entry: opened.entry, nameHash: nameHash)
            adopted = true
            // The device is in already, so a refusal here is thrown after the recovery stands.
            if removeOthers { _ = try await post("keys/others", Empty(), key: r) as Empty }
        }
        return TeamEntry(team: team, entry: opened.entry)
    }

    /// 12.3 cancel: an older device key of the member re-keys the membership (new R, new v, new record) and drops the recovery's new key. proof is the member's.
    public func cancelRecovery(_ team: String, proof: TeamProof) async throws -> String { try await replace(op: "cancel", route: "team/cancel-recovery", team: team, proof: proof) }

    /// 12.3 change password: the same write as cancel, from a device key the recovery did not add. proof is the new password, or the provider.
    public func rekey(_ team: String, proof: TeamProof) async throws -> String { try await replace(op: "rekey", route: "team/rekey", team: team, proof: proof) }

    // MARK: members and invites

    public func invite(_ team: String) async throws -> TeamInvite { try await signed(team, "team/invite", Empty()) }
    public func revokeInvite(_ team: String, id: String) async throws { _ = try await signed(team, "team/invite/revoke", ["id": id]) as Empty }
    public func listInvites(_ team: String) async throws -> [TeamInviteInfo] {
        struct List: Decodable { let invites: [TeamInviteInfo] }
        return (try await signed(team, "team/invite/list", Empty()) as List).invites
    }
    public func setRole(_ team: String, member: String, role: TeamRole) async throws { _ = try await signed(team, "team/role", ["member": member, "role": role.rawValue]) as Empty }
    public func remove(_ team: String, member: String) async throws { _ = try await signed(team, "team/remove", ["member": member]) as Empty }

    /// The member leaves the team; this device's key and data keys of it go after the server has answered. The last member (the representative alone) deletes the whole team:
    /// answers true then, false otherwise.
    @discardableResult
    public func leave(_ team: String) async throws -> Bool {
        try await finish(team, try await signed(team, "team/leave", Empty()) as Deleted)
    }

    /// The representative deletes the team (team/delete, signed by its device key); this device's key and data keys of it go after the server has answered.
    @discardableResult
    public func deleteTeam(_ team: String) async throws -> Bool {
        try await finish(team, try await signed(team, "team/delete", Empty()) as Deleted)
    }

    /// Drops this device's key of `team` and zeroes the team's data keys, with no call to the server: the membership stays there, and leave is the call that leaves (contract 1.79).
    /// Also empties the pending slot. Holding no key is no error. A Keychain failure throws `keychain` with the data keys zeroed all the same; calling again finishes.
    public func forget(_ team: String) throws {
        defer { wipe(team) }
        let forgotten = Result { try keys.forget(team) }
        try keys.emptyPending()
        try forgotten.get()
    }

    private func finish(_ team: String, _ answer: Deleted) throws -> Bool {
        defer { wipe(team) }
        try keys.forget(team)
        return answer.deleted == true
    }

    public func me(_ team: String) async throws -> TeamMe { try await signed(team, "team/me", Empty()) }

    // MARK: the until statement

    /// The until statement of team/me checked: its signer is among the representative's device keys, its text is rebuilt and the signature is canonical, low s.
    public func verifyUntil(_ team: String, until statement: UntilStatement?, representativeKeys: [String]) -> Bool {
        if statement?.source == "migration" { return true } // 12.9: the operator's statement, the same trust as the keyholes
        guard let st = statement, representativeKeys.contains(st.signer) else { return false }
        return Keyholes.verify(key: st.signer, text: TeamTexts.until(appId: appId, team: team, until: st.until, issued: st.issued, signer: st.signer), signature: st.s)
    }

    /// The same for the answer of team/me.
    public func verifyUntil(_ me: TeamMe) -> Bool { verifyUntil(me.team, until: me.until, representativeKeys: me.representativeKeys) }

    /// 0.27.2 (12.5): the token a team purchase carries so that the binding lives only in the person's own store records. Apple: the purchase's appAccountToken (the product passes it to its purchase call:
    /// `LocalStore.purchaseLocal(productId, appAccountToken:)`); a purchase made without it pays no team.
    public func teamToken(_ team: String) -> UUID { TeamCrypto.appleToken(appId: appId, team: team) }

    /// The same hash as Play's obfuscatedProfileId (b64u of the 32-byte hash), for tooling and tests.
    public func teamProfileId(_ team: String) -> String { Binding.b64u(TeamCrypto.slot(appId: appId, team: team)) }

    /// 0.27.2 (12.5): the representative's device, from its own purchases: only a purchase carrying the team's token pays this team, and its expiry is the date (the latest of them). True when it posted.
    /// `purchases` is what the part read from StoreKit (`writeUntilIfDue(_:)` below does that); `writeUntilIfDue(_:storeUntil:)` with a date stays for a team nobody pays through the store (a free account).
    @discardableResult
    public func writeUntilIfDue(_ team: String, purchases: [TeamPurchase]) async throws -> Bool {
        let token = teamToken(team)
        let until = purchases.filter { $0.appAccountToken == token }.compactMap(\.expiration).max()
        return try await writeUntilIfDue(team, storeUntil: until)
    }

    /// The representative's device: given the store's expiry (nil: none), reads team/me and posts team/until only when that expiry is more than 1 hour beyond the kept date.
    /// The date is capped at issued + 400 days, which the server accepts. Answers whether a statement was posted. A device that is not the representative posts nothing.
    @discardableResult
    public func writeUntilIfDue(_ team: String, storeUntil: Date?) async throws -> Bool {
        guard let storeUntil else { return false }
        let me = try await me(team)
        guard me.role == .representative else { return false }
        let issued = now(), until = min(Int64(storeUntil.timeIntervalSince1970 * 1000), issued + 400 * 86_400_000)
        guard until > (me.writableUntil ?? 0) + 3_600_000 else { return false }
        let d = try keys.key(team).key, pub = Keyholes.publicKey(of: d)
        guard let s = try? Keyholes.sign(TeamTexts.until(appId: appId, team: team, until: until, issued: issued, signer: pub), with: d) else { throw LoginBillingError(code: "not_signed_in") }
        struct Written: Decodable { let until: Int64 }
        _ = try await post("team/until", UntilStatement(until: until, issued: issued, signer: pub, s: s), key: d) as Written
        return true
    }

    #if canImport(StoreKit)
    /// 0.27.2 (12.5): writeUntilIfDue from the device's own purchases that StoreKit verifies as current entitlements: only those carrying this team's token (appAccountToken) pay it, whatever their product id;
    /// the date is the latest expiry among them. A purchase made without the token pays no team. (The 0.27.1 form that took any purchase is gone.)
    @discardableResult
    public func writeUntilIfDue(_ team: String) async throws -> Bool {
        var own: [TeamPurchase] = []
        for await result in Transaction.currentEntitlements {
            guard case .verified(let t) = result else { continue }
            own.append(TeamPurchase(appAccountToken: t.appAccountToken, expiration: t.expirationDate))
        }
        return try await writeUntilIfDue(team, purchases: own)
    }
    #endif

    // MARK: the data key

    /// Fetches the live data keys (team/key, over the product's TLS; plain http only to a loopback host) into memory and answers their versions. They stay until wipe() or leave; a fetch replaces them.
    @discardableResult
    public func dataKeys(_ team: String) async throws -> [Int] {
        struct Answer: Decodable { struct Key: Decodable { let n: Int, key: String }; let keys: [Key] }
        let mark = lock.withLock { wipeMark(team) }
        let answer: Answer = try await signed(team, "team/key", Empty())
        var fresh: [Int: TeamSecret] = [:]
        for k in answer.keys {
            guard (1...Int(UInt32.max)).contains(k.n), let raw = Binding.fromCanonicalB64u(k.key), raw.count == 32 else {
                fresh.values.forEach { $0.wipe() }
                throw LoginBillingError(code: "bad_response")
            }
            let secret = TeamSecret(Array(raw))
            onSecret?(secret)
            fresh[k.n] = secret
        }
        guard !fresh.isEmpty else { throw LoginBillingError(code: "bad_response") }
        // SEC-293: an answer overtaken by a wipe, leave or delete is zeroed and not kept
        return lock.withLock {
            guard wipeMark(team) == mark else { fresh.values.forEach { $0.wipe() }; return [] }
            dataKeyList.updateValue(fresh, forKey: team)?.values.forEach { $0.wipe() }
            return fresh.keys.sorted()
        }
    }

    /// Zeroes the data keys held in memory: of one team, or of every team.
    public func wipe(_ team: String? = nil) {
        lock.withLock {
            if let team { wipedTeam[team, default: 0] += 1 } else { wipedAll += 1 }
            for t in dataKeyList.keys where team == nil || t == team { dataKeyList.removeValue(forKey: t)?.values.forEach { $0.wipe() } }
        }
    }

    private func dataKey(_ team: String, _ n: Int?) throws -> (n: Int, key: Data) {
        try lock.withLock {
            guard let list = dataKeyList[team], let n = n ?? list.keys.max(), let secret = list[n] else { throw LoginBillingError(code: "no_data_key") }
            return (n, Data(secret.bytes))
        }
    }

    /// 12.6: "lbd1" || n (u32 big-endian) || nonce(12) || ciphertext || tag(16) under the current data key, as base64url. context is the product's record id.
    public func seal(_ team: String, context: String, plain: Data) throws -> String { try seal(team, context: context, plain: plain, nonce: TeamCrypto.random(12)) }

    func seal(_ team: String, context: String, plain: Data, nonce: Data) throws -> String {
        let (n, key) = try dataKey(team, nil)
        let blob = try TeamCrypto.seal(plain, key: key, nonce: nonce, aad: aad(team, n, context))
        return Binding.b64u(Data("lbd1".utf8) + Data([UInt8(n >> 24 & 255), UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)]) + blob)
    }

    public func open(_ team: String, context: String, record: String) throws -> Data {
        let bad = LoginBillingError(code: "record_invalid")
        guard let raw = Binding.fromCanonicalB64u(record), raw.count >= 4 + 4 + 12 + 16, raw.prefix(4) == Data("lbd1".utf8) else { throw bad }
        let n = raw[4..<8].reduce(0) { $0 << 8 | Int($1) }
        let (_, key) = try dataKey(team, n)
        guard let plain = TeamCrypto.open(Data(raw.dropFirst(8)), key: key, aad: aad(team, n, context)) else { throw bad }
        return plain
    }

    /// A record under an older version, sealed again under the current one; one already under the current version is returned as it is.
    public func reseal(_ team: String, context: String, record: String) throws -> String {
        let plain = try open(team, context: context, record: record)
        return try seal(team, context: context, plain: plain)
    }

    private func aad(_ team: String, _ n: Int, _ context: String) -> String { "lbt1/data|" + appId + "|" + team + "|" + String(n) + "|" + context }

    // MARK: enrolling

    private static func kind(_ proof: TeamProof) -> String {
        switch proof { case .password: "password"; case .provider(let p, _): p.rawValue }
    }

    /// A password is at least 8 code points after NFKC (password_too_short, before anything is sent).
    private static func check(_ proof: TeamProof) throws {
        if case .password(let p) = proof, p.precomposedStringWithCompatibilityMapping.unicodeScalars.count < 8 { throw LoginBillingError(code: "password_too_short") }
    }

    private func now() -> Int64 { clock() + lock.withLock { offset } }

    /// Kauth and Kenc of the password path, or the token and Kenc of a provider path. The token is asked for with the nonce of this request.
    private func prove(_ proof: TeamProof, op: String, team: String, nameHash: String, v: String, q: String, signer: String) async throws -> (kauth: String?, token: String?, kenc: Data) {
        switch proof {
        case .password(let password):
            var m = try TeamCrypto.pbkdf2(password, salt: "lbt1/pw|" + appId + "|" + team + "|" + nameHash + "|" + v)
            defer { m.resetBytes(in: 0..<m.count) }
            return (Binding.b64u(TeamCrypto.sha("lbt1/auth|", m)), nil, TeamCrypto.sha("lbt1/enc|", m))
        case .provider(let provider, let signIn):
            let token: String
            do { token = try await signIn(TeamTexts.tokenNonce(op: op, q: q, key: signer)) }
            catch let e as LoginBillingError { throw e }
            catch { throw LoginBillingError(code: "signin_failed") }
            return (nil, token, TeamCrypto.sha("lbt1/k|" + appId + "|" + v + "|" + provider.rawValue + ":" + (try TeamTexts.sub(of: token))))
        }
    }

    /// A fresh R (made at create, join, cancel and rekey): its scalar is wrapped under Kenc into rblob, R signs the add of key, then the scalar is zeroed and R dropped.
    func newR(kenc: Data, team: String, key: String, nonce: Data = TeamCrypto.random(12)) throws -> (add: Add, rblob: String) {
        let r = P256.Signing.PrivateKey(), rpub = Keyholes.publicKey(of: r)
        let scalar = TeamSecret(Array(r.rawRepresentation))
        onSecret?(scalar)
        defer { scalar.wipe() }
        let blob = try TeamCrypto.seal(Data(scalar.bytes), key: kenc, nonce: nonce, aad: "lbt1/r|" + appId + "|" + team + "|" + rpub)
        return (try Keyholes.signAdd(appId: appId, key: key, role: .child, issued: now(), signer: r), Binding.b64u(blob))
    }

    /// Opens R from its blob, hands it to body (R signs the add and then keys/others, one after the other), then zeroes the scalar.
    private func openR<T>(_ rblob: String, kenc: Data, team: String, rpub: String, _ body: (P256.Signing.PrivateKey) async throws -> T) async throws -> T {
        let (r, scalar) = try unlockR(rblob, kenc: kenc, team: team, rpub: rpub)
        defer { scalar.wipe() }
        return try await body(r)
    }

    private func unlockR(_ rblob: String, kenc: Data, team: String, rpub: String) throws -> (P256.Signing.PrivateKey, TeamSecret) {
        guard let blob = Binding.fromCanonicalB64u(rblob), blob.count == 60, let plain = TeamCrypto.open(blob, key: kenc, aad: "lbt1/r|" + appId + "|" + team + "|" + rpub) else {
            throw LoginBillingError(code: "recover_failed")
        }
        let scalar = TeamSecret(Array(plain))
        onSecret?(scalar)
        guard let r = try? P256.Signing.PrivateKey(rawRepresentation: Data(scalar.bytes)), Keyholes.publicKey(of: r) == rpub else { scalar.wipe(); throw LoginBillingError(code: "bad_response") }
        return (r, scalar)
    }

    /// v, the proof and a fresh R for one enrolment; signer is the key that signs the request and key the one the add names.
    private func sealed(_ proof: TeamProof, op: String, team: String, nameHash: String, q: String, signer: String, key: String) async throws -> Sealed {
        let v = Binding.b64u(TeamCrypto.random(32))
        var proved = try await prove(proof, op: op, team: team, nameHash: nameHash, v: v, q: q, signer: signer)
        defer { proved.kenc.resetBytes(in: 0..<proved.kenc.count) }
        let r = try newR(kenc: proved.kenc, team: team, key: key)
        return Sealed(kind: Self.kind(proof), v: v, kauth: proved.kauth, token: proved.token, rblob: r.rblob, add: r.add)
    }

    /// create and join: the new device key waits in the pending slot, signs the call, and is adopted under its label from the answer; a failed call leaves none.
    private func enrol(op: String, team: String, q: String?, name: String, proof: TeamProof) async throws -> TeamJoined {
        let nameHash = try TeamCrypto.nameHash(appId: appId, team: team, name: name)
        try Self.check(proof)
        let d = try keys.makePending(), pub = Keyholes.publicKey(of: d)
        var adopted = false
        defer { if !adopted { try? keys.discardPending(d) } }
        // with no QR, q is the request's own header nonce: chosen before the provider is asked, signed with after
        let n = q == nil ? Keyholes.newNonce() : nil
        let s = try await sealed(proof, op: op, team: team, nameHash: nameHash, q: q ?? n!, signer: pub, key: pub)
        let body = Enrol(team: team, q: op == "claim" ? nil : q, ticket: op == "claim" ? q : nil, add: s.add, nameHash: nameHash, kind: s.kind, v: s.v, kauth: s.kauth, token: s.token, rblob: s.rblob)
        let joined: TeamJoined = try await post("team/" + op, body, key: d, nonce: n)
        guard joined.team == team else { throw LoginBillingError(code: "bad_response") }
        try keys.adopt(d, team: team, entry: joined.entry, nameHash: nameHash)
        adopted = true
        return joined
    }

    /// cancel and rekey: signed by the membership's own D, which the add names again under a new R.
    private func replace(op: String, route: String, team: String, proof: TeamProof) async throws -> String {
        try Self.check(proof)
        let (d, m) = try keys.key(team), pub = Keyholes.publicKey(of: d), n = Keyholes.newNonce()
        let s = try await sealed(proof, op: op, team: team, nameHash: m.nameHash, q: n, signer: pub, key: pub)
        struct Answer: Decodable { let entry: String }
        return (try await post(route, Enrol(add: s.add, kind: s.kind, v: s.v, kauth: s.kauth, token: s.token, rblob: s.rblob), key: d, nonce: n) as Answer).entry
    }

    // MARK: the signed request

    private func signed<B: Encodable, R: Decodable>(_ team: String, _ route: String, _ body: B) async throws -> R {
        try await post(route, body, key: try keys.key(team).key)
    }

    /// The request of docs/keyholes.md signed by key. A given nonce is the request's own (a provider token is bound to it) and is reused on the one retry, which the server has not yet counted.
    /// One retry on time_off: the offset becomes the server's now minus this clock.
    private func post<B: Encodable, R: Decodable>(_ route: String, _ body: B, key: P256.Signing.PrivateKey, nonce: String? = nil) async throws -> R {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys // one body has one byte form
        let bytes = try encoder.encode(body), url = base.appending(path: route), pub = Keyholes.publicKey(of: key)
        guard let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath else { throw LoginBillingError(code: "bad_request") }
        for attempt in 0..<2 {
            let t = now(), n = nonce ?? Keyholes.newNonce()
            guard let s = try? Keyholes.sign(Keyholes.requestText(appId: appId, key: pub, method: "POST", path: path, body: bytes, origin: audience, t: t, nonce: n), with: key) else {
                throw LoginBillingError(code: "not_signed_in")
            }
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(Keyholes.headerValue(key: pub, t: t, nonce: n, signature: s), forHTTPHeaderField: "Login-Billing-Key")
            request.httpBody = bytes
            let data: Data, response: URLResponse
            do { (data, response) = try await session.data(for: request) } catch { throw LoginBillingError(code: "request_failed") }
            guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
            if (200..<300).contains(http.statusCode) {
                do { return try JSONDecoder().decode(R.self, from: data) } catch { throw LoginBillingError(code: "bad_response", status: http.statusCode) }
            }
            let failure = try? JSONDecoder().decode(ErrorBody.self, from: data)
            if attempt == 0, http.statusCode == 401, failure?.error == "time_off", let serverNow = failure?.now {
                lock.withLock { offset = serverNow - clock() }
                continue
            }
            throw LoginBillingError(code: failure?.error ?? "internal", status: http.statusCode)
        }
        throw LoginBillingError(code: "time_off", status: 401)
    }
}
