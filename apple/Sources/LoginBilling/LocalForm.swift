import AuthenticationServices
import CryptoKit
import Foundation

// The local form (contract 1.36 section 10; docs/local-form.md): exactly two devices, no server. The wanting device (an iPad or a Mac here) listens on its
// private local addresses and shows a QR; the authenticating iPhone connects directly and sends one AES-128-GCM sealed reply.
// Product duty, not done here: NSLocalNetworkUsageDescription in the app's Info.plist (and, on a sandboxed Mac, the network server and client entitlements).

/// What the product configures for this form.
public struct LocalRules: Sendable {
    public var apple: AppleRules
    /// Nil when no Android phone may answer.
    public var play: PlayRules?
    /// Google client ids and Apple bundle ids a token's audience may be.
    public var audiences: [String]
    /// This product's iOS client id at Google (its reversed form is the redirect); nil when the product does not use Google.
    public var googleClientId: String?
    /// How long a Play reply counts, from the phone's token (31 when none is given).
    public var playDays: Int
    /// 1.43: accounts that count as paid on this device with no purchase, by its own kept sign-in only: lowercase hex SHA-256 of provider + ":" + subject (hashes, never raw subjects); compared in lowercase.
    public var freeAccounts: [String]
    /// 1.49: the product's app id for the QR's join link (https://login-billing.kitepon.dev/join/<appId>); nil takes the keyholes' app id.
    public var appId: String?
    /// 1.58: Apple's web sign-in through the system browser and a loopback return on this Mac, for a Developer ID Mac app that cannot hold the Sign in with Apple entitlement.
    /// nil (the default): "apple" signs in natively (ASAuthorization). The Services ID must be among `audiences`.
    public var appleWeb: AppleWebRules?
    public init(apple: AppleRules, play: PlayRules? = nil, audiences: [String], googleClientId: String? = nil, playDays: Int = 31, freeAccounts: [String] = [], appId: String? = nil, appleWeb: AppleWebRules? = nil) {
        precondition(playDays >= 1, "playDays must be at least 1") // 1.38: product configuration, never attacker input
        precondition(appleWeb.map { audiences.contains($0.servicesId) } ?? true, "appleWeb's Services ID must be among the audiences") // 1.58
        self.apple = apple; self.play = play; self.audiences = audiences; self.googleClientId = googleClientId; self.playDays = playDays; self.freeAccounts = freeAccounts; self.appId = appId; self.appleWeb = appleWeb
    }
}

/// 1.47: the device's keyholes for the local form. With it, a wanting device sends its own key in the hello, and a phone of the same account signs the add statement after the confirm.
/// 1.49: no role here: the hello asks for child, or parent with makeRequest(handOver: true); the server takes an add only from the entry's one parent.
public struct LocalKeyholes: Sendable {
    public let appId: String
    public let keys: DeviceKeys
    /// 1.48: the product's KeyholeClient leave, run when a sign-in of another account replaces the key; nil: the key is deleted with no server call.
    public let leave: (@Sendable () async throws -> Void)?
    /// 1.57: the product's KeyholeClient admit, run by a phone that admits a browser (answerBrowser); nil: admit_missing.
    /// 1.59: it is given the add and the browser's own consent from its QR.
    public let admit: (@Sendable (Add, AdmitConsent) async throws -> Void)?
    /// bad_request when appId is not 1 to 128 UTF-16 code units without a newline, as KeyholeClient.
    public init(appId: String, keys: DeviceKeys, leave: (@Sendable () async throws -> Void)? = nil, admit: (@Sendable (Add, AdmitConsent) async throws -> Void)? = nil) throws {
        try Keyholes.validate(appId: appId)
        self.appId = appId; self.keys = keys; self.leave = leave; self.admit = admit
    }

    /// 1.48: this device's key for the account just signed in to (made, kept or replaced). A key store that fails leaves no key: nothing signs under another account's key, and the hello carries none.
    func switchTo(provider: String, subject: String) async -> String? {
        try? await keys.use(provider: provider, subject: subject, leave: leave ?? {})
    }
}

/// 1.48 11.10: the kept sign-in as the product reads it: the provider and the account's hash (lowercase hex SHA-256 of "provider:subject", as freeAccounts), never the subject.
public struct LocalSignIn: Sendable, Equatable {
    public let provider: String
    public let account: String
}

/// 1.63: what a taken reply came to for this device: `add` (the parent's add for this device's key, as `LocalRequest.add`), `paid` (the counted purchase; nil for a none reply or a refused proof)
/// and `refused` (the store proof's own code when this device's rules refused it, else nil). `joined` is `add != nil`.
public struct LocalOutcome: Sendable, Equatable {
    public let add: Add?
    public let paid: LocalPaid?
    public let refused: String?
    public var joined: Bool { add != nil }
}

/// What an accepted reply says: the product, until when (nil for a one-time purchase) and which store.
public struct LocalPaid: Sendable, Equatable {
    public let productId: String
    public let until: Date?
    public let store: String
}

/// What answer did on the phone.
/// 1.60: `returnLink` answers a join code the LAN did not end in taken: the product shows the link as a button that opens the wanting app and a copy button, and the wanting device gives it to `take`.
/// `cause` (1.61): why the LAN did not end in taken, a code of `LocalWords` (local_network_denied, not_answering, unreachable_same_wifi); show its text beside the button.
public enum LocalAnswer: Sendable, Equatable { case sent, noPurchase, declined, returnLink(String, cause: String?) }

/// 1.61: the texts of the three codes a phone gives when it cannot reach the wanting device (vectors/words.json, word for word); a product shows them as they are.
public enum LocalWords {
    private static let ja = [
        "local_network_denied": "このアプリに、ローカルネットワークを使う許可がありません。設定で、このアプリの「ローカルネットワーク」をオンにしてから、QRを出している端末で新しいQRを出して、もう一度読んでください。",
        "not_answering": "同じネットワークにはつながっていますが、QRを出している端末が応答しません。その端末のセキュリティソフトやファイアウォールが、接続を止めているかもしれません。その端末で、QRを出しているアプリの通信を許可してください（Windowsでは、つないでいるネットワークを「プライベート」にしてください）。そのあと、新しいQRを出して、もう一度読んでください。",
        "unreachable_same_wifi": "QRを出している端末と、同じネットワーク（同じLAN）につながっていません。両方を同じネットワークにつないでから、新しいQRを出して、もう一度読んでください。",
    ]

    /// The Japanese text of `code`; nil for any other code.
    public static func ja(_ code: String) -> String? { ja[code] }
}

/// Everything outside the process, so tests can stand in for the sheets, the store, the clock and the address list.
struct LocalSeams: Sendable {
    var jwks: @Sendable (String) async throws -> Data
    var identity: @Sendable (_ provider: String, _ nonce: String) async throws -> String
    var now: @Sendable () -> Date = { Date() }
    var addresses: @Sendable () -> [String] = { LocalAddress.current() }
    var allow: @Sendable (String) -> Bool = { LocalAddress.isPrivate($0) }
    /// 1.61: the networks this phone is on (an interface address and its prefix length), to tell not_answering from unreachable_same_wifi.
    var networks: @Sendable () -> [LocalAddress.Network] = { LocalAddress.networks() }
    /// Connects to one address of a QR; tests stand in for the platform refusing the connect.
    var connect: @Sendable (_ address: String, _ port: UInt16, _ timeout: TimeInterval) async throws -> LocalChannel = { try await LocalChannel.connect($0, port: $1, timeout: $2) }
    var purchases: @Sendable () async -> [OwnPurchase] = { await LocalStore.ownPurchases() }
    var ids: @Sendable () -> (id: Data, key: Data) = { (randomBytes(16), randomBytes(16)) }
    var lifetime: TimeInterval = 600
    var connectTimeout: TimeInterval = 4
    /// How long the listener waits for a connection's open frame (1.36 step 3b).
    var openWait: TimeInterval = 5
    /// How long the phone waits for the hello, and for the wanting device's "taken" after its reply.
    var helloWait: TimeInterval = 10
    var takenWait: TimeInterval = 20
    /// 1.60: how long the phone waits for the hello, and then for "taken", when it answers a join code (the LAN is only tried first there).
    var codeWait: TimeInterval = 5
    /// 1.58: opens Apple's address for the web sign-in (a Mac's system browser; any other platform: not_supported). Tests stand in for the person's browser.
    var openBrowser: @Sendable (URL) async throws -> Void = { try await AppleWeb.openSystemBrowser($0) }
    /// 1.58: how long the web sign-in waits for Apple's return.
    var returnTimeout: TimeInterval = AppleWeb.returnSeconds

    static func live(rules: LocalRules, anchor: @escaping @MainActor () -> ASPresentationAnchor) -> LocalSeams {
        let keys = JWKSCache()
        return LocalSeams(jwks: { try await keys.keys($0) }, identity: { provider, nonce in
            if provider == "apple" { return try await AppleSignIn.authorize(anchor: anchor, nonce: nonce) }
            guard let client = rules.googleClientId else { throw LoginBillingError(code: "provider_unsupported") }
            return try await GoogleSignIn.idToken(clientId: client, nonce: nonce, anchor: anchor)
        })
    }
}

func randomBytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }

/// The providers' published keys over https, kept 10 minutes (a key Apple or Google adds is picked up then).
actor JWKSCache {
    private var cache: [String: (data: Data, at: Date)] = [:]
    private let session: URLSession
    init(session: URLSession = .shared) { self.session = session }
    func keys(_ provider: String) async throws -> Data {
        if let hit = cache[provider], Date().timeIntervalSince(hit.at) < 600 { return hit.data }
        let url = URL(string: provider == "apple" ? "https://appleid.apple.com/auth/keys" : "https://www.googleapis.com/oauth2/v3/certs")!
        // 1.38: no redirect and at most 256 KiB, as the other parts read the keys.
        guard let (bytes, response) = try? await session.bytes(from: url, delegate: NoRedirect()), (response as? HTTPURLResponse)?.statusCode == 200 else { throw LoginBillingError(code: "network") }
        var data = Data()
        do { for try await byte in bytes { data.append(byte); if data.count > 256 * 1024 { throw LoginBillingError(code: "network") } } } catch { throw LoginBillingError(code: "network") }
        cache[provider] = (data, Date())
        return data
    }
}

/// The wanting device's open requests: a reply is taken against one of these, once.
final class RequestBook: @unchecked Sendable {
    /// k and r: the key and role this request's hello carried (nil: none).
    struct Open { let provider: String; let subject: String; let server: LocalServer; let request: LocalRequest; var k: String? = nil; var r: KeyholeRole? = nil }
    private let lock = NSLock()
    private var open: [String: Open] = [:]
    /// SEC-152: the requests whose reply is being checked (taken out of `open` when it arrived): a sign-out or an account change ends them too.
    private var flying: [String: Open] = [:]
    func add(_ id: String, _ o: Open) { lock.withLock { open[id] = o } }
    func remove(_ id: String) { lock.withLock { open[id] = nil } }
    func get(_ id: String) -> Open? { lock.withLock { open[id] } }
    func take(_ id: String) -> Open? { lock.withLock { guard let o = open.removeValue(forKey: id) else { return nil }; flying[id] = o; return o } }
    func done(_ id: String) { lock.withLock { flying[id] = nil } }
    /// Forgets every open request and hands back their listeners to finish (1.38, L3), those with a reply being checked included (SEC-152).
    func dropAll() -> [LocalServer] { lock.withLock { defer { open = [:] }; return open.values.map(\.server) + flying.values.map(\.server) } }
}

/// One request on the wanting device: show qr, then await the phone's reply.
public final class LocalRequest: @unchecked Sendable {
    public let qr: String
    public let expiresAt: Date
    /// 1.60: the join code (docs/local-form.md): the join link to the parent app that carries the QR's fields and the hello; show it as text beside the QR with a copy button (a phone also an "open" button).
    /// For keyed requests call boundCode(). This property is nil for a keyed request or when there is no app id.
    public let code: String?
    private let buildCode: @Sendable (String) -> String?
    private let id: String
    private let key: Data
    private let server: LocalServer
    private let form: LocalForm
    private let lock = NSLock()
    private var kept: Add?
    private var refusedCode: String?

    /// 1.47: the parent phone's add statement for this device's key, set once awaitPaid has taken a reply (also a none reply); nil when the reply had none or it did not check. The product's KeyholeClient sends it.
    public var add: Add? { lock.withLock { kept } }

    init(qr: String, expiresAt: Date, code: String?, id: String, key: Data, server: LocalServer, form: LocalForm, buildCode: @escaping @Sendable (String) -> String?) {
        self.qr = qr; self.expiresAt = expiresAt; self.code = code; self.buildCode = buildCode; self.id = id; self.key = key; self.server = server; self.form = form
    }

    /// The accepted reply's period; nil when the phone holds no purchase. Throws what accept throws, request_expired after the lifetime and request_gone once closed.
    /// 1.52 (11.12, one sign-in on the first-use path): keeps this request's own checked sign-in (provider and subject) as signInLocal keeps one, with no sheet
    /// (the key was switched when the request was made), then ends the request. Call it when the person chooses "start here", then start. request_gone once the request is no longer open.
    public func keepSignIn() async throws { try await form.keepRequestSignIn(id: id) }

    /// Produces a join code with a fresh identity proof bound to this request's device key and role.
    public func boundCode() async throws -> String { try await form.boundCode(id: id, build: buildCode) }

    func keep(add: Add?) { lock.withLock { kept = add } }
    func keep(refused: String?) { lock.withLock { refusedCode = refused } }

    /// 1.63: the outcome of a reply that was taken: nil paid with the stored refusal when `error` is the proof's refusal; nil when it is anything else (no outcome: the error is thrown).
    func outcome(paid: LocalPaid?, error: Error? = nil) -> LocalOutcome? {
        lock.withLock {
            guard let error else { return LocalOutcome(add: kept, paid: paid, refused: nil) }
            guard let code = refusedCode, (error as? LoginBillingError)?.code == code else { return nil }
            return LocalOutcome(add: kept, paid: nil, refused: code)
        }
    }

    /// 1.63: what the reply came to once it was taken (over the LAN, or by `take`): joined or not, the add, the purchase and the proof's refusal. Throws only when no reply was taken
    /// (request_gone, request_expired, request_invalid, proof_invalid, other_account and every refusal before the reply), as awaitPaid does.
    public func awaitOutcome() async throws -> LocalOutcome {
        switch try await server.firstDelivery() {
        case .returned(let result): return try result.get() // 1.60: a reply that came in a return link was checked by take; this answers the same
        case .connection(let reply, let channel): return try await acceptConnection(reply, channel)
        }
    }

    /// The accepted reply's purchase; nil for a none reply. Throws the proof's own code when this device refused it (awaitOutcome answers that as `refused`).
    public func awaitPaid() async throws -> LocalPaid? {
        let o = try await awaitOutcome()
        if let code = o.refused { throw LoginBillingError(code: code) }
        return o.paid
    }

    private func acceptConnection(_ reply: LocalReply, _ channel: LocalChannel) async throws -> LocalOutcome {
        defer { channel.cancel() }
        let paid: LocalPaid?
        do { paid = try await form.acceptChecked(reply, onAdd: { add in self.keep(add: add) }, onRefused: { code in self.keep(refused: code) }) }
        catch {
            // 1.57: the add was taken and the proof refused: the reply was used and this device is admitted, so the phone is told too.
            if add != nil { try? await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalTaken()), key: key, id: id, direction: "taken")) }
            if let refused = outcome(paid: nil, error: error) { return refused } // 1.63: a refused proof is an outcome; any other error is thrown
            throw error
        }
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalTaken()), key: key, id: id, direction: "taken"))
        return outcome(paid: paid)!
    }

    public func close() { server.finish(LoginBillingError(code: "request_gone")) }
}

/// The local form's public face (docs/local-form.md "Public API"). Errors are LoginBillingError: a code only, never a token, key, proof or subject.
public actor LocalForm {
    private struct Signin: Codable { let provider: String; let subject: String }
    /// The accepted reply as kept; since is the phone's token time (Play's period counts from it).
    private struct Kept: Codable { var s: String; var jws: String?; var data: String?; var sig: String?; var since: Double? }
    private static let signinAccount = "local.signin", paidAccount = "local.paid"

    private let rules: LocalRules
    private let store: PassStore
    private let seams: LocalSeams
    private let keyholes: LocalKeyholes?
    /// The app's own log: one line when a private address is left out of the QR (more than four), with no address value (0.22.1, contract 1.50).
    private let log: (@Sendable (String) -> Void)?
    private let book = RequestBook()
    /// Counts the sign-outs and account changes: an accept that started under an earlier count writes nothing (1.38, L3).
    private var epoch = 0

    init(rules: LocalRules, store: PassStore, seams: LocalSeams, keyholes: LocalKeyholes? = nil, log: (@Sendable (String) -> Void)? = nil) { self.rules = rules; self.store = store; self.seams = seams; self.keyholes = keyholes; self.log = log }

    /// anchor: where the sign-in sheets show. The Keychain service is its own, apart from the hosted form's. keyholes (1.47): nil keeps the form as it was.
    public init(rules: LocalRules, anchor: @escaping @MainActor () -> ASPresentationAnchor, store: PassStore = KeychainPassStore(service: "dev.kitepon.loginbilling.local"), keyholes: LocalKeyholes? = nil, log: (@Sendable (String) -> Void)? = nil) {
        self.init(rules: rules, store: store, seams: .live(rules: rules, anchor: anchor), keyholes: keyholes, log: log)
    }

    // MARK: sign in

    /// "apple" natively (Sign in with Apple) or "google" (the system browser); keeps provider and subject on this device.
    public func signInLocal(_ provider: String) async throws {
        _ = try await signIn(provider, nonce: localNonce(prefix: "lbl2", id: Binding.b64u(seams.ids().id)))
    }

    /// Recover the same entry with the registered key and a fresh, read-only check of its bound account.
    public func recoverParent(_ provider: String, using client: KeyholeClient) async throws -> KeyholeEntry {
        guard let keys = keyholes?.keys, let pub = try keys.publicKey() else { throw LoginBillingError(code: "no_key") }
        let started = epoch // SEC-293: a sign-out or another account meanwhile ends this recovery
        let before = try await client.recovery(key: pub)
        // 1.71: already parent and this key's account is the kept sign-in: as before, no sheet.
        if before.role == .parent, let s = try keptSignin(), let kept = try keys.privateKey(provider: s.provider, subject: s.subject), Keyholes.publicKey(of: kept) == pub { return before.result }
        let nonce = localNonce(prefix: "lbk1-recover", id: Keyholes.newNonce())
        let own = try await identify(provider, nonce: nonce)
        guard let key = try keys.privateKey(provider: provider, subject: own.subject),
              Keyholes.publicKey(of: key) == pub else { throw LoginBillingError(code: "other_account") }
        guard epoch == started else { throw LoginBillingError(code: "request_gone") }
        // 1.71: the checked sign-in is kept (also when the server already shows parent: a device promoted before this repair).
        let entry = before.role == .parent ? before.result : try await client.recover(before, key: pub, provider: provider, subject: own.subject)
        guard epoch == started else { throw LoginBillingError(code: "request_gone") }
        try keep(provider, own.subject)
        return entry
    }

    /// Answer a pasted replacement code with a sealed key-only return link after confirmation.
    public func answerReplacementCode(_ text: String, confirm: @Sendable (KeyholeRole) async -> Bool) async throws -> String? {
        let code = try LocalCode.parse(text, allow: seams.allow)
        guard let w = code.wantingAppId, let target = code.deviceKey, let role = code.role.flatMap(KeyholeRole.init(rawValue:)),
              let provider = Self.provider(of: code.token) else { throw LoginBillingError(code: "request_invalid") }
        let sub = try await verify(code.token, provider: provider, nonce: code.identityNonce).sub
        guard let kh = keyholes, let kept = try kh.keys.privateKey(provider: provider, subject: sub) else { throw LoginBillingError(code: "other_account") }
        let pub = Keyholes.publicKey(of: kept)
        guard await confirm(role) else { return nil }
        guard let raw = Binding.fromCanonicalB64u(pub) else { throw LoginBillingError(code: "no_key") }
        let own = try await identify(provider, nonce: Keyholes.addNonce(id: code.qr.id, signer: raw))
        guard own.subject == sub, let key = try kh.keys.privateKey(provider: provider, subject: sub),
              Keyholes.publicKey(of: key) == pub else { throw LoginBillingError(code: "other_account") }
        var reply = LocalReply(id: code.qr.id, s: "none")
        reply.pt = own.token
        reply.add = try Keyholes.signAdd(appId: kh.appId, key: target, role: role, issued: Int64(seams.now().timeIntervalSince1970 * 1000), signer: key)
        return try LocalReturn.link(wantingAppId: w, id: code.qr.id, key: code.qr.key, reply: JSONEncoder().encode(reply))
    }

    /// 1.48: the sign-in's account decides the key, not the product.
    private func switchKey(_ provider: String, _ subject: String) async -> String? { await keyholes?.switchTo(provider: provider, subject: subject) }

    /// The sheet and the check of its token; writes nothing.
    /// 1.58: with appleWeb, "apple" signs in through the system browser and a loopback return (the audience is the Services ID alone); else the seam's sheet.
    private func identify(_ provider: String, nonce: String) async throws -> (token: String, subject: String) {
        guard provider == "apple" || provider == "google" else { throw LoginBillingError(code: "provider_unsupported") }
        guard provider == "apple", let web = rules.appleWeb else {
            let token = try await seams.identity(provider, nonce)
            return (token, try await verify(token, provider: provider, nonce: nonce).sub)
        }
        let token = try await AppleWeb.token(web, nonce: nonce, openBrowser: seams.openBrowser, timeout: seams.returnTimeout, now: seams.now, log: log)
        return (token, try await verify(token, provider: provider, nonce: nonce, audiences: [web.servicesId]).sub)
    }

    private func signIn(_ provider: String, nonce: String) async throws -> (token: String, subject: String) {
        let own = try await identify(provider, nonce: nonce)
        _ = await switchKey(provider, own.subject)
        try keep(provider, own.subject)
        return own
    }

    /// Keeps this sign-in. From the kept one's read to the write nothing awaits, so signIn, signOutLocal and accept's write never interleave (1.38, L3).
    /// Another account's sign-in drops the old paid record first (a failed delete leaves the old sign-in) and every open request (1.38).
    /// 1.52: the open request's own sign-in kept through signInLocal's keep (same account: the paid record stays; another: it replaces it), then the request ends.
    func keepRequestSignIn(id: String) throws {
        guard let open = book.take(id) else { throw LoginBillingError(code: "request_gone") }
        try keep(open.provider, open.subject)
        open.server.finish(LoginBillingError(code: "request_gone"))
    }

    private func keep(_ provider: String, _ subject: String, except: LocalServer? = nil) throws {
        let had = try keptSignin()
        let changed = had?.provider != provider || had?.subject != subject
        if changed { try store.delete(Self.paidAccount) }
        try store.write(Self.signinAccount, JSONEncoder().encode(Signin(provider: provider, subject: subject)))
        if changed { dropRequests(except: except) }
    }

    /// nil when none is kept or it does not decode; a store that cannot be read throws, so it is never taken for signed out.
    private func keptSignin() throws -> Signin? {
        try store.read(Self.signinAccount).flatMap { try? JSONDecoder().decode(Signin.self, from: $0) }
    }

    private func verify(_ token: String, provider: String, nonce: String, audiences: [String]? = nil) async throws -> (sub: String, iat: Date) {
        try verifyIdentityToken(token, provider: provider, jwks: try await seams.jwks(provider), audiences: audiences ?? rules.audiences, expectedNonce: nonce, now: seams.now())
    }

    /// Provider and subject kept on this device, nil when signed out.
    var signedIn: (provider: String, subject: String)? { get throws { try keptSignin().map { ($0.provider, $0.subject) } } }

    /// Ends every open request and discards any reply still being checked (1.38, L3).
    /// [except]: the request whose reply is being settled (it holds its own lock: finishing it here would deadlock, and it ends by its own taken).
    private func dropRequests(except: LocalServer? = nil) {
        epoch += 1
        book.dropAll().filter { $0 !== except }.forEach { $0.finish(LoginBillingError(code: "request_gone")) }
    }

    public func signOutLocal() throws {
        dropRequests()
        do { try store.delete(Self.signinAccount) } catch { try? store.delete(Self.paidAccount); throw error }
        try store.delete(Self.paidAccount)
    }

    // MARK: wanting device

    /// A new request: signs in (the sheet), listens on this device's private addresses, and returns the QR to show. No private address: unreachable_same_wifi at once.
    /// 1.60: `code` is the join link for `parentAppId` (the app that will answer; else this app's own id) with the QR's fields and the hello, and names this app's id for the return link.
    /// 1.62: `wantingAppId` is the app id the return link opens (the code's w; else this app's own id); one that does not fit an app id is bad_request, before any sheet. The QR stays this app's.
    public func makeRequest(provider: String, handOver: Bool = false, parentAppId: String? = nil, wantingAppId: String? = nil) async throws -> LocalRequest {
        guard provider == "apple" || provider == "google" else { throw LoginBillingError(code: "provider_unsupported") }
        if let wantingAppId, !LocalQR.appIdFits(Substring(wantingAppId)) { throw LoginBillingError(code: "bad_request") }
        let all = seams.addresses()
        guard !all.isEmpty else { throw LoginBillingError(code: "unreachable_same_wifi") }
        if all.count > 4 { log?("login-billing local: \(all.count - 4) private addresses left out of the QR (at most 4)") } // 1.50: never silently; a count, no address value
        let addresses = Array(all.prefix(4))
        let (idBytes, key) = seams.ids()
        let id = Binding.b64u(idBytes)
        // 1.37: this request's token is made and checked, nothing is kept: the kept sign-in changes at accept.
        let started = epoch
        let own = try await identify(provider, nonce: localNonce(prefix: "lbl2", id: id))
        // 1.48: this request's account decides the key (the switch, leave included); the hello carries the key it answers, and a device with no key sends none.
        guard epoch == started else { throw LoginBillingError(code: "request_gone") } // before the key is switched
        let ownKey = await switchKey(provider, own.subject)
        let ownRole: KeyholeRole? = ownKey == nil ? nil : (handOver ? .parent : .child) // 1.49: child, or parent on the person's choice to hand the role over
        let server = LocalServer(id: id, key: key, hello: LocalHello(t: own.token, k: ownKey, r: ownRole?.rawValue), openWait: seams.openWait)
        server.onClose = { [book] in book.remove(id) }
        let (port, bound) = try await server.start(addresses: addresses, lifetime: seams.lifetime)
        // Signed out, or the account changed, while the sheet and the listener ran: no request (1.38, L3).
        guard epoch == started else { server.finish(LoginBillingError(code: "request_gone"), notify: false); throw LoginBillingError(code: "request_gone") }
        // 1.48 K2: h covers token | k | r when the hello has a key
        let hash = Keyholes.helloHash(t: own.token, k: ownKey, r: ownRole?.rawValue)!
        // 1.49: the join link of the product's app id (rules, else the keyholes' one), the lbq4 text in its fragment
        let ownAppId = rules.appId ?? keyholes?.appId
        let shown = Array(bound.prefix(4))
        let qr = LocalQR.link(appId: ownAppId, LocalQR(id: id, key: key, addresses: shown, port: port, hash: hash).encoded())
        let buildCode: @Sendable (String) -> String? = { token in
            LocalCode.make(parentAppId: parentAppId ?? ownAppId, id: id, key: key, addresses: shown, port: port, token: token, deviceKey: ownKey, role: ownRole?.rawValue, wantingAppId: wantingAppId ?? ownAppId)
        }
        let request = LocalRequest(qr: qr, expiresAt: seams.now().addingTimeInterval(seams.lifetime), code: ownKey == nil ? buildCode(own.token) : nil, id: id, key: key, server: server, form: self, buildCode: buildCode)
        book.add(id, .init(provider: provider, subject: own.subject, server: server, request: request, k: ownKey, r: ownRole))
        return request
    }

    func boundCode(id: String, build: @Sendable (String) -> String?) async throws -> String {
        guard let open = book.get(id), open.request.expiresAt > seams.now() else { throw LoginBillingError(code: "request_gone") }
        if let plain = open.request.code { return plain }
        guard let pub = open.k, let role = open.r, build("") != nil else { throw LoginBillingError(code: "bad_request") }
        let nonce = LocalCode.identityNonce(id: id, deviceKey: pub, role: role.rawValue)
        let identity = try await identify(open.provider, nonce: nonce)
        guard book.get(id)?.request === open.request, open.request.expiresAt > seams.now() else { throw LoginBillingError(code: "request_gone") }
        guard identity.subject == open.subject,
              let key = try keyholes?.keys.privateKey(provider: open.provider, subject: open.subject),
              Keyholes.publicKey(of: key) == pub else { throw LoginBillingError(code: "other_account") }
        guard let code = build(identity.token) else { throw LoginBillingError(code: "bad_request") }
        return code
    }

    /// 1.60: the wanting device takes the phone's reply from a return link (`text`: the join link with lbr1:, opened in this app or pasted): qr_invalid, request_gone (no open request of that id, closed, past its lifetime, or the app
    /// was ended meanwhile: the request lives in memory), sealed_invalid, then the same single claim as a reply over the LAN (request_invalid, request_gone) and every check of accept. The request then ends as if taken.
    /// Answers what `LocalRequest.awaitOutcome` answers (it answers the same when it waits); 1.63: a refused store proof is the outcome's `refused`, not a throw. Every other refusal is thrown as before.
    public func take(_ text: String) async throws -> LocalOutcome {
        let ret = try LocalReturn.parse(text)
        guard let open = book.get(ret.id) else { throw LoginBillingError(code: "request_gone") }
        let reply = try open.server.claimReturn(ret.sealed)
        let result: Result<LocalOutcome, Error>
        do {
            let paid = try await acceptChecked(reply, onAdd: { add in open.request.keep(add: add) }, onRefused: { code in open.request.keep(refused: code) })
            result = .success(open.request.outcome(paid: paid)!)
        } catch { result = open.request.outcome(paid: nil, error: error).map { .success($0) } ?? .failure(error) }
        open.server.answerReturn(result)
        return try result.get()
    }

    /// Checks a reply against its open request, once. nil: the phone holds no purchase.
    public func accept(_ reply: LocalReply) async throws -> LocalPaid? { try await acceptChecked(reply, onAdd: { _ in }) }

    /// accept, and the reply's add when it counts, handed to `onAdd` (1.48 K1: behind a pt made with the add's nonce; nil otherwise, never an error). 1.56: the add comes as soon as the pt has verified, before the proof is judged, so a refused proof still leaves it; a reply whose pt fails exposes none.
    func acceptChecked(_ reply: LocalReply, onAdd: @Sendable (Add?) -> Void, onRefused: @Sendable (String?) -> Void = { _ in }) async throws -> LocalPaid? {
        guard let open = book.take(reply.id) else { throw LoginBillingError(code: "request_gone") }
        defer { book.done(reply.id) }
        var started = epoch
        do {
            // 1.48: a Play proof answers only a Google request
            if reply.s == "google", open.provider != "google" { throw LoginBillingError(code: "request_invalid") }
            if reply.s == "none" {
                let add = await noneAdd(reply, open)
                // SEC-152: the add is kept only while the request stands: no sign-out or account change since the reply came, not closed, inside its lifetime (one step with the check)
                guard epoch == started else { throw LoginBillingError(code: "request_gone") }
                // 1.71: a none reply whose add counts joins this device: its own sign-in is kept in the same step.
                try open.server.settle { onAdd(add); if add != nil { try keep(open.provider, open.subject, except: open.server) } }
                return nil
            }
            guard let pt = reply.pt else { throw LoginBillingError(code: "proof_invalid") }
            let token = try await verify(pt, provider: open.provider, nonce: Self.ptNonce(reply))
            guard token.sub == open.subject else { throw LoginBillingError(code: "other_account") }
            guard epoch == started else { throw LoginBillingError(code: "request_gone") }
            let taken = checkedAdd(reply.add, open)
            try open.server.settle { onAdd(taken); if taken != nil { try keep(open.provider, open.subject, except: open.server); started = epoch } } // 1.71: joined keeps its sign-in, also when the proof is refused below. 1.56: taken as soon as the pt has verified, before the proof is judged; SEC-152: only while the request stands
            let kept = Kept(s: reply.s, jws: reply.jws, data: reply.data, sig: reply.sig, since: token.iat.timeIntervalSince1970)
            let paid: LocalPaid
            do { paid = try evaluate(kept, now: seams.now()) } catch { if let e = error as? LoginBillingError { try open.server.settle { onRefused(e.code) } }; throw error } // 1.63: the store proof's refusal
            // 1.38, L3: a sign-out or an account change while this reply was checked discards it; nothing awaits from here to the writes.
            // The kept sign-in may be another account's: this request's token replaces it (1.37), the other open requests end.
            guard epoch == started else { throw LoginBillingError(code: "request_gone") }
            // 1.44 F2: the request must still be open at the write: its 10 minutes, a close() or a drop that came while this was checked leave nothing written.
            let record = try JSONEncoder().encode(kept)
            try open.server.settle {
                try keep(open.provider, open.subject, except: open.server)
                try store.write(Self.paidAccount, record)
            }
            return paid
        } catch let e as LoginBillingError where e.code == "request_gone" || e.code == "request_expired" {
            // SEC-152: a reply that met the end of its request (sign-out, another account, close, expiry) leaves nothing behind: no add, no refusal, no taken
            onAdd(nil); onRefused(nil)
            throw e
        }
    }

    /// 1.48 K1: the nonce of the reply's pt: the add's when the add's signer is a canonical 65-byte point, else the plain one.
    private static func ptNonce(_ reply: LocalReply) -> String {
        guard let signer = reply.add?.signer, let point = Binding.fromCanonicalB64u(signer), point.count == 65 else { return localNonce(prefix: "lbp2", id: reply.id) }
        return Keyholes.addNonce(id: reply.id, signer: point)
    }

    /// 1.48 K1: a none reply's add counts only behind a pt of the request's own provider, with the add's nonce, for this device's own subject. Any failure is nil, never an error.
    private func noneAdd(_ reply: LocalReply, _ open: RequestBook.Open) async -> Add? {
        guard open.k != nil, reply.add != nil, let pt = reply.pt,
              let token = try? await verify(pt, provider: open.provider, nonce: Self.ptNonce(reply)), token.sub == open.subject else { return nil }
        return checkedAdd(reply.add, open)
    }

    /// 1.47: a reply's add counts only when it names the key and role this request's hello carried and its signature verifies for the app id; anything else is nil (never an error).
    func checkedAdd(_ add: Add?, _ open: RequestBook.Open) -> Add? {
        guard let add, let keyholes, let k = open.k, let r = open.r, add.key == k, add.role == r,
              Keyholes.verifyAdd(appId: keyholes.appId, add) else { return nil }
        return add
    }

    /// 1.48 11.10: whether this device is signed in, with which provider, and the account's hash; nil when no sign-in is kept.
    public func keptSignIn() throws -> LocalSignIn? {
        guard let s = try keptSignin(), !s.provider.isEmpty, !s.subject.isEmpty else { return nil }
        return LocalSignIn(provider: s.provider, account: DeviceKeys.accountHash(provider: s.provider, subject: s.subject))
    }

    /// The kept reply checked again against now; nil when none is kept, no sign-in is kept (1.40), or its period has ended.
    public func paidUntil() -> LocalPaid? {
        // 1.40: a paid record never pays without its sign-in (1.31: a sign-out whose paid-record delete failed still leaves the device unpaid).
        guard let own = try? keptSignin() else { return nil }
        if isFree(own.provider, own.subject) { return Self.free } // 1.43: before any paid record is read
        guard let data = try? store.read(Self.paidAccount), let kept = try? JSONDecoder().decode(Kept.self, from: data) else { return nil }
        return try? evaluate(kept, now: seams.now())
    }

    private static let free = LocalPaid(productId: "", until: nil, store: "free")

    private func isFree(_ provider: String, _ subject: String) -> Bool {
        let hash = SHA256.hash(data: Data("\(provider):\(subject)".utf8)).map { String(format: "%02x", $0) }.joined()
        return rules.freeAccounts.contains { $0.lowercased() == hash }
    }

    private func evaluate(_ k: Kept, now: Date) throws -> LocalPaid {
        switch k.s {
        case "apple":
            let p = try verifyAppleTransaction(k.jws ?? "", rules: rules.apple, now: now)
            return LocalPaid(productId: p.productId, until: p.until, store: "apple")
        case "google":
            guard let play = rules.play, let since = k.since else { throw LoginBillingError(code: "proof_invalid") }
            let p = try verifyPlayPurchase(data: k.data ?? "", signature: k.sig ?? "", rules: play)
            let until = Date(timeIntervalSince1970: since).addingTimeInterval(Double(rules.playDays) * 86_400)
            if until <= now { throw LoginBillingError(code: "ended") }
            return LocalPaid(productId: p.productId, until: until, store: "google")
        default: throw LoginBillingError(code: "proof_invalid")
        }
    }

    // MARK: authenticating phone

    /// Reads the QR, connects, checks the wanting device's token against this phone's own sign-in, asks `confirm`, then sends this phone's store proof and a fresh token.
    /// The phone must already be signed in (`signInLocal`): a phone that is not throws signin_required, and this call opens no sign-in sheet (1.44 F7); the product signs in first.
    /// The store and a fresh token's sheet show here; confirm is the product's screen.
    public func answer(qr: String, confirm: @Sendable () async -> Bool) async throws -> LocalAnswer {
        try await answer(qr: qr, confirm: { @Sendable (_: KeyholeRole?) async -> Bool in await confirm() })
    }

    /// 1.54: `answer` whose confirm is told the role the wanting device asks for as its hello says it: `.parent` (a hand-over of the parent role) or `.child` (a child's add);
    /// nil when the hello carried none. The product's confirm screen can then tell a hand-over from an ordinary add. Nothing else differs.
    public func answer(qr: String, confirm: @Sendable (KeyholeRole?) async -> Bool) async throws -> LocalAnswer {
        if BrowserQR.accepts(qr) { return try await answerBrowser(qr: qr, confirm: { await confirm(.child) }) } // 1.57: a browser's QR; its role is always child
        if let code = try? LocalCode.parse(qr, allow: seams.allow) { return try await answerCode(code, confirm: confirm) } // 1.60: a join code
        let q = try LocalQR.parse(qr, allow: seams.allow)
        let channel = try await connect(q)
        defer { channel.cancel() }

        // The first frame says the phone holds the key; the listener answers nothing before it.
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalOpen()), key: q.key, id: q.id, direction: "open"))
        let waiting = channel.deadline(seams.helloWait)
        let plain = try LocalSeal.open(body: try await channel.readFrame(), key: q.key, id: q.id, direction: "hello")
        waiting.cancel()
        guard let hello = try? JSONDecoder().decode(LocalHello.self, from: plain), hello.v == 1 else { throw LoginBillingError(code: "sealed_invalid") }

        // 1.46: every wanting device signs in by itself, so a hello without its token (or a QR without its hash) is no request of this form.
        guard let t = hello.t, let qrHash = q.hash else { throw LoginBillingError(code: "request_invalid") }
        // 1.48 K2: h covers token | k | r; checked over the hello as received, whether or not this phone will sign, and a hello with only one of k and r is no request.
        guard Keyholes.helloHash(t: t, k: hello.k, r: hello.r) == qrHash else { throw LoginBillingError(code: "request_invalid") }
        guard let reply = try await prepareReply(id: q.id, t: t, k: hello.k, r: hello.r, confirm: confirm) else { return .declined }
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))

        let late = channel.deadline(seams.takenWait)
        defer { late.cancel() }
        guard let plain = try? LocalSeal.open(body: try await channel.readFrame(), key: q.key, id: q.id, direction: "taken"),
              (try? JSONDecoder().decode(LocalTaken.self, from: plain))?.taken == true else { throw LoginBillingError(code: "device_refused") }
        return reply.s == "none" ? .noPurchase : .sent
    }

    /// The steps an answer to a QR and an answer to a code share, from the wanting device's token `t` and its key `k` and role `r` (the hello's, already checked together; the QR's hash for a QR, the code's own fields for a code):
    /// the token against this phone's own sign-in, `confirm`, the sign-in again, then the reply. nil: the person declined, nothing is sent.
    private func prepareReply(id: String, t: String, k: String?, r: String?, tokenNonce: String? = nil, confirm: @Sendable (KeyholeRole?) async -> Bool) async throws -> LocalReply? {
        guard let provider = Self.provider(of: t) else { throw LoginBillingError(code: "request_invalid") }
        let sub = try await verify(t, provider: provider, nonce: tokenNonce ?? localNonce(prefix: "lbl2", id: id)).sub
        // 1.44 F7: no sign-in is signin_required (no sheet opens here); another provider's or subject's is other_account.
        guard let me = try signedIn else { throw LoginBillingError(code: "signin_required") }
        guard me.provider == provider, me.subject == sub else { throw LoginBillingError(code: "other_account") }
        // 1.47/1.48: a parent phone whose kept key belongs to its own sign-in's account signs the wanting device's key after the confirm; a hello whose k is no point (or has no known role) is no request.
        // Any other phone (no keyholes, a child, no key of this account) ignores k and r beyond the hash.
        var signer: (keyholes: LocalKeyholes, key: String, role: KeyholeRole)?
        if let kh = keyholes, try kh.keys.privateKey(provider: provider, subject: sub) != nil, let k { // 1.49: any phone of this account signs; the server takes it only from the parent
            guard let point = Binding.fromCanonicalB64u(k), point.count == 65, (try? P256.Signing.PublicKey(x963Representation: point)) != nil,
                  let role = r.flatMap(KeyholeRole.init(rawValue:)) else { throw LoginBillingError(code: "request_invalid") }
            signer = (kh, k, role)
        }

        guard await confirm(r.flatMap(KeyholeRole.init(rawValue:))) else { return nil }

        // 1.48: the sign-in is read again after the confirm: signed out meanwhile, or another account, sends nothing.
        guard let still = try signedIn else { throw LoginBillingError(code: "signin_required") }
        guard still.provider == provider, still.subject == sub else { throw LoginBillingError(code: "other_account") }

        let now = seams.now()
        let own = await seams.purchases().first { (try? verifyAppleTransaction($0.jws, rules: rules.apple, now: now)) != nil }
        var reply = LocalReply(id: id, s: "none")
        // The signer key is the kept key of this account only; none (a key changed meanwhile) signs nothing.
        if let signer, let key = try signer.keyholes.keys.privateKey(provider: provider, subject: sub) {
            reply.add = try? Keyholes.signAdd(appId: signer.keyholes.appId, key: signer.key, role: signer.role, issued: Int64(now.timeIntervalSince1970 * 1000), signer: key)
        }
        if let own { reply.s = "apple"; reply.jws = own.jws }
        if own != nil || reply.add != nil {
            // The phone's own fresh token of the hello's provider; the wanting device checks its subject is its own (1.46). 1.48 K1: an add binds it to the signer's key.
            let nonce = reply.add.flatMap { Binding.fromCanonicalB64u($0.signer) }.map { Keyholes.addNonce(id: id, signer: $0) } ?? localNonce(prefix: "lbp2", id: id)
            do { reply.pt = try await seams.identity(provider, nonce) }
            catch where own == nil { reply.add = nil } // a none reply stays a plain none when the sheet gives no token
        }
        return reply
    }

    /// 1.60: the phone's answer to a join code, checked as a QR plus its hello (the code carries the hello): the same checks, confirm, store, pt and add (`prepareReply`), then the LAN first, then the return link.
    /// A refused connection, no answer or a refused local-network permission is no error here: the link goes out with the cause beside it (1.61). `taken` ends it as `answer` does; a wanting device that closed
    /// with no taken is device_refused; with no wanting app in the code the cause is thrown as the code instead. The phone keeps nothing.
    private func answerCode(_ code: LocalCode, confirm: @Sendable (KeyholeRole?) async -> Bool) async throws -> LocalAnswer {
        guard let reply = try await prepareReply(id: code.qr.id, t: code.token, k: code.deviceKey, r: code.role, tokenNonce: code.identityNonce, confirm: confirm) else { return .declined }
        let plain = try JSONEncoder().encode(reply)
        // 1.61 (0.25.1): an address of the code is one of this phone's own: the wanting app is on this phone and suspended: no LAN try, no wait, no cause. With no way back there is nothing to give.
        let own = seams.networks()
        if code.qr.addresses.contains(where: { LocalAddress.isOwn($0, own) }) {
            guard let w = code.wantingAppId else { throw LoginBillingError(code: "qr_invalid") }
            return .returnLink(try LocalReturn.link(wantingAppId: w, id: code.qr.id, key: code.qr.key, reply: plain), cause: nil)
        }
        switch await sendQuick(plain, to: code.qr) {
        case .taken: return reply.s == "none" ? .noPurchase : .sent
        case .refused: throw LoginBillingError(code: "device_refused")
        case .cause(let cause):
            guard let w = code.wantingAppId else { throw LoginBillingError(code: cause) }
            return .returnLink(try LocalReturn.link(wantingAppId: w, id: code.qr.id, key: code.qr.key, reply: plain), cause: cause)
        }
    }

    private enum Quick { case taken, refused, cause(String) }

    /// The cause of a LAN try that connected and then went silent: not_answering, with its counts-only line to the log.
    private func silent(_ q: LocalQR) -> Quick { _ = diagnose("not_answering", q, seams.networks(), denied: false); return .cause("not_answering") }

    /// 1.60: the reply over the LAN when the wanting device answers at once: the first address that connects, its hello (at most `codeWait`), the reply, then `taken` (at most `codeWait`).
    /// taken; refused: the wanting device closed or refused after the reply; else the cause (1.61): why no address connected, or not_answering when it connected and then said nothing, or no taken came in time.
    private func sendQuick(_ reply: Data, to q: LocalQR) async -> Quick {
        let channel: LocalChannel
        switch await connectFirst(q) { case .success(let c): channel = c; case .failure(let e): return .cause(e.code) }
        defer { channel.cancel() }
        guard (try? await channel.send(LocalSeal.seal(JSONEncoder().encode(LocalOpen()), key: q.key, id: q.id, direction: "open"))) != nil,
              let hello = try? await channel.readFrame(within: seams.codeWait), (try? LocalSeal.open(body: hello, key: q.key, id: q.id, direction: "hello")) != nil,
              (try? await channel.send(LocalSeal.seal(reply, key: q.key, id: q.id, direction: "reply"))) != nil else { return silent(q) }
        let frame: Data?
        do { frame = try await channel.readFrame(within: seams.codeWait) } catch { return .refused }
        guard let frame else { return silent(q) }
        return (try? LocalSeal.open(body: frame, key: q.key, id: q.id, direction: "taken")).flatMap { try? JSONDecoder().decode(LocalTaken.self, from: $0) }?.taken == true ? .taken : .refused
    }

    /// 1.57: admits a browser as a child through the product's server. Checks the QR's token as a wanting device's own (provider's keys, issuer, audience, expiry, nonce bound to the browser's key and id)
    /// and that its account is this phone's kept sign-in, asks `confirm`, signs the add for the browser's key with this phone's key of the account, and POSTs it with the keyholes' admit.
    /// The phone keeps nothing. .sent: admitted; .declined: confirm said no, nothing was sent. admit_missing without an admit, no_key without a key of this account.
    public func answerBrowser(qr: String, confirm: @Sendable () async -> Bool) async throws -> LocalAnswer {
        let b = try BrowserQR.parse(qr)
        guard let kh = keyholes, let admit = kh.admit else { throw LoginBillingError(code: "admit_missing") }
        guard b.appId == kh.appId else { throw LoginBillingError(code: "wrong_app") } // 1.59: another app's link is never answered
        let sub = try await verify(b.token, provider: b.provider, nonce: b.nonce).sub
        // 1.44 F7: no sheet opens here; no sign-in is signin_required, another provider's or subject's is other_account.
        guard let me = try signedIn else { throw LoginBillingError(code: "signin_required") }
        guard me.provider == b.provider, me.subject == sub else { throw LoginBillingError(code: "other_account") }
        guard try kh.keys.privateKey(provider: b.provider, subject: sub) != nil else { throw LoginBillingError(code: "no_key") }

        guard await confirm() else { return .declined }

        // As answer: the sign-in and the key are read again after the confirm.
        guard let still = try signedIn else { throw LoginBillingError(code: "signin_required") }
        guard still.provider == b.provider, still.subject == sub else { throw LoginBillingError(code: "other_account") }
        guard let key = try kh.keys.privateKey(provider: b.provider, subject: sub) else { throw LoginBillingError(code: "no_key") }
        try await admit(try Keyholes.signAdd(appId: kh.appId, key: b.key, role: .child, issued: Int64(seams.now().timeIntervalSince1970 * 1000), signer: key), b.consent)
        return .sent
    }

    private func connect(_ q: LocalQR) async throws -> LocalChannel { try await connectFirst(q).get() }

    /// The first address that connects, or why none did (1.61: local_network_denied, not_answering, unreachable_same_wifi).
    private func connectFirst(_ q: LocalQR) async -> Result<LocalChannel, LoginBillingError> {
        var denied = false
        for address in q.addresses {
            do { return .success(try await seams.connect(address, q.port, seams.connectTimeout)) }
            catch { denied = denied || (error as? LoginBillingError)?.code == "local_network_denied" }
        }
        let nets = seams.networks()
        let code = LocalAddress.noConnectionCode(q.addresses, networks: nets, denied: denied)
        return .failure(LoginBillingError(code: code, detail: diagnose(code, q, nets, denied: denied)))
    }

    /// 0.28.2: not_answering and unreachable_same_wifi after a failed LAN try carry the counts-only line as the error's detail and to the app's log (nil for any other code).
    private func diagnose(_ code: String, _ q: LocalQR, _ nets: [LocalAddress.Network], denied: Bool) -> String? {
        guard code == "not_answering" || code == "unreachable_same_wifi" else { return nil }
        let line = LocalAddress.diagnostic(q.addresses, networks: nets, denied: denied)
        log?("login-billing local: \(code): \(line)")
        return line
    }

    /// Which provider made a token, by its issuer; the check proper (signature, issuer, audience) is verifyIdentityToken's.
    private static func provider(of token: String) -> String? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let body = Binding.fromB64u(String(parts[1])), let iss = (try? JSONSerialization.jsonObject(with: body) as? [String: Any])?["iss"] as? String else { return nil }
        if iss == "https://appleid.apple.com" { return "apple" }
        return iss == "https://accounts.google.com" || iss == "accounts.google.com" ? "google" : nil
    }

    // MARK: phone's own store

    /// This phone's own App Store purchases (StoreKit); see LocalStore.
    public func ownPurchases() async -> [OwnPurchase] { await seams.purchases() }
    public func purchaseLocal(_ productId: String) async throws -> LocalPurchaseResult { try await LocalStore.purchaseLocal(productId) }
}
