import AuthenticationServices
import CryptoKit
import Foundation

/// What this device holds: no pass, a pass from its own native sign-in, a pass a phone of the other store approved by QR (1.10),
/// or a pass from a web sign-in (1.20, signed: it never buys; it receives the contract from the person's phone).
public enum PassKind: String, Sendable { case none, store, handoff, signed }

/// Contract 1.31: whether the server was told of a sign-out; the device is signed out either way.
/// delivered: ok or pass_* (the pass was already dead), or no pass was kept. notDelivered: no connection, a timeout or any other answer;
/// the pass dies unused within 14 days, and "stop all others" ends a feared copy.
public enum SignOutResult: Sendable, Equatable { case delivered, notDelivered }

/// What an approval came to (contract 1.20): the device logged in, declined, or nothing to hand over (the other device already has access).
public enum ApproveResult: Sendable, Equatable {
    case approved(LinkedDevice)
    case declined
    case notNeeded
}

/// The public face of the kept pass (contract 1.18; POST check from 1.20). k and passId are the account number and the login id: never log them.
public struct PassCheck: Sendable, Equatable {
    public let k: String
    public let kind: PassKind
    public let passId: String
    public let entitlements: [Entitlement]
}

/// What a phone of the other store needs to log this device in: show qrPayload as a QR, the short code and the check number.
/// A checked handoff (contract 1.17) carries its one-time secret in qrPayload and shortCode: they stay out of every description.
public struct LoginStart: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let qrPayload: String
    public let shortCode: String
    public let checkNumber: String
    public let expiresAt: Date

    public var description: String { "LoginStart(checkNumber: \(checkNumber), expiresAt: \(expiresAt))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["checkNumber": checkNumber, "expiresAt": expiresAt]) }
}

/// The apple part's public face (docs/function-diagram.md). Errors are LoginBillingError: the wire code only.
public actor LoginBillingClient {
    /// The server takes at most 20 receipts per call.
    static let chunkSize = 20

    private let wire: WireClient
    private let store: PassStore
    private let slot: PassSlot
    public private(set) var entitlements: [Entitlement] = []
    public private(set) var credited: [Credited] = []
    /// Transaction ids the server called other_account or invalid: kept unfinished and not sent again in this run.
    private var skipped = Set<String>()
    /// 1.34: transaction ids the server answered attached or ended in this run (finished); an update of one of them sends nothing.
    private var answered = Set<String>()
    /// 1.34: receipts of updates that wait for the next receipt call; one call takes them all.
    private var arrived: [PendingReceipt] = []
    /// Transaction id -> product id of those the server called other_account (contract 1.13).
    private var otherAccount: [String: String] = [:]
    /// Product ids of purchases on this device the server answered other_account; empty when none. Never an error.
    public var otherAccountProducts: [String] { Set(otherAccount.values).sorted() }
    private var listener: Task<Void, Never>?
    /// The open handoff slot of startLogin; the take secret never leaves the actor.
    private var handoff: (slotId: String, takeSecret: String, expiresAt: Date, check: Binding.Check?, signed: Bool)?
    private let webReturn: WebSignInReturn?
    var pollNanoseconds: UInt64 = 2_000_000_000
    /// The monotonic clock of the checked wait (seconds); injectable for tests.
    var monotonicNow: @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    /// Counts this device's sign-ins in memory (contract 1.15: the unit is the sign-in); raised by sign-in, sign-out and handoff take.
    private var signInCount = 0
    /// Receipt calls go one at a time, each after the one before has been applied.
    private(set) var receiptLine: Task<Void, Never>?

    /// Throws bad_base_url unless baseURL is https (http only for localhost, 127.0.0.1, [::1]): the pass goes only to this base.
    /// webReturn (contract 1.20): where the operator sends the browser back after signInWeb; nil when the app does not sign in by the web way.
    public init(baseURL: URL, store: PassStore = KeychainPassStore(), configuration: URLSessionConfiguration = .ephemeral, webReturn: WebSignInReturn? = nil) throws {
        let host = baseURL.host?.lowercased() ?? ""
        let local = ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)
        let scheme = baseURL.scheme?.lowercased()
        guard !host.isEmpty, scheme == "https" || (scheme == "http" && local) else { throw LoginBillingError(code: "bad_base_url") }
        let origin = scheme! + "://" + host + ":" + String(baseURL.port ?? (scheme == "https" ? 443 : 80))
        let kept = OriginStore(store, origin: origin)
        self.store = kept
        self.webReturn = webReturn
        slot = PassSlot(kept)
        wire = WireClient(baseURL: baseURL, passes: slot, configuration: configuration)
        try StoreClaims.claim(store, origin: origin, owner: self)
    }

    deinit { listener?.cancel() }

    /// The current pass (opaque), or nil when signed out.
    public var pass: String? { slot.current() }
    /// K, the account key; nil when signed out.
    public var k: String? { store.readString(Account.k) }
    /// What a purchase carries (appAccountToken); nil when signed out.
    public var purchaseMark: String? { store.readString(Account.purchaseMark) }
    /// Only a sign-in writes K (a web sign-in also writes kind "signed"), so a pass without K is a handoff pass.
    public var passKind: PassKind {
        guard pass != nil else { return .none }
        if store.readString(Account.kind) == "signed" { return .signed }
        return k != nil ? .store : .handoff
    }

    /// Refuses before any request what only a store pass may do (the server would answer not_store_device).
    private func requireStoreDevice() throws {
        if passKind == .handoff || passKind == .signed { throw LoginBillingError(code: "not_store_device") }
    }

    /// Contract 1.20: signs in with Google (the provider this part has no sheet for) in ASWebAuthenticationSession, through webReturn.
    /// The person's cancel is signin_cancelled; no return before the login's end is return_not_received. Nothing can be typed in.
    public func signInWeb(provider: String = "google", anchor: @escaping @MainActor () -> ASPresentationAnchor, stopOthers: Bool = false) async throws {
        guard let chosen = webReturn?.choose() else { throw LoginBillingError(code: "bad_request") }
        try await signInWeb(provider: provider, stopOthers: stopOthers, address: chosen.address) { url in
            try await WebAuthSession.run(url: url, callback: chosen.callback, anchor: anchor)
        }
    }

    func signInWeb(provider: String, stopOthers: Bool, address: String, open: (URL) async throws -> URL) async throws {
        // The secret stays in memory; only its hash goes to the start, the secret itself only to the take.
        let secret = Binding.b64u(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let hash = SHA256.hash(data: Data(secret.utf8)).map { String(format: "%02x", $0) }.joined()
        let started = try await wire.webSignInStart(WebStartBody(provider: provider, return: address, secretHash: hash, stopOthers: stopOthers ? true : nil, heldK: stopOthers ? k : nil))
        guard let url = URL(string: started.providerUrl) else { throw LoginBillingError(code: "bad_response") }
        // The server answer must not make the device open an arbitrary page: https on the provider's own host only (contract 1.22).
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let ownHost = ["google": "accounts.google.com", "apple": "appleid.apple.com"][provider]
        guard let parts, parts.scheme == "https", parts.user == nil, parts.password == nil, parts.port == nil || parts.port == 443,
              let ownHost, parts.host?.lowercased() == ownHost else { throw LoginBillingError(code: "signin_failed") }
        let back = try await open(url)
        // Only this login's return address counts.
        guard back.absoluteString.split(separator: "?", maxSplits: 1).first.map(String.init) == address.split(separator: "?", maxSplits: 1).first.map(String.init) else {
            throw LoginBillingError(code: "signin_failed")
        }
        let items = URLComponents(url: back, resolvingAgainstBaseURL: false)?.queryItems ?? []
        if let e = items.first(where: { $0.name == "error" })?.value {
            let reason = items.first(where: { $0.name == "reason" })?.value
            let known = reason.flatMap { $0.range(of: #"^(provider_denied|internal|exchange_failed:[a-z_]{1,40}|token_invalid:(signature|issuer|audience|expiry|nonce))$"#, options: .regularExpression) != nil ? $0 : nil }
            throw LoginBillingError(code: e == "signin_cancelled" || e == "return_not_received" ? e : "signin_failed", detail: known)
        }
        guard let result = items.first(where: { $0.name == "result" })?.value else { throw LoginBillingError(code: "signin_failed") }
        let previousK = k
        let a = try await wire.webSignInTake(WebTakeBody(loginId: started.loginId, secret: secret, resultCode: result, replaces: slot.current()))
        // SEC-061 order: the kept pass first, then the account (kind signed), then the new pass.
        try slot.delete()
        try store.writeString(Account.k, a.k)
        try store.delete(Account.purchaseMark)
        try store.writeString(Account.kind, "signed")
        if stopOthers || previousK != a.k { try? LinkedDevices(store: store, k: a.k).clear() }
        try slot.set(a.pass)
        signInCount += 1
        skipped = []
        answered = []
        otherAccount = [:]
        entitlements = a.entitlements
        credited = []
    }

    /// Contract 1.20: a one-use code for the user's own server at audience (scheme://host[:port], the address this app connects to).
    /// A handoff pass is refused before any request.
    public func proveStart(audience: String, nonce: String, ticketFor: String? = nil) async throws -> String {
        if passKind == .handoff { throw LoginBillingError(code: "not_store_device") }
        return try await wire.proveStart(ProveBody(audience: audience, nonce: nonce, ticketFor: ticketFor)).code
    }

    /// Contract 1.20 (POST check): the kept pass as the server sees it now; entitlements are kept.
    public func check() async throws -> PassCheck {
        let at = signInCount
        let c = try await wire.check()
        // 1.15: the answer of an earlier sign-in (or of a pass removed meanwhile) changes nothing here.
        guard signInCount == at, slot.current() != nil else { throw LoginBillingError(code: "pass_changed") }
        entitlements = c.entitlements
        return PassCheck(k: c.k, kind: PassKind(rawValue: c.kind) ?? .handoff, passId: c.passId, entitlements: c.entitlements)
    }

    /// Being logged in by a phone of the other store (QR or short code; contract 1.10). One pass per device: refused with signed_in while a pass is kept.
    /// With a payload (at most 1024 bytes, an empty one included; contract 1.17) the handoff is checked end to end: the QR and the typed code
    /// carry a one-time secret the server never sees, and waitForPass returns the approving device's payload.
    /// 1.20: a signed device receives the contract into its own pass; nil when it already has access (nothing to receive).
    public func startLogin(deviceLabel: String, payload: Data? = nil) async throws -> LoginStart? {
        let signed = pass != nil && passKind == .signed
        guard pass == nil || signed else { throw LoginBillingError(code: "signed_in") }
        if signed {
            let current = entitlements.isEmpty ? try await check().entitlements : entitlements
            if !current.isEmpty { return nil }
        }
        guard (payload?.count ?? 0) <= Binding.maxPayload else { throw LoginBillingError(code: "bad_request") }
        let secret = Binding.newSecret()
        let a = try await wire.handoffStart(deviceLabel: deviceLabel, payload: payload.map(Binding.b64u), tag: payload.map { Binding.tag(secret, Binding.starterInput($0)) }, withPass: signed)
        guard let expiresAt = parseDate(a.expiresAt) else { throw LoginBillingError(code: "bad_response") }
        guard let payload else {
            handoff = (a.slotId, a.takeSecret, expiresAt, nil, signed)
            return LoginStart(qrPayload: a.qrPayload, shortCode: a.shortCode, checkNumber: a.checkNumber, expiresAt: expiresAt)
        }
        handoff = (a.slotId, a.takeSecret, expiresAt, Binding.Check(secret: secret, payload: payload, until: monotonicNow() + Binding.checkedWait), signed)
        return LoginStart(qrPayload: "lbq2:" + a.slotId + "." + Binding.crockford(secret), shortCode: Binding.typedForm(serverCode: a.shortCode, secret: secret), checkNumber: a.checkNumber, expiresAt: expiresAt)
    }

    /// Polls until the other phone confirmed, then keeps the handoff pass. Network errors, 5xx and 429 keep polling until expiresAt;
    /// slot_gone (expired, wrong tries) or any other error ends the wait. Cancelling the task stops at once and keeps nothing.
    /// Checked handoff: returns the approving device's payload once its tag verified; a missing or wrong tag throws binding_failed, keeps no pass
    /// and signs the taken one out; the wait also ends with slot_gone 5 minutes after the start answer on the monotonic clock. Otherwise nil.
    /// The secret and payload are dropped when the wait ends either way.
    @discardableResult
    public func waitForPass() async throws -> Data? {
        guard let h = handoff else { throw LoginBillingError(code: "slot_gone") }
        // Only this wait's handoff: a startLogin made meanwhile keeps its own.
        defer { if handoff?.slotId == h.slotId { handoff = nil } }
        while true {
            guard Date() <= h.expiresAt, h.check.map({ monotonicNow() <= $0.until }) ?? true else { throw LoginBillingError(code: "slot_gone") }
            var answer: TakeAnswer?
            let at = signInCount
            do {
                answer = try await wire.handoffTake(slotId: h.slotId, takeSecret: h.takeSecret, withPass: h.signed)
            } catch let error as LoginBillingError where error.code == "network" || error.status >= 500 || error.status == 429 {
            }
            try Task.checkCancellation()
            if answer?.status == "ready" {
                guard let pass = answer?.pass else { throw LoginBillingError(code: "bad_response") }
                var theirs: Data?
                if let c = h.check {
                    // Before the pass is kept: the approver's tag names this slot and the payload this device started with.
                    guard let payload = answer?.payload.flatMap(Binding.fromB64u), payload.count <= Binding.maxPayload,
                          let input = try? Binding.approverInput(slotId: h.slotId, payloadS: c.payload, payloadA: payload),
                          Binding.verify(c.secret, input, tag: answer?.tag) else {
                        await wire.signout(taken: pass)
                        throw LoginBillingError(code: "binding_failed")
                    }
                    theirs = payload
                }
                if h.signed {
                    // The same login re-issued with the phone's contracts (1.20): it replaces the kept pass while that login is still here.
                    // 1.15: the sign-in whose pass started this wait must still be the device's; else the taken pass is signed out best effort.
                    guard signInCount == at, slot.current() != nil, passKind == .signed else {
                        await wire.signout(taken: pass)
                        throw LoginBillingError(code: "pass_changed")
                    }
                    try slot.set(pass)
                    entitlements = []
                    return theirs
                }
                // A sign-in while the QR was open keeps its pass and account; the taken pass is dropped (contract 1.11).
                guard slot.current() == nil else {
                    await wire.signout(taken: pass)
                    throw LoginBillingError(code: "signed_in")
                }
                // What an earlier sign-in left goes first, so the pass is read as a handoff pass.
                try linkedDeviceList()?.clear()
                try store.delete(Account.purchaseMark)
                try store.delete(Account.kind)
                try store.delete(Account.k)
                entitlements = []
                credited = []
                try slot.set(pass)
                signInCount += 1
                return theirs
            }
            try await Task.sleep(nanoseconds: pollNanoseconds)
        }
    }

    /// Call at launch and whenever the app comes to the foreground. Starts the listener for purchases that complete outside purchase()
    /// (once, however often this is called), then sends what StoreKit holds. Signed out or a handoff pass: only the listener starts, nothing is sent.
    public func start() async throws {
        if listener == nil {
            listener = StoreKitReceipts.listen { [weak self] pending in await self?.deliver(pending) }
        }
        if passKind == .store { try await refresh() }
    }

    /// 1.34: the update waits in `arrived` and gets a place in the line at once (the listener is not held up), so the updates that come in
    /// while a call is in flight go out together in the next call.
    func deliver(_ pending: PendingReceipt) {
        // Signed out or failed: it stays unfinished and the next refresh or signIn sends it.
        guard passKind == .store else { return }
        arrived.append(pending)
        _ = line([], delivery: true)
    }

    /// Sign in with Apple (with the nonce the server issued), then sign in to the server with the receipts StoreKit already holds.
    /// stopOthers (contract 1.14, SEC-058): in the same call every older login of the account stops; only this device's new pass survives.
    public func signIn(anchor: @escaping @MainActor () -> ASPresentationAnchor, deviceLabel: String? = nil, stopOthers: Bool = false) async throws {
        try await signIn(deviceLabel: deviceLabel, stopOthers: stopOthers, authorize: { try await AppleSignIn.authorize(anchor: anchor, nonce: $0) }, receipts: StoreKitReceipts.pending)
    }

    /// Contract 1.25, for a dev server only (reached with `@_spi(Testing) import LoginBilling`; compile it into debug builds only): the normal
    /// sign-in, with an id token the dev server made in place of the Sign in with Apple sheet. `authorize` gets the server's nonce and answers
    /// the id token; the receipts StoreKit holds go along as with `signIn(anchor:)`, and the pass is a store pass.
    @_spi(Testing) public func signIn(deviceLabel: String? = nil, stopOthers: Bool = false, authorize: (String) async throws -> String) async throws {
        try await signIn(deviceLabel: deviceLabel, stopOthers: stopOthers, authorize: authorize, receipts: StoreKitReceipts.pending)
    }

    func signIn(deviceLabel: String? = nil, stopOthers: Bool = false, authorize: (String) async throws -> String, receipts: () async -> [PendingReceipt]) async throws {
        let nonce = try await wire.signinNonce().nonce
        let idToken = try await authorize(nonce)
        try await signIn(idToken: idToken, nonce: nonce, pending: await receipts(), deviceLabel: deviceLabel, stopOthers: stopOthers)
    }

    /// Lost or stolen device (contract 1.14, SEC-058): Sign in with Apple once, and that sign-in stops every other login of the account.
    /// The list of devices this one logged in is cleared: none of them lives on. A pass alone can no longer stop the others.
    public func stopAllOthers(anchor: @escaping @MainActor () -> ASPresentationAnchor, deviceLabel: String? = nil) async throws {
        try await stopAllOthers(deviceLabel: deviceLabel, authorize: { try await AppleSignIn.authorize(anchor: anchor, nonce: $0) }, receipts: StoreKitReceipts.pending)
    }

    func stopAllOthers(deviceLabel: String? = nil, authorize: (String) async throws -> String, receipts: () async -> [PendingReceipt]) async throws {
        try requireStoreDevice()
        try await signIn(deviceLabel: deviceLabel, stopOthers: true, authorize: authorize, receipts: receipts)
    }

    /// The part after the Apple sheet. The first 20 receipts go with the sign-in, the rest in further receipt calls.
    func signIn(idToken: String, nonce: String, pending: [PendingReceipt] = [], deviceLabel: String? = nil, stopOthers: Bool = false) async throws {
        // Another account may own what was refused before: a sign-in sends everything StoreKit holds. Nothing is cleared before the answer,
        // so a refused sign-in (account_mismatch, contract 1.16) changes nothing on the device.
        let todo = pending
        let first = Array(todo.prefix(Self.chunkSize))
        let kept = slot.current()
        // The stop applies to the account this device holds; K outlives an expired or unreadable pass, so it is read from K, not from the pass.
        let held = stopOthers ? k : nil
        let a = try await wire.signin(SigninBody(idToken: idToken, nonce: nonce, receipts: first.isEmpty ? nil : first.map(\.receipt), deviceLabel: deviceLabel, stopOthers: stopOthers ? true : nil, replaces: kept, heldK: held))
        // SEC-061: the kept pass goes first (the server refused it in this call), then K and the mark, then the new pass.
        // An interrupted sign-in leaves no pass, never the kept one beside another account's K.
        try slot.delete()
        try store.writeString(Account.k, a.k)
        try store.writeString(Account.purchaseMark, a.purchaseMark)
        try store.delete(Account.kind)
        if stopOthers { try? LinkedDevices(store: store, k: a.k).clear() }
        try slot.set(a.pass)
        signInCount += 1
        // An answer of the previous pass that landed during this call is not this sign-in's (O1).
        skipped = []
        answered = []
        otherAccount = [:]
        entitlements = a.entitlements
        credited = a.credited
        await settle(first, a.receiptResults)
        // The sign-in stands even if the rest cannot be sent now; refresh() sends it.
        if todo.count > first.count { try? await send(Array(todo.dropFirst(Self.chunkSize))) }
    }

    /// For the product's own URLSession (contract 1.8): the Authorization value, only for a URL of the base origin.
    public func passHeader(for url: URL) -> String? {
        guard wire.isBase(url), let pass = slot.current() else { return nil }
        return "Bearer " + pass
    }

    /// After the product's own call: keeps a renewed pass, drops the pass on a pass_* errorCode. Only for the base origin and
    /// only while sent (the Authorization value that went out) is still the current pass; without sent, nothing (SEC-061).
    public func noteResponse(_ response: HTTPURLResponse, errorCode: String? = nil, sent: String? = nil) {
        guard let url = response.url, wire.isBase(url), let sent else { return }
        let pass = sent.hasPrefix("Bearer ") ? String(sent.dropFirst(7)) : sent
        if let errorCode, ["pass_invalid", "pass_expired", "pass_refused"].contains(errorCode) { slot.drop(ifCurrent: pass); return }
        if (200..<400).contains(response.statusCode), let renewed = response.value(forHTTPHeaderField: WireClient.renewedPassHeader), !renewed.isEmpty {
            slot.renew(renewed, ifCurrent: pass)
        }
    }

    /// A request to the product's own routes (base origin only) with the pass attached; a renewed pass in the answer is kept.
    /// Any HTTP status comes back as it is. Another origin: bad_request, nothing sent.
    public func authorizedRequest(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await wire.authorized(request)
    }

    /// Buys with the purchase mark as appAccountToken, sends the receipt, and answers the server's word on it (PurchaseResult).
    /// The transaction is finished only on attached or ended. A pending purchase (Ask to Buy) that completes later arrives through the listener of start().
    public func purchase(_ productId: String) async throws -> PurchaseResult {
        try requireStoreDevice()
        guard pass != nil, let mark = purchaseMark.flatMap(UUID.init(uuidString:)) else { throw LoginBillingError(code: "not_signed_in") }
        let (result, pending) = try await StoreKitReceipts.buy(productId, mark: mark)
        guard let pending else { return result }
        switch try await send([pending])[pending.receipt.transactionId] {
        case "attached": return .attached
        case "other_account": return .otherAccount
        case "invalid": return .invalid
        case "ended": return .ended
        default: return .notConfirmed // store_unreachable, a word this version does not know, or kept back by an earlier answer
        }
    }

    /// Sends the receipts StoreKit holds (also those an earlier send left unfinished) and renews entitlements. A handoff or signed pass: nothing
    /// (contract 1.24: a signed instance, also a foreign one, never sends a receipt; the app's purchases belong to its home deployment).
    public func refresh() async throws {
        if passKind == .handoff || passKind == .signed { return }
        let pending = await StoreKitReceipts.pending()
        // A transaction StoreKit no longer holds is no longer on this device.
        let held = Set(pending.map(\.receipt.transactionId))
        otherAccount = otherAccount.filter { held.contains($0.key) }
        try await send(pending)
    }

    /// In chunks of 20; at least one call, so entitlements renew even with nothing to send. Answers the server's word per transaction id.
    /// One call at a time (contract 1.15): each carries the pass the answer before gave, so no attached contract is lost.
    @discardableResult
    func send(_ pending: [PendingReceipt]) async throws -> [String: String] {
        try await line(pending, delivery: false).value
    }

    /// Puts one call behind the ones before it. A delivery (an update of the listener) makes a call only when something is left to send.
    private func line(_ pending: [PendingReceipt], delivery: Bool) -> Task<[String: String], Error> {
        let before = receiptLine
        let call = Task { () async throws -> [String: String] in
            await before?.value
            return try await self.sendNow(pending, delivery: delivery)
        }
        receiptLine = Task { _ = try? await call.value }
        return call
    }

    private func sendNow(_ pending: [PendingReceipt], delivery: Bool) async throws -> [String: String] {
        let late = arrived
        arrived = []
        // 1.24: a signed instance never sends a receipt, whatever the pass was when this call was queued.
        if passKind == .handoff || passKind == .signed { return [:] }
        var words: [String: String] = [:]
        var todo = unsent(pending)
        // 1.34: updates that waited behind earlier calls ride along, once each; one already answered in this run does not.
        var ids = Set(todo.map(\.receipt.transactionId))
        for p in late where !skipped.contains(p.receipt.transactionId) && !answered.contains(p.receipt.transactionId) && ids.insert(p.receipt.transactionId).inserted { todo.append(p) }
        if delivery && todo.isEmpty { return [:] }
        let chunks = todo.isEmpty ? [[]] : stride(from: 0, to: todo.count, by: Self.chunkSize).map { Array(todo[$0..<min($0 + Self.chunkSize, todo.count)]) }
        for (i, chunk) in chunks.enumerated() {
            let at = signInCount
            let a = try await wire.receipt(chunk.map(\.receipt))
            // An answer of an earlier sign-in (or of a pass removed as dead) changes nothing here; one of this sign-in is applied in full.
            guard signInCount == at, slot.current() != nil else { throw LoginBillingError(code: "pass_changed") }
            // The receipt answer's pass replaces any renewal of this sign-in that came in meanwhile: it holds every attached contract.
            try slot.set(a.pass)
            entitlements = a.entitlements
            credited = i == 0 ? a.credited : credited + a.credited
            await settle(chunk, a.receiptResults)
            for (p, r) in zip(chunk, a.receiptResults ?? []) { words[p.receipt.transactionId] = r.result }
        }
        return words
    }

    private func unsent(_ pending: [PendingReceipt]) -> [PendingReceipt] {
        pending.filter { !skipped.contains($0.receipt.transactionId) }
    }

    /// attached, ended: finish. other_account, invalid: keep unfinished and do not send again in this run. store_unreachable (or anything else): keep, the next refresh sends it.
    private func settle(_ sent: [PendingReceipt], _ results: [ReceiptResult]?) async {
        // The run's memory is written before the first await, so a sign-in cannot come in between (SEC-061, O1).
        var done: [PendingReceipt] = []
        for (p, r) in zip(sent, results ?? []) {
            let id = p.receipt.transactionId
            otherAccount[id] = r.result == "other_account" ? p.productId : nil
            switch r.result {
            case "attached", "ended": done.append(p); answered.insert(id)
            case "other_account", "invalid": skipped.insert(id)
            default: break
            }
        }
        for p in done { await p.finish() }
    }

    /// Approves another device's QR payload ("lbq1:<slotId>") or short code, asks the product's screen, and only on true confirms.
    /// Returns the linked device, or nil when the user declined (the slot just expires). Unchecked handoffs only (see the overload with a payload).
    @available(*, deprecated, message: "Use approve(_:payload:confirm:), which also answers notNeeded (contract 1.20)")
    public func approveQr(_ input: String, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String) async -> Bool) async throws -> LinkedDevice? {
        if case .approved(let d) = try await approve(input, payload: nil, confirm: { label, number, _ in await confirm(label, number) }) { return d }
        return nil
    }

    @available(*, deprecated, message: "Use approve(_:payload:confirm:), which also answers notNeeded (contract 1.20)")
    public func approveQr(_ input: String, payload: Data?, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String, _ starterPayload: Data?) async -> Bool) async throws -> LinkedDevice? {
        if case .approved(let d) = try await approve(input, payload: payload, confirm: confirm) { return d }
        return nil
    }

    /// As approveQr(_:confirm:), and also for a checked handoff (contract 1.17: "lbq2:<slotId>.<secret>" or the 24-character typed form).
    /// The starter's payload is verified before confirm sees it; a missing or wrong tag, another slot than the QR's, or a payload given for an
    /// unchecked handoff throws binding_failed before the confirm screen. The payload (empty when nil) goes to the starter with this device's tag.
    /// Contract 1.20: a code of another account is account_mismatch (thrown, nothing shown); a starter already entitled answers notNeeded
    /// (show it as "already has access", never as a failure).
    public func approve(_ input: String, payload: Data? = nil, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String, _ starterPayload: Data?) async -> Bool) async throws -> ApproveResult {
        try requireStoreDevice()
        let target = try Self.parseHandoffInput(input)
        guard (payload?.count ?? 0) <= Binding.maxPayload else { throw LoginBillingError(code: "bad_request") }
        let secret = target.secret
        if payload != nil, secret == nil { throw LoginBillingError(code: "binding_failed") }
        let devices = try linkedDeviceList()
        let shown: ApproveAnswer
        switch target {
        case .slot(let id), .checkedSlot(let id, _): shown = try await wire.approve(slotId: id)
        case .code(let code), .checkedCode(let code, _): shown = try await wire.approve(shortCode: code)
        }
        if shown.outcome == "not_needed" { return .notNeeded }
        guard let shownSlot = shown.slotId, let shownLabel = shown.deviceLabel, let shownNumber = shown.checkNumber else { throw LoginBillingError(code: "bad_response") }
        var starterPayload: Data?
        var confirmation: (payload: String, tag: String)?
        if let secret {
            if case .checkedSlot(let id, _) = target, shownSlot != id { throw LoginBillingError(code: "binding_failed") }
            guard let ps = shown.payload.flatMap(Binding.fromB64u), ps.count <= Binding.maxPayload, Binding.verify(secret, Binding.starterInput(ps), tag: shown.tag) else {
                throw LoginBillingError(code: "binding_failed")
            }
            let pa = payload ?? Data()
            starterPayload = ps
            confirmation = (Binding.b64u(pa), Binding.tag(secret, try Binding.approverInput(slotId: shownSlot, payloadS: ps, payloadA: pa)))
        } else if shown.payload != nil || shown.tag != nil {
            throw LoginBillingError(code: "binding_failed")
        }
        guard await confirm(shownLabel, shownNumber, starterPayload) else { return .declined }
        let issued = try await wire.confirm(slotId: shownSlot, payload: confirmation?.payload, tag: confirmation?.tag)
        // Recorded first: the other device already holds its pass, and only this record lets the person stop it alone.
        let device = LinkedDevice(passId: issued.issuedPassId, deviceLabel: shownLabel, date: Date())
        try devices?.add(device)
        return .approved(device)
    }

    /// Throws when the list cannot be read; an empty list is only ever "nothing stored".
    public func linkedDevices() throws -> [LinkedDevice] {
        try requireStoreDevice()
        return try linkedDeviceList()?.list() ?? []
    }

    private func linkedDeviceList() throws -> LinkedDevices? {
        try store.readStringOrThrow(Account.k).map { LinkedDevices(store: store, k: $0) }
    }

    /// Refuses a pass this device issued, and forgets it.
    public func stop(passId: String) async throws {
        try requireStoreDevice()
        try await wire.refuse(passId: passId)
        try linkedDeviceList()?.remove(passId: passId)
    }

    /// Contract 1.31: asks the server once to refuse this device's pass, then removes all library data of the account from the device
    /// (pass, k, purchase mark, linked devices) whatever the answer: no connection, a 5xx or a 429 sign the device out too, and the result says so.
    /// Only a record that cannot be removed throws (pass_store_unavailable); then the device is not signed out.
    @discardableResult
    public func signOut() async throws -> SignOutResult {
        let sent = slot.current(), at = signInCount
        var result = SignOutResult.delivered
        if sent != nil {
            do { try await wire.signout() } catch let error as LoginBillingError where error.code.hasPrefix("pass_") {} catch { result = .notDelivered }
        }
        // A sign-in that came in while this was on its way stays as it is (contract 1.15).
        if sent != nil, signInCount != at { return result }
        // The pass and K go last: if one removal fails, a retry still finds K to clear the list.
        try linkedDeviceList()?.clear()
        try store.delete(Account.purchaseMark)
        try store.delete(Account.kind)
        try slot.delete()
        try store.delete(Account.k)
        try store.delete(Account.origin)
        entitlements = []
        credited = []
        skipped = []
        answered = []
        otherAccount = [:]
        signInCount += 1
        return result
    }

    /// checked* carry the one-time secret of a checked handoff (contract 1.17).
    enum HandoffTarget: Equatable {
        case slot(String), code(String), checkedSlot(String, Data), checkedCode(String, Data)
        var secret: Data? {
            switch self {
            case .checkedSlot(_, let s), .checkedCode(_, let s): return s
            case .slot, .code: return nil
            }
        }
    }

    private static let crockford = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    private static func slotId(_ text: Substring) throws -> String {
        guard text.count == 22, text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) else { throw LoginBillingError(code: "bad_request") }
        return String(text)
    }

    /// Crockford base32 as the server reads it: I, L -> 1 and O -> 0 first; hyphens and whitespace dropped; what is still outside the alphabet (U) is invalid.
    private static func normalized(_ text: String) -> String {
        String(text.uppercased().filter { $0 != "-" && !$0.isWhitespace }.map { "IL".contains($0) ? "1" : $0 == "O" ? "0" : $0 })
    }

    static func parseHandoffInput(_ input: String) throws -> HandoffTarget {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("lbq1:") { return .slot(try slotId(text.dropFirst(5))) }
        if text.hasPrefix("lbq2:") {
            let parts = text.dropFirst(5).split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 2, let secret = Binding.secret(fromCrockford: normalized(String(parts[1]))) else { throw LoginBillingError(code: "bad_request") }
            return .checkedSlot(try slotId(parts[0]), secret)
        }
        let code = normalized(text)
        guard code.allSatisfy(crockford.contains) else { throw LoginBillingError(code: "bad_request") }
        switch code.count {
        case 8: return .code(code)
        case 24:
            guard let secret = Binding.secret(fromCrockford: String(code.dropFirst(8))) else { throw LoginBillingError(code: "bad_request") }
            return .checkedCode(String(code.prefix(8)), secret)
        default: throw LoginBillingError(code: "bad_request")
        }
    }
}
