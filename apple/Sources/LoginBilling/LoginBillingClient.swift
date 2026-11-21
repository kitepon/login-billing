import AuthenticationServices
import Foundation

/// What this device holds (contract 1.10): no pass, a pass from its own sign-in, or a pass a phone of the other store approved by QR.
public enum PassKind: String, Sendable { case none, store, handoff }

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
    /// Transaction id -> product id of those the server called other_account (contract 1.13).
    private var otherAccount: [String: String] = [:]
    /// Product ids of purchases on this device the server answered other_account; empty when none. Never an error.
    public var otherAccountProducts: [String] { Set(otherAccount.values).sorted() }
    private var listener: Task<Void, Never>?
    /// The open handoff slot of startLogin; the take secret never leaves the actor.
    private var handoff: (slotId: String, takeSecret: String, expiresAt: Date, check: Binding.Check?)?
    var pollNanoseconds: UInt64 = 2_000_000_000
    /// The monotonic clock of the checked wait (seconds); injectable for tests.
    var monotonicNow: @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    /// Counts this device's sign-ins in memory (contract 1.15: the unit is the sign-in); raised by sign-in, sign-out and handoff take.
    private var signInCount = 0
    /// Receipt calls go one at a time, each after the one before has been applied.
    private var receiptLine: Task<Void, Never>?

    /// Throws bad_base_url unless baseURL is https (http only for localhost, 127.0.0.1, [::1]): the pass goes only to this base.
    public init(baseURL: URL, store: PassStore = KeychainPassStore(), configuration: URLSessionConfiguration = .ephemeral) throws {
        let host = baseURL.host?.lowercased() ?? ""
        let local = ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)
        let scheme = baseURL.scheme?.lowercased()
        guard !host.isEmpty, scheme == "https" || (scheme == "http" && local) else { throw LoginBillingError(code: "bad_base_url") }
        self.store = store
        slot = PassSlot(store)
        wire = WireClient(baseURL: baseURL, passes: slot, configuration: configuration)
    }

    deinit { listener?.cancel() }

    /// The current pass (opaque), or nil when signed out.
    public var pass: String? { slot.current() }
    /// K, the account key; nil when signed out.
    public var k: String? { store.readString(Account.k) }
    /// What a purchase carries (appAccountToken); nil when signed out.
    public var purchaseMark: String? { store.readString(Account.purchaseMark) }
    /// Only signIn writes K, so a pass without K is a handoff pass.
    public var passKind: PassKind { pass == nil ? .none : k != nil ? .store : .handoff }

    /// Refuses before any request what only a store pass may do (the server would answer not_store_device).
    private func requireStoreDevice() throws {
        if passKind == .handoff { throw LoginBillingError(code: "not_store_device") }
    }

    /// Being logged in by a phone of the other store (QR or short code; contract 1.10). One pass per device: refused with signed_in while a pass is kept.
    /// With a payload (at most 1024 bytes, an empty one included; contract 1.17) the handoff is checked end to end: the QR and the typed code
    /// carry a one-time secret the server never sees, and waitForPass returns the approving device's payload.
    public func startLogin(deviceLabel: String, payload: Data? = nil) async throws -> LoginStart {
        guard pass == nil else { throw LoginBillingError(code: "signed_in") }
        guard (payload?.count ?? 0) <= Binding.maxPayload else { throw LoginBillingError(code: "bad_request") }
        let secret = Binding.newSecret()
        let a = try await wire.handoffStart(deviceLabel: deviceLabel, payload: payload.map(Binding.b64u), tag: payload.map { Binding.tag(secret, Binding.starterInput($0)) })
        guard let expiresAt = parseDate(a.expiresAt) else { throw LoginBillingError(code: "bad_response") }
        guard let payload else {
            handoff = (a.slotId, a.takeSecret, expiresAt, nil)
            return LoginStart(qrPayload: a.qrPayload, shortCode: a.shortCode, checkNumber: a.checkNumber, expiresAt: expiresAt)
        }
        handoff = (a.slotId, a.takeSecret, expiresAt, Binding.Check(secret: secret, payload: payload, until: monotonicNow() + Binding.checkedWait))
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
            do {
                answer = try await wire.handoffTake(slotId: h.slotId, takeSecret: h.takeSecret)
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
                // A sign-in while the QR was open keeps its pass and account; the taken pass is dropped (contract 1.11).
                guard slot.current() == nil else { throw LoginBillingError(code: "signed_in") }
                // What an earlier sign-in left goes first, so the pass is read as a handoff pass.
                try linkedDeviceList()?.clear()
                try store.delete(Account.purchaseMark)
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

    private func deliver(_ pending: PendingReceipt) async {
        // Signed out or failed: it stays unfinished and the next refresh or signIn sends it.
        guard passKind == .store else { return }
        try? await send([pending])
    }

    /// Sign in with Apple (with the nonce the server issued), then sign in to the server with the receipts StoreKit already holds.
    /// stopOthers (contract 1.14, SEC-058): in the same call every older login of the account stops; only this device's new pass survives.
    public func signIn(anchor: @escaping @MainActor () -> ASPresentationAnchor, deviceLabel: String? = nil, stopOthers: Bool = false) async throws {
        try await signIn(deviceLabel: deviceLabel, stopOthers: stopOthers, authorize: { try await AppleSignIn.authorize(anchor: anchor, nonce: $0) }, receipts: StoreKitReceipts.pending)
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
        if stopOthers { try? LinkedDevices(store: store, k: a.k).clear() }
        try slot.set(a.pass)
        signInCount += 1
        // An answer of the previous pass that landed during this call is not this sign-in's (O1).
        skipped = []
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

    /// Sends the receipts StoreKit holds (also those an earlier send left unfinished) and renews entitlements. A handoff pass: nothing.
    public func refresh() async throws {
        if passKind == .handoff { return }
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
        let before = receiptLine
        let call = Task { () async throws -> [String: String] in
            await before?.value
            return try await self.sendNow(pending)
        }
        receiptLine = Task { _ = try? await call.value }
        return try await call.value
    }

    private func sendNow(_ pending: [PendingReceipt]) async throws -> [String: String] {
        if passKind == .handoff { return [:] }
        var words: [String: String] = [:]
        let todo = unsent(pending)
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
            case "attached", "ended": done.append(p)
            case "other_account", "invalid": skipped.insert(id)
            default: break
            }
        }
        for p in done { await p.finish() }
    }

    /// Approves another device's QR payload ("lbq1:<slotId>") or short code, asks the product's screen, and only on true confirms.
    /// Returns the linked device, or nil when the user declined (the slot just expires). Unchecked handoffs only (see the overload with a payload).
    public func approveQr(_ input: String, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String) async -> Bool) async throws -> LinkedDevice? {
        try await approveQr(input, payload: nil) { label, number, _ in await confirm(label, number) }
    }

    /// As approveQr(_:confirm:), and also for a checked handoff (contract 1.17: "lbq2:<slotId>.<secret>" or the 24-character typed form).
    /// The starter's payload is verified before confirm sees it; a missing or wrong tag, another slot than the QR's, or a payload given for an
    /// unchecked handoff throws binding_failed before the confirm screen. The payload (empty when nil) goes to the starter with this device's tag.
    public func approveQr(_ input: String, payload: Data?, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String, _ starterPayload: Data?) async -> Bool) async throws -> LinkedDevice? {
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
        var starterPayload: Data?
        var confirmation: (payload: String, tag: String)?
        if let secret {
            if case .checkedSlot(let id, _) = target, shown.slotId != id { throw LoginBillingError(code: "binding_failed") }
            guard let ps = shown.payload.flatMap(Binding.fromB64u), ps.count <= Binding.maxPayload, Binding.verify(secret, Binding.starterInput(ps), tag: shown.tag) else {
                throw LoginBillingError(code: "binding_failed")
            }
            let pa = payload ?? Data()
            starterPayload = ps
            confirmation = (Binding.b64u(pa), Binding.tag(secret, try Binding.approverInput(slotId: shown.slotId, payloadS: ps, payloadA: pa)))
        } else if shown.payload != nil || shown.tag != nil {
            throw LoginBillingError(code: "binding_failed")
        }
        guard await confirm(shown.deviceLabel, shown.checkNumber, starterPayload) else { return nil }
        let issued = try await wire.confirm(slotId: shown.slotId, payload: confirmation?.payload, tag: confirmation?.tag)
        // Recorded first: the other device already holds its pass, and only this record lets the person stop it alone.
        let device = LinkedDevice(passId: issued.issuedPassId, deviceLabel: shown.deviceLabel, date: Date())
        try devices?.add(device)
        return device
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

    /// Refuses this device's pass, then removes all library data of the account from the device (pass, k, purchase mark, linked devices).
    /// A pass the server already refuses is just removed; when the call did not reach the server (network error, 5xx) everything stays so the user can retry.
    public func signOut() async throws {
        let sent = slot.current(), at = signInCount
        do { try await wire.signout() } catch let error as LoginBillingError where error.status == 401 {}
        // A sign-in that came in while this was on its way stays as it is (contract 1.15).
        if sent != nil, signInCount != at { return }
        // The pass and K go last: if one removal fails, a retry still finds K to clear the list.
        try linkedDeviceList()?.clear()
        try store.delete(Account.purchaseMark)
        try slot.delete()
        try store.delete(Account.k)
        entitlements = []
        credited = []
        skipped = []
        otherAccount = [:]
        signInCount += 1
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
