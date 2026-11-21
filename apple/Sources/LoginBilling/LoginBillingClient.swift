import AuthenticationServices
import Foundation

/// What this device holds (contract 1.10): no pass, a pass from its own sign-in, or a pass a phone of the other store approved by QR.
public enum PassKind: String, Sendable { case none, store, handoff }

/// What a phone of the other store needs to log this device in: show qrPayload as a QR, the short code and the check number.
public struct LoginStart: Equatable, Sendable {
    public let qrPayload: String
    public let shortCode: String
    public let checkNumber: String
    public let expiresAt: Date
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
    private var handoff: (slotId: String, takeSecret: String, expiresAt: Date)?
    var pollNanoseconds: UInt64 = 2_000_000_000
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
    public func startLogin(deviceLabel: String) async throws -> LoginStart {
        guard pass == nil else { throw LoginBillingError(code: "signed_in") }
        let a = try await wire.handoffStart(deviceLabel: deviceLabel)
        guard let expiresAt = parseDate(a.expiresAt) else { throw LoginBillingError(code: "bad_response") }
        handoff = (a.slotId, a.takeSecret, expiresAt)
        return LoginStart(qrPayload: a.qrPayload, shortCode: a.shortCode, checkNumber: a.checkNumber, expiresAt: expiresAt)
    }

    /// Polls until the other phone confirmed, then keeps the handoff pass. Network errors, 5xx and 429 keep polling until expiresAt;
    /// slot_gone (expired, wrong tries) or any other error ends the wait. Cancelling the task stops at once and keeps nothing.
    public func waitForPass() async throws {
        guard let h = handoff else { throw LoginBillingError(code: "slot_gone") }
        while true {
            guard Date() <= h.expiresAt else { handoff = nil; throw LoginBillingError(code: "slot_gone") }
            var answer: TakeAnswer?
            do {
                answer = try await wire.handoffTake(slotId: h.slotId, takeSecret: h.takeSecret)
            } catch let error as LoginBillingError where error.code == "network" || error.status >= 500 || error.status == 429 {
            } catch {
                handoff = nil
                throw error
            }
            try Task.checkCancellation()
            if answer?.status == "ready" {
                handoff = nil
                guard let pass = answer?.pass else { throw LoginBillingError(code: "bad_response") }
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
                return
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
    /// Returns the linked device, or nil when the user declined (the slot just expires).
    public func approveQr(_ input: String, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String) async -> Bool) async throws -> LinkedDevice? {
        try requireStoreDevice()
        let target = try Self.parseHandoffInput(input)
        let devices = try linkedDeviceList()
        let shown: ApproveAnswer
        switch target {
        case .slot(let id): shown = try await wire.approve(slotId: id)
        case .code(let code): shown = try await wire.approve(shortCode: code)
        }
        guard await confirm(shown.deviceLabel, shown.checkNumber) else { return nil }
        let issued = try await wire.confirm(slotId: shown.slotId)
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

    enum HandoffTarget: Equatable { case slot(String), code(String) }

    private static let crockford = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func parseHandoffInput(_ input: String) throws -> HandoffTarget {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("lbq1:") {
            let slot = String(text.dropFirst(5))
            guard slot.count == 22, slot.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) else { throw LoginBillingError(code: "bad_request") }
            return .slot(slot)
        }
        // Crockford base32 as the server reads it: I, L -> 1 and O -> 0 first; what is still outside the alphabet (U) is invalid.
        let code = String(text.uppercased().filter { $0 != "-" && !$0.isWhitespace }.map { "IL".contains($0) ? "1" : $0 == "O" ? "0" : $0 })
        guard code.count == 8, code.allSatisfy(crockford.contains) else { throw LoginBillingError(code: "bad_request") }
        return .code(code)
    }
}
