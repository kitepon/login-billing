import AuthenticationServices
import Foundation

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
    private var listener: Task<Void, Never>?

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

    /// Call at launch and whenever the app comes to the foreground. Starts the listener for purchases that complete outside purchase()
    /// (once, however often this is called), then sends what StoreKit holds. Signed out: only the listener starts.
    public func start() async throws {
        if listener == nil {
            listener = StoreKitReceipts.listen { [weak self] pending in await self?.deliver(pending) }
        }
        if pass != nil { try await refresh() }
    }

    private func deliver(_ pending: PendingReceipt) async {
        // Signed out or failed: it stays unfinished and the next refresh or signIn sends it.
        guard pass != nil else { return }
        try? await send([pending])
    }

    /// Sign in with Apple (with the nonce the server issued), then sign in to the server with the receipts StoreKit already holds.
    public func signIn(anchor: @escaping @MainActor () -> ASPresentationAnchor, deviceLabel: String? = nil) async throws {
        try await signIn(deviceLabel: deviceLabel, authorize: { try await AppleSignIn.authorize(anchor: anchor, nonce: $0) }, receipts: StoreKitReceipts.pending)
    }

    func signIn(deviceLabel: String? = nil, authorize: (String) async throws -> String, receipts: () async -> [PendingReceipt]) async throws {
        let nonce = try await wire.signinNonce().nonce
        let idToken = try await authorize(nonce)
        try await signIn(idToken: idToken, nonce: nonce, pending: await receipts(), deviceLabel: deviceLabel)
    }

    /// The part after the Apple sheet. The first 20 receipts go with the sign-in, the rest in further receipt calls.
    func signIn(idToken: String, nonce: String, pending: [PendingReceipt] = [], deviceLabel: String? = nil) async throws {
        let todo = unsent(pending)
        let first = Array(todo.prefix(Self.chunkSize))
        let a = try await wire.signin(SigninBody(idToken: idToken, nonce: nonce, receipts: first.isEmpty ? nil : first.map(\.receipt), deviceLabel: deviceLabel))
        // The pass last: a failed write leaves no pass, so the person is simply still signed out.
        try store.writeString(Account.k, a.k)
        try store.writeString(Account.purchaseMark, a.purchaseMark)
        try slot.set(a.pass)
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

    /// After the product's own call: keeps a renewed pass, drops the pass on a pass_* errorCode. Only for the base origin;
    /// with sent (the Authorization value that went out) only while that pass is still current.
    public func noteResponse(_ response: HTTPURLResponse, errorCode: String? = nil, sent: String? = nil) {
        guard let url = response.url, wire.isBase(url), let current = slot.current() else { return }
        let pass = sent.map { $0.hasPrefix("Bearer ") ? String($0.dropFirst(7)) : $0 } ?? current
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

    /// Buys with the purchase mark as appAccountToken, sends the receipt, and finishes the transaction when the server says attached.
    /// A pending purchase (Ask to Buy) that completes later arrives through the listener of start().
    public func purchase(_ productId: String) async throws -> PurchaseResult {
        guard pass != nil, let mark = purchaseMark.flatMap(UUID.init(uuidString:)) else { throw LoginBillingError(code: "not_signed_in") }
        let (result, pending) = try await StoreKitReceipts.buy(productId, mark: mark)
        if let pending { try await send([pending]) }
        return result
    }

    /// Sends the receipts StoreKit holds (also those an earlier send left unfinished) and renews entitlements.
    public func refresh() async throws {
        try await send(await StoreKitReceipts.pending())
    }

    /// In chunks of 20; at least one call, so entitlements renew even with nothing to send.
    func send(_ pending: [PendingReceipt]) async throws {
        let todo = unsent(pending)
        let chunks = todo.isEmpty ? [[]] : stride(from: 0, to: todo.count, by: Self.chunkSize).map { Array(todo[$0..<min($0 + Self.chunkSize, todo.count)]) }
        for (i, chunk) in chunks.enumerated() {
            let sent = pass
            let a = try await wire.receipt(chunk.map(\.receipt))
            if let sent { slot.renew(a.pass, ifCurrent: sent) }
            entitlements = a.entitlements
            credited = i == 0 ? a.credited : credited + a.credited
            await settle(chunk, a.receiptResults)
        }
    }

    private func unsent(_ pending: [PendingReceipt]) -> [PendingReceipt] {
        pending.filter { !skipped.contains($0.receipt.transactionId) }
    }

    /// attached: finish. other_account, invalid: keep unfinished and do not send again in this run. store_unreachable (or anything else): keep, the next refresh sends it.
    private func settle(_ sent: [PendingReceipt], _ results: [ReceiptResult]?) async {
        for (p, r) in zip(sent, results ?? []) {
            switch r.result {
            case "attached": await p.finish()
            case "other_account", "invalid": skipped.insert(p.receipt.transactionId)
            default: break
            }
        }
    }

    /// Approves another device's QR payload ("lbq1:<slotId>") or short code, asks the product's screen, and only on true confirms.
    /// Returns the linked device, or nil when the user declined (the slot just expires).
    public func approveQr(_ input: String, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String) async -> Bool) async throws -> LinkedDevice? {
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
        try linkedDeviceList()?.list() ?? []
    }

    private func linkedDeviceList() throws -> LinkedDevices? {
        try store.readStringOrThrow(Account.k).map { LinkedDevices(store: store, k: $0) }
    }

    /// Refuses a pass this device issued, and forgets it.
    public func stop(passId: String) async throws {
        try await wire.refuse(passId: passId)
        try linkedDeviceList()?.remove(passId: passId)
    }

    /// Refuses every other pass of this account issued before now; this device keeps the re-issued pass and forgets its linked-device list.
    public func stopAllOthers() async throws {
        let a = try await wire.stopAllOthers()
        if let pass = a.pass { try slot.set(pass) }
        try linkedDeviceList()?.clear()
    }

    /// Refuses this device's pass, then removes all library data of the account from the device (pass, k, purchase mark, linked devices).
    /// A pass the server already refuses is just removed; when the call did not reach the server (network error, 5xx) everything stays so the user can retry.
    public func signOut() async throws {
        do { try await wire.signout() } catch let error as LoginBillingError where error.status == 401 {}
        // The pass and K go last: if one removal fails, a retry still finds K to clear the list.
        try linkedDeviceList()?.clear()
        try store.delete(Account.purchaseMark)
        try slot.delete()
        try store.delete(Account.k)
        entitlements = []
        credited = []
        skipped = []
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
