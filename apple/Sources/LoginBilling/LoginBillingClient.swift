import AuthenticationServices
import Foundation

/// The apple part's public face (docs/function-diagram.md). Errors are LoginBillingError: the wire code only.
public actor LoginBillingClient {
    private let wire: WireClient
    private let store: PassStore
    public private(set) var entitlements: [Entitlement] = []
    public private(set) var credited: [Credited] = []

    public init(baseURL: URL, store: PassStore = KeychainPassStore(), configuration: URLSessionConfiguration = .ephemeral) {
        self.store = store
        wire = WireClient(baseURL: baseURL, passes: store, configuration: configuration)
    }

    /// The current pass (opaque), or nil when signed out.
    public var pass: String? { store.readString(Account.pass) }
    /// K, the purchase mark; nil when signed out.
    public var k: String? { store.readString(Account.k) }

    /// Sign in with Apple, then sign in to the server with the receipts StoreKit already holds.
    public func signIn(anchor: @escaping @MainActor () -> ASPresentationAnchor, deviceLabel: String? = nil) async throws {
        let (idToken, nonce) = try await AppleSignIn.authorize(anchor: anchor)
        let pending = await StoreKitReceipts.pending()
        do {
            try await signIn(idToken: idToken, nonce: nonce, receipts: pending.map(\.receipt), deviceLabel: deviceLabel)
        } catch let error as LoginBillingError where error.code == "receipt_other_account" {
            // A purchase made under another account must not block signing in.
            return try await signIn(idToken: idToken, nonce: nonce, receipts: [], deviceLabel: deviceLabel)
        }
        for p in pending { await p.finish() }
    }

    /// The part after the Apple sheet.
    func signIn(idToken: String, nonce: String, receipts: [Receipt], deviceLabel: String? = nil) async throws {
        let a = try await wire.signin(SigninBody(idToken: idToken, nonce: nonce, receipts: receipts.isEmpty ? nil : receipts, deviceLabel: deviceLabel))
        try store.writeString(Account.pass, a.pass)
        try store.writeString(Account.k, a.purchaseMark)
        entitlements = a.entitlements
        credited = a.credited
    }

    /// Buys with the mark K as appAccountToken, sends the receipt, and finishes the transaction after the server said OK.
    public func purchase(_ productId: String) async throws -> PurchaseResult {
        guard let k, let mark = UUID(uuidString: k) else { throw LoginBillingError(code: "not_signed_in") }
        let (result, pending) = try await StoreKitReceipts.buy(productId, mark: mark)
        if let pending { try await send([pending]) }
        return result
    }

    /// Sends the receipts StoreKit holds (also those a failed send left unfinished) and renews entitlements.
    public func refresh() async throws {
        try await send(await StoreKitReceipts.pending())
    }

    func send(_ pending: [PendingReceipt]) async throws {
        let a = try await wire.receipt(pending.map(\.receipt))
        try store.writeString(Account.pass, a.pass)
        entitlements = a.entitlements
        credited = a.credited
        for p in pending { await p.finish() }
    }

    /// Approves another device's QR payload ("lbq1:<slotId>") or short code, asks the product's screen, and only on true confirms.
    /// Returns the linked device, or nil when the user declined (the slot just expires).
    public func approveQr(_ input: String, confirm: @Sendable (_ deviceLabel: String, _ checkNumber: String) async -> Bool) async throws -> LinkedDevice? {
        let target = try Self.parseHandoffInput(input)
        let shown: ApproveAnswer
        switch target {
        case .slot(let id): shown = try await wire.approve(slotId: id)
        case .code(let code): shown = try await wire.approve(shortCode: code)
        }
        guard await confirm(shown.deviceLabel, shown.checkNumber) else { return nil }
        let issued = try await wire.confirm(slotId: shown.slotId)
        let device = LinkedDevice(passId: issued.issuedPassId, deviceLabel: shown.deviceLabel, date: Date())
        if let k { try LinkedDevices(store: store, k: k).add(device) }
        return device
    }

    public func linkedDevices() -> [LinkedDevice] {
        k.map { LinkedDevices(store: store, k: $0).list() } ?? []
    }

    /// Refuses a pass this device issued, and forgets it.
    public func stop(passId: String) async throws {
        try await wire.refuse(passId: passId)
        if let k { try LinkedDevices(store: store, k: k).remove(passId: passId) }
    }

    /// Refuses every other pass of this account issued before now; this device keeps the re-issued pass and forgets its linked-device list.
    public func stopAllOthers() async throws {
        let a = try await wire.stopAllOthers()
        if let pass = a.pass { try store.writeString(Account.pass, pass) }
        if let k { try LinkedDevices(store: store, k: k).clear() }
    }

    /// Refuses this device's pass and deletes it. A pass the server already refuses is just deleted; a network failure keeps it so the user can retry.
    public func signOut() async throws {
        do { try await wire.signout() } catch let error as LoginBillingError where error.status == 401 {}
        try store.delete(Account.pass)
        try store.delete(Account.k)
        entitlements = []
        credited = []
    }

    enum HandoffTarget: Equatable { case slot(String), code(String) }

    static func parseHandoffInput(_ input: String) throws -> HandoffTarget {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("lbq1:") {
            let slot = String(text.dropFirst(5))
            guard slot.count == 22, slot.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) else { throw LoginBillingError(code: "bad_request") }
            return .slot(slot)
        }
        let code = text.uppercased().filter { $0 != "-" && !$0.isWhitespace }
        // Crockford base32 as the server reads it: I, L -> 1 and O -> 0 happen there.
        guard code.count == 8, code.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) && $0 != "U" }) else { throw LoginBillingError(code: "bad_request") }
        return .code(code)
    }
}
