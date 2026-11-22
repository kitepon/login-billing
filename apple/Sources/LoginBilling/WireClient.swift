import Foundation

public struct Receipt: Codable, Equatable, Sendable {
    public var store = "apple"
    public let transactionId: String
    public init(transactionId: String) { self.transactionId = transactionId }
}

public struct Entitlement: Decodable, Equatable, Sendable {
    public let productId: String
    public let kind: String
    public let store: String
    public let expiresAt: Date?

    enum CodingKeys: String, CodingKey { case productId, kind, store, expiresAt }

    public init(productId: String, kind: String, store: String, expiresAt: Date? = nil) {
        self.productId = productId; self.kind = kind; self.store = store; self.expiresAt = expiresAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        productId = try c.decode(String.self, forKey: .productId)
        kind = try c.decode(String.self, forKey: .kind)
        store = try c.decode(String.self, forKey: .store)
        expiresAt = try c.decodeIfPresent(String.self, forKey: .expiresAt).flatMap(parseDate)
    }
}

/// The server writes toISOString() (milliseconds); the plain form is accepted too.
func parseDate(_ text: String) -> Date? {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = f.date(from: text) { return d }
    f.formatOptions = [.withInternetDateTime]
    return f.date(from: text)
}

public struct Credited: Codable, Equatable, Sendable {
    public let purchaseId: String
    public let productId: String
    public let quantity: Int
}

struct SigninBody: Encodable {
    var provider = "apple"
    let idToken: String
    let nonce: String
    let receipts: [Receipt]?
    let deviceLabel: String?
    /// Contract 1.14: stop every older login of the account in this call (SEC-058); the pass this device kept until now, refused by the server (SEC-061).
    var stopOthers: Bool? = nil
    var replaces: String? = nil
    /// Contract 1.16: with stopOthers, the account this device holds; another account on the sheet gets account_mismatch before any write.
    var heldK: String? = nil
}
struct WebStartBody: Encodable { let provider: String; let `return`: String; let secretHash: String; var stopOthers: Bool? = nil; var heldK: String? = nil }
struct WebStartAnswer: Decodable { let loginId: String; let providerUrl: String }
struct WebTakeBody: Encodable { let loginId: String; let secret: String; let resultCode: String; var replaces: String? = nil }
struct WebTakeAnswer: Decodable { let pass: String; let k: String; let entitlements: [Entitlement] }
struct ProveBody: Encodable { let audience: String; let nonce: String; var ticketFor: String? = nil }
struct ProveAnswer: Decodable { let code: String }
struct CheckAnswer: Decodable { let k: String; let kind: String; let passId: String; let entitlements: [Entitlement] }

/// One per receipt sent, in order: "attached", "other_account", "invalid" or "store_unreachable".
struct ReceiptResult: Decodable, Equatable { let result: String }
struct NonceAnswer: Decodable { let nonce: String }
struct SigninAnswer: Decodable { let pass: String; let k: String; let purchaseMark: String; let entitlements: [Entitlement]; let credited: [Credited]; let receiptResults: [ReceiptResult]? }
struct ReceiptAnswer: Decodable { let pass: String; let entitlements: [Entitlement]; let credited: [Credited]; let receiptResults: [ReceiptResult]? }
/// payload and tag (base64url) are the starter's, present only on a checked handoff (contract 1.17).
/// A 1.20 slot whose starter is already entitled answers { outcome: "not_needed" } and nothing else.
struct ApproveAnswer: Decodable { let slotId: String?; let deviceLabel: String?; let checkNumber: String?; let payload: String?; let tag: String?; let outcome: String? }
struct ConfirmAnswer: Decodable { let issuedPassId: String }
struct OkAnswer: Decodable { let ok: Bool }
struct StartAnswer: Decodable { let slotId: String; let qrPayload: String; let shortCode: String; let takeSecret: String; let checkNumber: String; let expiresAt: String }
/// status "pending", or "ready" with the pass (carrier bearer); payload and tag (base64url) are the approver's on a checked handoff (contract 1.17).
struct TakeAnswer: Decodable { let status: String; let pass: String?; let payload: String?; let tag: String? }
/// payload and tag go both or neither; nil fields are left out of the JSON.
struct StartBody: Encodable { let deviceLabel: String; var payload: String? = nil; var tag: String? = nil }
struct ConfirmBody: Encodable { let slotId: String; var payload: String? = nil; var tag: String? = nil }
private struct ErrorBody: Decodable { let error: String }
private struct Empty: Encodable {}

/// The pass goes to the base origin only: a redirect is never followed.
final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// Speaks wire v1 (docs/wire-v1.md). The pass for authenticated paths comes from the PassSlot;
/// a renewed pass in the Login-Billing-Pass header goes back into it only while the pass sent is still the current one.
final class WireClient: Sendable {
    static let renewedPassHeader = "Login-Billing-Pass"
    private let baseURL: URL
    private let session: URLSession
    private let passes: PassSlot

    init(baseURL: URL, passes: PassSlot, configuration: URLSessionConfiguration) {
        self.baseURL = baseURL
        self.passes = passes
        self.session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    }

    func signinNonce() async throws -> NonceAnswer { try await post("signin/nonce", Empty(), authed: false) }
    func signin(_ body: SigninBody) async throws -> SigninAnswer { try await post("signin", body, authed: false) }
    func receipt(_ receipts: [Receipt]) async throws -> ReceiptAnswer { try await post("receipt", ["receipts": receipts]) }
    /// withPass (1.20): a signed device starts with its own pass, and takes its slot with it.
    func handoffStart(deviceLabel: String, payload: String? = nil, tag: String? = nil, withPass: Bool = false) async throws -> StartAnswer {
        try await post("handoff/start", StartBody(deviceLabel: deviceLabel, payload: payload, tag: tag), authed: withPass)
    }
    func handoffTake(slotId: String, takeSecret: String, withPass: Bool = false) async throws -> TakeAnswer {
        try await post("handoff/take", ["slotId": slotId, "takeSecret": takeSecret, "carrier": "bearer"], authed: withPass)
    }
    func webSignInStart(_ body: WebStartBody) async throws -> WebStartAnswer { try await post("websignin/start", body, authed: false) }
    func webSignInTake(_ body: WebTakeBody) async throws -> WebTakeAnswer { try await post("websignin/take", body, authed: false) }
    func proveStart(_ body: ProveBody) async throws -> ProveAnswer { try await post("prove/start", body) }
    func check() async throws -> CheckAnswer { try await post("check", Empty()) }
    func approve(slotId: String) async throws -> ApproveAnswer { try await post("handoff/approve", ["slotId": slotId]) }
    func approve(shortCode: String) async throws -> ApproveAnswer { try await post("handoff/approve", ["shortCode": shortCode]) }
    func confirm(slotId: String, payload: String? = nil, tag: String? = nil) async throws -> ConfirmAnswer {
        try await post("handoff/confirm", ConfirmBody(slotId: slotId, payload: payload, tag: tag))
    }
    func refuse(passId: String) async throws { let _: OkAnswer = try await post("refuse", ["passId": passId]) }
    func signout() async throws { let _: OkAnswer = try await post("signout", Empty()) }
    /// Signs out a pass that is not in the slot (a handoff pass taken but refused by the check); errors are ignored, it ends with its approver's login at the latest.
    func signout(taken pass: String) async { let _: OkAnswer? = try? await post("signout", Empty(), bearer: pass) }

    /// True only for a URL of the base origin (scheme, host, port).
    func isBase(_ url: URL) -> Bool {
        url.scheme?.lowercased() == baseURL.scheme?.lowercased() && url.host?.lowercased() == baseURL.host?.lowercased() && url.port == baseURL.port
    }

    /// A request to the product's own route on the base origin, with the pass attached. Any status comes back as it is;
    /// a renewed pass is kept, and a pass the server calls dead is dropped. Another origin: bad_request, nothing sent.
    func authorized(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, isBase(url) else { throw LoginBillingError(code: "bad_request") }
        guard let pass = try passes.currentOrThrow() else { throw LoginBillingError(code: "pass_invalid", status: 401) }
        var r = request
        r.setValue("Bearer " + pass, forHTTPHeaderField: "Authorization")
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: r) } catch { throw LoginBillingError(code: "network") }
        guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
        if let renewed = http.value(forHTTPHeaderField: Self.renewedPassHeader), !renewed.isEmpty { passes.renew(renewed, ifCurrent: pass) }
        if http.statusCode == 401, let code = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error,
           ["pass_invalid", "pass_expired", "pass_refused"].contains(code) { passes.drop(ifCurrent: pass) }
        return (data, http)
    }

    private func post<B: Encodable, R: Decodable>(_ path: String, _ body: B, authed: Bool = true, bearer: String? = nil) async throws -> R {
        var request = URLRequest(url: baseURL.appending(path: path))
        var sent: String?
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearer {
            request.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization")
        } else if authed {
            guard let pass = try passes.currentOrThrow() else { throw LoginBillingError(code: "pass_invalid", status: 401) }
            sent = pass
            request.setValue("Bearer " + pass, forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(body)

        let data: Data, response: URLResponse
        // URLError text can carry the URL; only the code leaves this function.
        do { (data, response) = try await session.data(for: request) } catch { throw LoginBillingError(code: "network") }
        guard let http = response as? HTTPURLResponse else { throw LoginBillingError(code: "bad_response") }
        guard (200..<300).contains(http.statusCode) else {
            let code = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error ?? "internal"
            throw LoginBillingError(code: code, status: http.statusCode)
        }
        if let renewed = http.value(forHTTPHeaderField: Self.renewedPassHeader), !renewed.isEmpty, let sent { passes.renew(renewed, ifCurrent: sent) }
        do { return try JSONDecoder().decode(R.self, from: data) } catch { throw LoginBillingError(code: "bad_response", status: http.statusCode) }
    }
}
