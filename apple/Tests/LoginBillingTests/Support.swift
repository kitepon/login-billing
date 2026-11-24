import Foundation
@testable import LoginBilling

/// A canned server: each test gets its own host, so tests can run in parallel.
final class Stub: @unchecked Sendable {
    struct Seen: @unchecked Sendable {
        let path: String
        let authorization: String?
        let json: [String: Any]
        let rawBody: String
        var keyHeader: String? = nil
    }
    struct Answer {
        var status = 200
        var headers: [String: String] = [:]
        var body = "{}"
    }

    nonisolated(unsafe) static var hosts: [String: Stub] = [:]
    static let hostsLock = NSLock()

    let host = "stub-" + UUID().uuidString.lowercased() + ".test"
    var baseURL: URL { URL(string: "https://\(host)/auth/v1")! }
    private let lock = NSLock()
    private var log: [Seen] = []
    let respond: @Sendable (Seen) throws -> Answer

    init(_ respond: @escaping @Sendable (Seen) throws -> Answer) {
        self.respond = respond
        Stub.hostsLock.withLock { Stub.hosts[host] = self }
    }
    deinit { Stub.hostsLock.withLock { Stub.hosts[host] = nil } }

    var seen: [Seen] { lock.withLock { log } }
    func record(_ s: Seen) { lock.withLock { log.append(s) } }

    var configuration: URLSessionConfiguration {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [StubProtocol.self]
        return c
    }
}

final class StubProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { stub(for: request) != nil }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    private static func stub(for request: URLRequest) -> Stub? {
        guard let host = request.url?.host else { return nil }
        return Stub.hostsLock.withLock { Stub.hosts[host] }
    }

    override func startLoading() {
        guard let stub = Self.stub(for: request), let url = request.url else { return client?.urlProtocol(self, didFailWithError: URLError(.badURL)) ?? () }
        var body = Data()
        if let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                body.append(buffer, count: n)
            }
            stream.close()
        }
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
        let prefix = "/auth/v1/"
        let seen = Stub.Seen(path: String(url.path.dropFirst(prefix.count)), authorization: request.value(forHTTPHeaderField: "Authorization"), json: json, rawBody: String(decoding: body, as: UTF8.self), keyHeader: request.value(forHTTPHeaderField: "Login-Billing-Key"))
        stub.record(seen)
        // Answered off the loading thread, so a stub that holds its answer (Gate) never stops the other requests.
        DispatchQueue.global().async { [self] in
            do {
                let a = try stub.respond(seen)
                let response = HTTPURLResponse(url: url, statusCode: a.status, httpVersion: "HTTP/1.1", headerFields: a.headers)!
                client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(a.body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            } catch {
                client?.urlProtocol(self, didFailWithError: error)
            }
        }
    }
    override func stopLoading() {}
}

let testK = "2f6c1d0a-5b7e-4c8a-9d3f-1a2b3c4d5e6f"
/// Differs from K on purpose: a purchase must carry the mark the server gave, not K.
let testMark = "9a8b7c6d-1111-4222-8333-444455556666"
let slot = "AbCdEfGhIjKlMnOpQrSt_-"

/// A value shared between the test and the stub's thread.
final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T
    init(_ value: T) { stored = value }
    var value: T { get { lock.withLock { stored } } set { lock.withLock { stored = newValue } } }
    func append<E>(_ element: E) where T == [E] { lock.withLock { stored.append(element) } }
}

func receiptIds(_ seen: Stub.Seen) -> [String] {
    ((seen.json["receipts"] as? [[String: String]]) ?? []).compactMap { $0["transactionId"] }
}

func resultsJSON(_ results: [String]) -> String { "[" + results.map { #"{"result":"\#($0)"}"# }.joined(separator: ",") + "]" }
/// The same result for every receipt of the request.
func resultsJSON(_ seen: Stub.Seen, _ result: String = "attached") -> String { resultsJSON(Array(repeating: result, count: receiptIds(seen).count)) }

func signinJSON(results: String = "[]") -> String { """
{"pass":"pass-1","k":"\(testK)","purchaseMark":"\(testMark)","entitlements":[{"productId":"monthly","kind":"subscription","store":"apple","expiresAt":"2026-12-01T00:00:00.000Z"}],"credited":[{"purchaseId":"p1","productId":"coins","quantity":3}],"receiptResults":\(results)}
""" }
func receiptJSON(results: String = "[]") -> String { """
{"pass":"pass-2","entitlements":[{"productId":"unlock","kind":"one_time","store":"apple"}],"credited":[],"receiptResults":\(results)}
""" }

/// Answers like the server for the paths the tests use; every receipt is "attached" unless extra says otherwise.
func serverStub(extra: @escaping @Sendable (Stub.Seen) throws -> Stub.Answer? = { _ in nil }) -> Stub {
    Stub { seen in
        if let a = try extra(seen) { return a }
        switch seen.path {
        case "signin/nonce": return .init(body: #"{"nonce":"server-nonce","expiresAt":"2026-11-20T00:05:00.000Z"}"#)
        case "signin": return .init(body: signinJSON(results: resultsJSON(seen)))
        case "receipt": return .init(body: receiptJSON(results: resultsJSON(seen)))
        case "handoff/approve": return .init(body: #"{"slotId":"\#(slot)","deviceLabel":"Windows PC","checkNumber":"42"}"#)
        case "handoff/confirm": return .init(body: #"{"issuedPassId":"pid-new"}"#)
        default: return .init(body: #"{"ok":true}"#)
        }
    }
}

func signedInClient(_ stub: Stub, store: PassStore = InMemoryPassStore()) async throws -> LoginBillingClient {
    let client = try LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
    try await client.signIn(idToken: "id-token", nonce: "raw-nonce")
    return client
}

/// A transaction that only records when it is finished.
func pendingReceipts(_ ids: [String], finished: Locked<[String]>) -> [PendingReceipt] {
    ids.map { id in PendingReceipt(receipt: Receipt(transactionId: id), finish: { finished.append(id) }) }
}

/// A store whose reads or writes of chosen accounts fail, like a locked or damaged Keychain.
final class FlakyStore: PassStore, @unchecked Sendable {
    let inner = InMemoryPassStore()
    let failReads = Locked<Set<String>>([])
    let failWrites = Locked<Set<String>>([])
    func read(_ account: String) throws -> Data? {
        if failReads.value.contains(account) { throw LoginBillingError(code: "keychain", status: -25308) }
        return try inner.read(account)
    }
    func write(_ account: String, _ data: Data) throws {
        if failWrites.value.contains(account) { throw LoginBillingError(code: "keychain", status: -25308) }
        try inner.write(account, data)
    }
    func delete(_ account: String) throws { try inner.delete(account) }
}

/// Holds a stub's answer until the test lets it go: the test acts on the client while that request is on its way.
final class Gate: @unchecked Sendable {
    private let arrived = Locked(false)
    private let released = DispatchSemaphore(value: 0)
    /// On the stub's thread.
    func hold() { arrived.value = true; released.wait() }
    func arrival() async { while !arrived.value { try? await Task.sleep(nanoseconds: 2_000_000) } }
    func open() { released.signal() }
}
