import Foundation
@testable import LoginBilling

/// A canned server: each test gets its own host, so tests can run in parallel.
final class Stub: @unchecked Sendable {
    struct Seen: @unchecked Sendable {
        let path: String
        let authorization: String?
        let json: [String: Any]
        let rawBody: String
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
        let seen = Stub.Seen(path: String(url.path.dropFirst(prefix.count)), authorization: request.value(forHTTPHeaderField: "Authorization"), json: json, rawBody: String(decoding: body, as: UTF8.self))
        stub.record(seen)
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
    override func stopLoading() {}
}

let testK = "2f6c1d0a-5b7e-4c8a-9d3f-1a2b3c4d5e6f"
let slot = "AbCdEfGhIjKlMnOpQrSt_-"

let signinJSON = """
{"pass":"pass-1","k":"\(testK)","purchaseMark":"\(testK)","entitlements":[{"productId":"monthly","kind":"subscription","store":"apple","expiresAt":"2026-12-01T00:00:00.000Z"}],"credited":[{"purchaseId":"p1","productId":"coins","quantity":3}]}
"""
let receiptJSON = """
{"pass":"pass-2","entitlements":[{"productId":"unlock","kind":"one_time","store":"apple"}],"credited":[]}
"""

/// Answers like the server for the paths the tests use.
func serverStub(extra: @escaping @Sendable (Stub.Seen) throws -> Stub.Answer? = { _ in nil }) -> Stub {
    Stub { seen in
        if let a = try extra(seen) { return a }
        switch seen.path {
        case "signin": return .init(body: signinJSON)
        case "receipt": return .init(body: receiptJSON)
        case "handoff/approve": return .init(body: #"{"slotId":"\#(slot)","deviceLabel":"Windows PC","checkNumber":"42"}"#)
        case "handoff/confirm": return .init(body: #"{"issuedPassId":"pid-new"}"#)
        default: return .init(body: #"{"ok":true}"#)
        }
    }
}

func signedInClient(_ stub: Stub, store: PassStore = InMemoryPassStore()) async throws -> LoginBillingClient {
    let client = LoginBillingClient(baseURL: stub.baseURL, store: store, configuration: stub.configuration)
    try await client.signIn(idToken: "id-token", nonce: "raw-nonce", receipts: [])
    return client
}
