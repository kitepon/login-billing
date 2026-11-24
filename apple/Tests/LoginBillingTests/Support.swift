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

/// A value shared between the test and the stub's thread.
final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T
    init(_ value: T) { stored = value }
    var value: T { get { lock.withLock { stored } } set { lock.withLock { stored = newValue } } }
    func append<E>(_ element: E) where T == [E] { lock.withLock { stored.append(element) } }
}
