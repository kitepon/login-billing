import Foundation
import Network

// The local form's sockets (contract 1.36 section 10): Network.framework only, on the local network, never on a public address.
// Product duty, not done here: NSLocalNetworkUsageDescription in the app's Info.plist (and, on a sandboxed Mac, the network server and client entitlements).

/// What the wanting device sends first (sealed "hello"): its own identity token, or nothing; with keyholes configured also its own key (k) and role (r) (contract 1.47).
struct LocalHello: Codable, Sendable { var v = 1; var t: String?; var k: String?; var r: String? }

/// The phone's sealed reply. Never printed whole: it holds a store proof and tokens.
public struct LocalReply: Codable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public var v = 1
    public var id: String
    public var s: String
    public var jws: String?
    public var data: String?
    public var sig: String?
    public var pt: String?
    /// 1.47: the parent phone's signed add statement for the wanting device's key; it never decides the reply (an add that does not parse reads as none).
    public var add: Add?
    public init(id: String, s: String, jws: String? = nil, data: String? = nil, sig: String? = nil, pt: String? = nil, add: Add? = nil) {
        self.id = id; self.s = s; self.jws = jws; self.data = data; self.sig = sig; self.pt = pt; self.add = add
    }
    private enum CodingKeys: String, CodingKey { case v, id, s, jws, data, sig, pt, add }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v); id = try c.decode(String.self, forKey: .id); s = try c.decode(String.self, forKey: .s)
        jws = try c.decodeIfPresent(String.self, forKey: .jws); data = try c.decodeIfPresent(String.self, forKey: .data)
        sig = try c.decodeIfPresent(String.self, forKey: .sig); pt = try c.decodeIfPresent(String.self, forKey: .pt)
        add = (try? c.decodeIfPresent(Add.self, forKey: .add)) ?? nil
    }
    public var description: String { "LocalReply(s: \(s))" }
    public var debugDescription: String { description }
}

/// The phone's first frame (sealed "open"): proves it holds the key before the listener says anything.
struct LocalOpen: Codable, Sendable { var v = 1 }

struct LocalTaken: Codable, Sendable { var v = 1; var taken = true }

/// Runs a body at most once: a state handler fires again and again.
final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func callAsFunction(_ body: () -> Void) { if lock.withLock({ defer { done = true }; return !done }) { body() } }
}

/// A flag a timer raises for the reader that it cancelled.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var on = false
    func raise() { lock.withLock { on = true } }
    var raised: Bool { lock.withLock { on } }
}

/// What the system said when it refused: the local network permission is the one that gets its own message (a DNS-SD policy error).
/// 1.61: it is told two ways: the DNS-SD policy error, and (TN3179) a TCP connect that waits with the path's unsatisfied reason localNetworkDenied (`reason`).
func localNetworkError(_ e: NWError, reason: NWPath.UnsatisfiedReason? = nil) -> LoginBillingError {
    // -65570 = kDNSServiceErr_PolicyDenied; the system reports a denied Local Network permission this way. Unproven without a device.
    if case .dns(let code) = e, code == -65570 { return LoginBillingError(code: "local_network_denied") }
    if reason == .localNetworkDenied { return LoginBillingError(code: "local_network_denied") }
    return LoginBillingError(code: "unreachable_same_wifi")
}

/// One TCP connection read and written in frames.
final class LocalChannel: @unchecked Sendable {
    let connection: NWConnection
    private static let queue = DispatchQueue(label: "dev.kitepon.loginbilling.local")
    init(_ connection: NWConnection) { self.connection = connection }

    /// Ready, or unreachable_same_wifi / local_network_denied; timeout seconds for this one address.
    static func connect(_ address: String, port: UInt16, timeout: TimeInterval) async throws -> LocalChannel {
        guard let p = NWEndpoint.Port(rawValue: port) else { throw LoginBillingError(code: "qr_invalid") }
        let connection = NWConnection(host: NWEndpoint.Host(address), port: p, using: .tcp)
        return try await withCheckedThrowingContinuation { continuation in
            let once = Once()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: once { continuation.resume(returning: LocalChannel(connection)) }
                // A refused connect sits in waiting and retries: for this form that is already "no".
                case .waiting(let e), .failed(let e): once { let reason = connection.currentPath?.unsatisfiedReason; connection.cancel(); continuation.resume(throwing: localNetworkError(e, reason: reason)) }
                case .cancelled: once { continuation.resume(throwing: LoginBillingError(code: "unreachable_same_wifi")) }
                default: break
                }
            }
            // 1.61: a connect the Local Network permission refuses waits with this reason; it fails at once as local_network_denied, never waits out the timeout
            connection.pathUpdateHandler = { path in
                if path.unsatisfiedReason == .localNetworkDenied { once { connection.cancel(); continuation.resume(throwing: LoginBillingError(code: "local_network_denied")) } }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { once { connection.cancel(); continuation.resume(throwing: LoginBillingError(code: "unreachable_same_wifi")) } }
        }
    }

    func read(_ count: Int) async throws -> Data {
        if count == 0 { return Data() }
        return try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, _ in
                if let data, data.count == count { continuation.resume(returning: data) } else { continuation.resume(throwing: LoginBillingError(code: "connection_closed")) }
            }
        }
    }

    /// The next frame's body; frame_too_long before it is read.
    func readFrame() async throws -> Data { try await read(LocalSeal.bodyLength(try await read(4))) }

    func send(_ frame: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: frame, completion: .contentProcessed { error in
                if error == nil { continuation.resume() } else { continuation.resume(throwing: LoginBillingError(code: "connection_closed")) }
            })
        }
    }

    func cancel() { connection.cancel() }

    /// 1.60: the next frame's body, or nil when `seconds` pass first (the connection is then cancelled); a peer that closes or fails is thrown, as in readFrame.
    func readFrame(within seconds: TimeInterval) async throws -> Data? {
        let late = Flag()
        let timer = Task { try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000)); if !Task.isCancelled { late.raise(); cancel() } }
        defer { timer.cancel() }
        do { return try await readFrame() } catch { if late.raised { return nil } else { throw error } }
    }

    /// Ends this connection after `seconds` unless the returned task is cancelled first.
    func deadline(_ seconds: TimeInterval) -> Task<Void, Never> {
        Task { try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000)); if !Task.isCancelled { cancel() } }
    }
}

/// What ended a request with a reply: one read from a connection (not yet checked), or (1.60) the answer of a return link that take already checked.
enum LocalDelivery: Sendable {
    case connection(LocalReply, LocalChannel)
    case returned(Result<LocalOutcome, Error>)
}

/// The wanting device's listener for one request: one listener on one port for every interface (0.22.1: macOS refuses a second address-bound NWListener on the same port, so
/// the QR lost every address but the first). A connection is taken only when its local address is one of the request's private addresses; any other is closed at once, before
/// anything is read. At most 8 connections, one reply taken, closed after its lifetime.
final class LocalServer: @unchecked Sendable {
    static let maxConnections = 8
    private let id: String
    private let key: Data
    private let hello: Data
    /// A connection whose first frame has not come, or does not open, within this many seconds is dropped (1.36 step 3b).
    private let openWait: TimeInterval
    private let queue = DispatchQueue(label: "dev.kitepon.loginbilling.local.server")
    private let lock = NSLock()
    private var listeners: [NWListener] = []
    /// The request's private addresses (the QR's): the only local addresses a connection is taken on.
    private var allowed: Set<String> = []
    private var channels: [ObjectIdentifier: LocalChannel] = [:]
    private var outcome: Result<LocalDelivery, LoginBillingError>?
    private var waiter: (id: UUID, continuation: CheckedContinuation<LocalDelivery, Error>)?
    private var claimed = false
    /// 1.60: a return link took the one claim (as a connection's reply does with closed) and its answer is still to come.
    private var returning = false
    private var closed = false
    private var ended: LoginBillingError?
    /// Called when the request ends without a taken reply (closed, expired); the form forgets the request.
    var onClose: @Sendable () -> Void = {}
    /// Tests only: runs once a reply is read, before it is delivered.
    var beforeDeliver: @Sendable () async -> Void = {}

    init(id: String, key: Data, hello: LocalHello, openWait: TimeInterval = 5) {
        self.id = id; self.key = key; self.openWait = openWait
        self.hello = (try? JSONEncoder().encode(hello)) ?? Data()
    }

    /// The port and the addresses that bound; the first failure of the first address is thrown, a later address that cannot bind is skipped.
    func start(addresses: [String], lifetime: TimeInterval) async throws -> (port: UInt16, bound: [String]) {
        guard !addresses.isEmpty else { throw LoginBillingError(code: "unreachable_same_wifi") }
        lock.withLock { allowed = Set(addresses.compactMap(Self.canonical)) }
        let listener: NWListener
        do { listener = try await listen() } catch { finish(LoginBillingError(code: "unreachable_same_wifi"), notify: false); throw error }
        guard let chosen = listener.port?.rawValue else { listener.cancel(); throw LoginBillingError(code: "unreachable_same_wifi") }
        lock.withLock { listeners.append(listener) }
        let bound = addresses // one listener serves every address, so none is left out
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(lifetime * 1_000_000_000))
            self?.finish(LoginBillingError(code: "request_expired"))
        }
        return (chosen, bound)
    }

    /// An address as one spelling: IPv4 dotted, IPv6 compressed lower case, an IPv4-mapped IPv6 address as its IPv4 form, no zone.
    static func canonical(_ text: String) -> String? {
        let bare = String(text.split(separator: "%", maxSplits: 1).first ?? "")
        if let v4 = IPv4Address(bare) { return v4.debugDescription }
        if let v6 = IPv6Address(bare) { return v6.asIPv4?.debugDescription ?? v6.debugDescription.split(separator: "%").first.map(String.init) }
        return nil
    }

    static func canonical(_ host: NWEndpoint.Host) -> String? {
        switch host {
        case .ipv4(let a): return a.debugDescription.split(separator: "%").first.map(String.init)
        case .ipv6(let a): return a.asIPv4?.debugDescription ?? a.debugDescription.split(separator: "%").first.map(String.init)
        default: return nil
        }
    }

    private func listen() async throws -> NWListener {
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { [weak self] connection in self?.take(connection) }
        return try await withCheckedThrowingContinuation { continuation in
            let once = Once()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: once { continuation.resume(returning: listener) }
                case .waiting(let e), .failed(let e): once { listener.cancel(); continuation.resume(throwing: localNetworkError(e)) }
                case .cancelled: once { continuation.resume(throwing: LoginBillingError(code: "unreachable_same_wifi")) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    /// 0.22.1: the connection is started, and served only once ready on one of the request's own addresses; any other local address is closed at once.
    private func take(_ connection: NWConnection) {
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else { return }
            switch state {
            case .ready:
                connection.stateUpdateHandler = nil
                let local = connection.currentPath?.localEndpoint.flatMap { endpoint -> String? in
                    if case .hostPort(let host, _) = endpoint { return Self.canonical(host) } else { return nil }
                }
                guard let local, self.lock.withLock({ self.allowed.contains(local) }) else { return connection.cancel() }
                self.admit(connection)
            case .failed, .cancelled: connection.stateUpdateHandler = nil; connection.cancel()
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + openWait) { if connection.state != .ready { connection.cancel() } } // never ready: dropped like a silent one
    }

    private func admit(_ connection: NWConnection) {
        let channel = LocalChannel(connection)
        let admitted = lock.withLock { () -> Bool in
            guard !closed, channels.count < Self.maxConnections else { return false }
            channels[ObjectIdentifier(channel)] = channel
            return true
        }
        guard admitted else { return connection.cancel() }
        Task { await serve(channel) }
    }

    /// open in (within openWait), hello out, then the reply in. A connection that fails any of these, or whose reply names another request, is dropped and the listener waits on.
    /// shortcut: after a valid open the connection waits as long as the request lives (the person may take minutes to confirm); only a key holder gets here.
    private func serve(_ channel: LocalChannel) async {
        do {
            let timer = channel.deadline(openWait)
            let opened = try LocalSeal.open(body: try await channel.readFrame(), key: key, id: id, direction: "open")
            timer.cancel()
            guard (try? JSONDecoder().decode(LocalOpen.self, from: opened))?.v == 1 else { throw LoginBillingError(code: "sealed_invalid") }
            try await channel.send(LocalSeal.seal(hello, key: key, id: id, direction: "hello"))
            let plain = try LocalSeal.open(body: try await channel.readFrame(), key: key, id: id, direction: "reply")
            let reply = try JSONDecoder().decode(LocalReply.self, from: plain)
            guard reply.v == 1, reply.id == id else { throw LoginBillingError(code: "sealed_invalid") }
            await beforeDeliver()
            deliver(reply, channel)
        } catch {
            lock.withLock { channels[ObjectIdentifier(channel)] = nil }
            channel.cancel()
        }
    }

    private func deliver(_ reply: LocalReply, _ channel: LocalChannel) {
        let (won, waiting): (Bool, CheckedContinuation<LocalDelivery, Error>?) = lock.withLock {
            guard !closed else { return (false, nil) }
            closed = true
            outcome = .success(.connection(reply, channel))
            return (true, takeWaiter())
        }
        // 1.38: only the winning call shuts the others down; a loser would cancel the winner's channel.
        guard won else { return channel.cancel() }
        shutdown(except: channel)
        waiting?.resume(returning: .connection(reply, channel))
    }

    /// 1.60: a reply that came in a return link (`sealed` = nonce || ciphertext || tag), opened under this request's key and claimed as a connection's reply is: the same single claim, so a reply
    /// that came first, a request that ended, or a second return is request_gone. sealed_invalid when it does not open; request_invalid when it is not a v 1 reply with an s; request_gone when it names another request.
    func claimReturn(_ sealed: Data) throws -> LocalReply {
        let plain = try LocalSeal.open(body: sealed, key: key, id: id, direction: "reply")
        guard let o = try? JSONSerialization.jsonObject(with: plain) as? [String: Any], o["v"] as? Int == 1, o["s"] is String else { throw LoginBillingError(code: "request_invalid") }
        guard o["id"] as? String == id else { throw LoginBillingError(code: "request_gone") }
        guard let reply = try? JSONDecoder().decode(LocalReply.self, from: plain) else { throw LoginBillingError(code: "request_invalid") }
        try lock.withLock {
            guard !closed else { throw LoginBillingError(code: "request_gone") }
            closed = true
            returning = true
        }
        shutdown(except: nil)
        return reply
    }

    /// 1.60: what take made of the claimed return, for the awaitPaid that waits or comes later: it answers the same.
    func answerReturn(_ result: Result<LocalOutcome, Error>) {
        let waiting: CheckedContinuation<LocalDelivery, Error>? = lock.withLock {
            outcome = .success(.returned(result))
            return takeWaiter()
        }
        waiting?.resume(returning: .returned(result))
    }

    /// 1.44 F2: the first error that ended this request (its lifetime, close, a sign-out) is kept also after a reply was delivered; settle runs write only while the request has not ended, under the same lock as finish, so the check and the write are one step.
    func settle(_ write: () throws -> Void) throws {
        try lock.withLock {
            if let ended { throw ended }
            try write()
        }
    }

    /// The request ends with this error unless it already ended (a taken reply ended it: nothing then); the first error is kept for settle either way.
    func finish(_ error: LoginBillingError, notify: Bool = true) {
        let (first, waiting): (Bool, CheckedContinuation<LocalDelivery, Error>?) = lock.withLock {
            if ended == nil { ended = error }
            guard !closed else { return (false, nil) }
            closed = true
            outcome = .failure(error)
            return (true, takeWaiter())
        }
        guard first else { return }
        shutdown(except: nil)
        waiting?.resume(throwing: error)
        if notify { onClose() }
    }

    private func shutdown(except keep: LocalChannel?) {
        let (l, c) = lock.withLock { (listeners, channels.values.filter { $0 !== keep }) }
        l.forEach { $0.cancel() }
        c.forEach { $0.cancel() }
    }

    /// The first sealed reply that opened from a connection; a second call, or a request that ended, throws.
    func firstReply() async throws -> (LocalReply, LocalChannel) {
        guard case .connection(let reply, let channel) = try await firstDelivery() else { throw LoginBillingError(code: "request_gone") }
        return (reply, channel)
    }

    /// Called under lock when a delivery or terminal error wins the wait.
    private func takeWaiter() -> CheckedContinuation<LocalDelivery, Error>? {
        guard let waiter else { return nil }
        self.waiter = nil
        claimed = true
        return waiter.continuation
    }

    /// A wait can be cancelled independently of the live request and its single reply.
    func firstDelivery() async throws -> LocalDelivery {
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let ready: Result<LocalDelivery, Error>? = lock.withLock {
                    if Task.isCancelled { return .failure(CancellationError()) }
                    if claimed || waiter != nil { return .failure(LoginBillingError(code: "request_gone")) }
                    if let outcome { claimed = true; return outcome.mapError { $0 as Error } }
                    if closed && !returning { return .failure(LoginBillingError(code: "request_gone")) }
                    waiter = (id, continuation)
                    return nil
                }
                if let ready { continuation.resume(with: ready) }
            }
        } onCancel: {
            let cancelled = lock.withLock {
                guard let waiter, waiter.id == id else { return nil as CheckedContinuation<LocalDelivery, Error>? }
                self.waiter = nil
                return waiter.continuation
            }
            cancelled?.resume(throwing: CancellationError())
        }
    }
}
