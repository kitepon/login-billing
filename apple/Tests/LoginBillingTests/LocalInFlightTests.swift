import Foundation
import Testing
@testable import LoginBilling

/// Holds the first key fetch after `arm()` until `release()`, so a test can end a request in the middle of a reply's check.
final class KeyGate: @unchecked Sendable {
    private let lock = NSLock()
    private var armed = false, held = false, released = false
    func arm() { lock.withLock { armed = true } }
    func release() { lock.withLock { released = true } }
    var isHeld: Bool { lock.withLock { held } }
    func pass() async throws {
        let hold = lock.withLock { () -> Bool in if armed { armed = false; held = true; return true }; return false }
        guard hold else { return }
        while !lock.withLock({ released }) { try await Task.sleep(nanoseconds: 10_000_000) }
    }
}

/// SEC-152 (0.30.1): a reply that is being checked ends with its request. A sign-out, a close or the lifetime that comes while the pt is checked leaves no add, no outcome, no taken and nothing written.
@Suite struct LocalInFlightTests {
    enum End: String, CaseIterable, Sendable { case signOut, close, expiry }
    enum Kind: String, CaseIterable, Sendable { case none, refusedProof, paid }

    @Test(arguments: End.allCases, Kind.allCases) func aReplyBeingCheckedEndsWithItsRequest(_ end: End, _ kind: Kind) async throws {
        let (wantingKH, wantingPub) = try await LF.keyholes(.child), (signerKH, _) = try await LF.keyholes(.parent)
        let add = try Keyholes.signAdd(appId: LF.appId, key: wantingPub, role: .child, issued: LF.now, keys: signerKH.keys)
        let gate = KeyGate(), store = InMemoryPassStore()
        let wanting = LF.device(store: store, lifetime: end == .expiry ? 2 : 600, keyholes: wantingKH, jwks: { _ in try await gate.pass(); return LF.idp.jwks })
        try await wanting.signInLocal("google")
        let request = try await wanting.makeRequest(provider: "google")
        let outcome = Task { try await request.awaitOutcome() }
        let (channel, q, _) = try await LF.peer(request)
        let reply: LocalReply
        switch kind {
        case .none: reply = LF.reply(q, s: "none", jws: nil, add: add)
        case .refusedProof: reply = LF.reply(q, jws: LF.jws("another app"), add: add)
        case .paid: reply = LF.reply(q, add: add)
        }
        gate.arm()
        try await channel.send(LocalSeal.seal(JSONEncoder().encode(reply), key: q.key, id: q.id, direction: "reply"))
        for _ in 0..<500 where !gate.isHeld { try await Task.sleep(nanoseconds: 10_000_000) }
        #expect(gate.isHeld, "the reply is in the middle of its check")
        switch end {
        case .signOut: try await wanting.signOutLocal()
        case .close: request.close()
        case .expiry: try await Task.sleep(nanoseconds: 2_400_000_000)
        }
        gate.release()
        let code = await LF.code { _ = try await outcome.value }
        #expect(code == "request_gone" || code == "request_expired", "\(kind) while \(end): \(String(describing: code))")
        #expect(request.add == nil)
        let told = try? await channel.readFrame()
        #expect(told == nil, "the phone is never told taken")
        if end == .signOut { #expect(await wanting.paidUntil() == nil) }
    }
}
