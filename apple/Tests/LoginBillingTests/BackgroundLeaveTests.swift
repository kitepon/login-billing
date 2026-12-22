import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// 0.31.13 F10: another account's sign-in does not wait for the server's answer to the old key's leave: signed before the switch, sent in the background.
@Suite struct BackgroundLeaveTests {
    @Test func aSlowLeaveNeverHoldsTheSwitchAndStillSignsWithTheOldKey() async throws {
        let gate = DispatchSemaphore(value: 0), stub = Stub { _ in _ = gate.wait(timeout: .now() + 8); return .init(body: "{}") }
        let keys = DeviceKeys(store: InMemoryPassStore())
        let (client, _, old) = try await KeyholeClientTests.make(stub, keys: keys)
        let started = Date()
        let new = try await keys.use(provider: "apple", subject: "b", leave: { try await client.leave() })
        #expect(Date().timeIntervalSince(started) < 4, "the switch waited for the server")
        #expect(try new != old && keys.publicKey() == new)
        await until { !stub.seen.isEmpty }
        gate.signal()
        #expect(stub.seen.map(\.path) == ["keys/leave"])
        #expect(try KeyholeClientTests.parse(try #require(stub.seen.first?.keyHeader)).k == old)
        #expect(try keys.publicKey() == new)
    }

    /// A product's leave that goes to a detached task loses the switch mark: it is awaited as before, and never meets the new key.
    @Test func aLeaveFromADetachedTaskNeverTouchesTheNewKey() async throws {
        let stub = Stub { _ in .init(body: "{}") }, keys = DeviceKeys(store: InMemoryPassStore())
        let (client, _, old) = try await KeyholeClientTests.make(stub, keys: keys)
        let new = try await keys.use(provider: "apple", subject: "b", leave: { try await Task.detached { try await client.leave() }.value })
        #expect(try KeyholeClientTests.parse(try #require(stub.seen.first?.keyHeader)).k == old)
        #expect(try new != old && keys.publicKey() == new)
    }
}

/// Waits (at most 30 s) for what a background task does.
func until(_ done: () -> Bool) async {
    for _ in 0..<3000 where !done() { try? await Task.sleep(nanoseconds: 10_000_000) }
}
