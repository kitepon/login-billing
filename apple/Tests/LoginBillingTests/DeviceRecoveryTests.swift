import Foundation
import Testing
@testable import LoginBilling

@Suite
struct DeviceRecoveryTests {
    @Test(arguments: ["google", "apple"])
    func existingChildRecoversAndAdmitsAReplacementUsingACode(_ provider: String) async throws {
        let w = try World()
        defer { w.stop() }
        let origin = try #require(URL(string: w.base + "/p/"))
        func device() throws -> (DeviceKeys, KeyholeClient) {
            let keys = DeviceKeys(store: InMemoryPassStore())
            return (keys, try KeyholeClient(origin: origin, appId: E2E.appId, keys: keys))
        }
        let (oldKey, old) = try device()
        let (childKey, child) = try device()
        let (siblingKey, sibling) = try device()
        let (legacyKey, legacy) = try device()
        _ = try await oldKey.use(provider: provider, subject: "acct-1", leave: {})
        let entry = try await old.start().entry
        if provider == "apple" {
            let legacyPub = try await legacyKey.use(provider: provider, subject: "acct-1", leave: {})
            #expect(try await w.post("/test/legacy", ["entry": entry, "key": legacyPub]).0 == 200)
            #expect(try await legacy.me().role == .parent)
        }
        let childPub = try await childKey.use(provider: provider, subject: "acct-1", leave: {})
        let siblingPub = try await siblingKey.use(provider: provider, subject: "acct-1", leave: {})
        for (key, client) in [(childPub, child), (siblingPub, sibling)] {
            let add = try Keyholes.signAdd(appId: E2E.appId, key: key, role: .child, keys: oldKey)
            #expect(try await client.sendAdd(add).entry == entry)
        }
        let sub = Locked("wrong-account")
        let clock = Locked(Date())
        let form = LF.device(sub: sub, clock: clock, keyholes: try LocalKeyholes(appId: E2E.appId, keys: childKey))
        #expect(await errorCode { _ = try await form.recoverParent(provider, using: child) } == "other_account")
        #expect(try await child.me().role == .child)
        #expect(try childKey.publicKey() == childPub)
        #expect(try await form.keptSignIn() == nil)

        sub.value = "acct-1"
        // SEC-293: overtaken by a sign-out during the sheet: no recovery, nothing kept, and a request switches no key
        let spare = DeviceKeys(store: InMemoryPassStore())
        for (keys, recovering) in [(childKey, true), (spare, false)] {
            let box = Locked<LocalForm?>(nil)
            let late = LF.device(clock: clock, keyholes: try LocalKeyholes(appId: E2E.appId, keys: keys), jwks: { _ in try? await box.value?.signOutLocal(); return LF.idp.jwks })
            box.value = late
            #expect(await errorCode {
                if recovering { _ = try await late.recoverParent(provider, using: child) } else { _ = try await late.makeRequest(provider: provider) }
            } == "request_gone")
            #expect(try await late.keptSignIn() == nil)
        }
        #expect(try await child.me().role == .child)
        #expect(try spare.publicKey() == nil)
        #expect(try await form.recoverParent(provider, using: child) == KeyholeEntry(entry: entry, role: .parent))
        #expect(try childKey.publicKey() == childPub)
        // 1.71: the checked sign-in is kept; already parent with that account kept returns with no sheet (another account's sheet would fail)
        let own = LocalSignIn(provider: provider, account: DeviceKeys.accountHash(provider: provider, subject: "acct-1"))
        #expect(try await form.keptSignIn() == own)
        sub.value = "wrong-account"
        #expect(try await form.recoverParent(provider, using: child) == KeyholeEntry(entry: entry, role: .parent))
        sub.value = "acct-1"
        // 1.71: a device promoted before this repair (server shows parent, nothing kept) keeps it from the fresh check
        try await form.signOutLocal()
        #expect(try await form.keptSignIn() == nil)
        #expect(try await form.recoverParent(provider, using: child) == KeyholeEntry(entry: entry, role: .parent))
        #expect(try await form.keptSignIn() == own)
        #expect(try await sibling.me() == KeyholeEntry(entry: entry, role: .child))
        #expect(await errorCode { _ = try await old.me() } == "not_signed_in")
        if provider == "apple" { #expect(await errorCode { _ = try await legacy.me() } == "not_signed_in") }

        let (replacementKey, replacement) = try device()
        let replacementForm = LF.device(clock: clock, keyholes: try LocalKeyholes(appId: E2E.appId, keys: replacementKey))
        let request = try await replacementForm.makeRequest(provider: provider)
        defer { request.close() }
        #expect(request.code == nil)
        let code = try await request.boundCode()
        let fields = try LocalCode.parse(code, allow: LF.allow)
        let asked = Locked(false)
        for (key, role) in [(fields.deviceKey, "parent"), (try oldKey.publicKey(), "child")] {
            let altered = try #require(LocalCode.make(parentAppId: E2E.appId, id: fields.qr.id, key: fields.qr.key,
                addresses: fields.qr.addresses, port: fields.qr.port, token: fields.token,
                deviceKey: key, role: role, wantingAppId: E2E.appId))
            #expect(await errorCode {
                _ = try await form.answerReplacementCode(altered) { _ in asked.value = true; return true }
            } == "other_request")
            #expect(await errorCode {
                _ = try await form.answer(qr: altered, confirm: { _ in asked.value = true; return true })
            } == "other_request")
        }
        #expect(!asked.value)
        let waiting = Task { try await request.awaitOutcome() }
        waiting.cancel()
        do {
            _ = try await waiting.value
            Issue.record("the cancelled waiter returned an outcome")
        } catch is CancellationError {}
        let reply = try await form.answerReplacementCode(code) { $0 == .child }
        let link = try #require(reply)
        let result = try await replacementForm.take(link)
        #expect(result.joined && result.paid == nil)
        #expect(try await request.awaitOutcome().add?.key == result.add?.key)
        #expect(await errorCode { _ = try await replacementForm.take(link) } == "request_gone")
        let add = try #require(result.add)
        #expect(add.signer == childPub)
        #expect(add.key == (try replacementKey.publicKey()))
        #expect(try await replacement.sendAdd(add) == KeyholeEntry(entry: entry, role: .child))
    }
}
