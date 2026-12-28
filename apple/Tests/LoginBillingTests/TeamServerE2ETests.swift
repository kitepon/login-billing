import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// r39b: the Swift TeamClient against the REAL team server (js/e2e/team-server.mjs: createTeams on MemoryTeamStore, keyWindow, a test JWKS for the provider path),
/// launched by each test with node. Needs node (LB_NODE, else the PATH) and js/dist (`cd js && npm ci && npm run build`); without them these tests fail. Loopback only: the Local Network permission is not involved.
enum E2E {
    static let appId = "dev.example.app"
    static let root: URL = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "js/e2e/team-server.mjs").path) { dir.deleteLastPathComponent() }
        return dir
    }()
    static let node: String? = {
        let environment = ProcessInfo.processInfo.environment
        let candidates = environment["LB_NODE"].map { [$0] } ?? (environment["PATH"] ?? "").split(separator: ":").map { $0 + "/node" }
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }()
}

final class SkewClock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset: Int64 = 0
    func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) + lock.withLock { offset } }
    func advance(_ ms: Int64) { lock.withLock { offset += ms } }
}

/// One running test server and the devices that talk to it.
final class World: @unchecked Sendable {
    let process = Process()
    let stdin = Pipe()
    let base: String
    let clock = SkewClock()
    let session = URLSession(configuration: .ephemeral)

    init() throws {
        let out = Pipe()
        guard let node = E2E.node, FileManager.default.fileExists(atPath: E2E.root.appending(path: "js/dist/server/index.js").path) else {
            throw LoginBillingError(code: "e2e_needs_node_and_js_dist")
        }
        process.executableURL = URL(fileURLWithPath: node)
        process.arguments = [E2E.root.appending(path: "js/e2e/team-server.mjs").path]
        process.standardInput = stdin
        process.standardOutput = out
        try process.run()
        // the first line the server prints names its port
        var line = Data()
        while !line.contains(10) { let chunk = out.fileHandleForReading.availableData; if chunk.isEmpty { break }; line.append(chunk) }
        guard let o = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any], let origin = o["origin"] as? String else { throw LoginBillingError(code: "e2e_server_failed") }
        base = origin
    }

    func stop() { try? stdin.fileHandleForWriting.close(); process.terminate(); process.waitUntilExit() }

    // ---- the test server's own routes

    @discardableResult
    func post(_ path: String, _ body: [String: Any]) async throws -> (Int, [String: Any]) {
        var r = URLRequest(url: URL(string: base + path)!)
        r.httpMethod = "POST"
        r.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: r)
        return ((response as! HTTPURLResponse).statusCode, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
    }
    func token(_ sub: String, _ nonce: String, provider: String = "google") async throws -> String { try await post("/test/token", ["provider": provider, "sub": sub, "nonce": nonce]).1["token"] as! String }
    func advance(_ ms: Int64) async throws { try await post("/test/clock", ["advanceMs": ms]); clock.advance(ms) }
    func count(_ prefix: String) async throws -> Int {
        let (data, _) = try await session.data(from: URL(string: base + "/test/count?prefix=" + prefix)!)
        return ((try JSONSerialization.jsonObject(with: data)) as! [String: Any])["n"] as! Int
    }
    func qr(_ team: String, _ secret: String) async throws -> (Int, [String: Any]) { try await post("/p/team/qr", ["team": team, "invite": secret]) }
    func link(_ team: String, _ inv: TeamInvite) async throws -> String {
        let (s, b) = try await qr(team, inv.secret)
        #expect(s == 200)
        return "https://login-billing.kitepon.dev/join/\(E2E.appId)#lbt1:\(team).\(b["q"] as! String)"
    }

    struct Device { let client: TeamClient; let store: ListStore }
    func device() throws -> Device {
        let store = ListStore(), clock = self.clock
        return Device(client: try TeamClient(origin: URL(string: base + "/p/")!, appId: E2E.appId, store: store, session: nil, clock: { clock.now() }), store: store)
    }
    func google(_ sub: String) -> TeamProof { .provider(.google, signIn: { [self] nonce in try await token(sub, nonce) }) }

    /// A paid team: a representative, the team id and one invite.
    func paidTeam() async throws -> (Device, String, TeamInvite) {
        let alice = try device()
        let team = try await alice.client.create("Alice", proof: .password(E2E.pw)).team
        let inv = try await alice.client.invite(team)
        let wrote = try await alice.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(clock.now() + 31 * 86_400_000) / 1000))
        #expect(wrote)
        return (alice, team, inv)
    }
}
extension E2E { static let pw = "correct horse battery"; static let pw2 = "another long password" }

func errorCode(_ f: () async throws -> Void) async -> String {
    do { try await f(); return "none" } catch let e as LoginBillingError { return e.code } catch { return "other:\(error)" }
}

@Suite
struct TeamServerE2ETests {
    @Test func replacesAnExistingAppleMemberDeviceWithoutALiveInviteAndCanCancelRemoval() async throws {
        let w = try World()
        defer { w.stop() }
        let old = try w.device().client
        let proof = TeamProof.provider(.apple, signIn: { nonce in try await w.token("same-account", nonce, provider: "apple") })
        let joined = try await old.create("Alice", proof: proof)
        let invite = try await old.invite(joined.team)
        try await old.revokeInvite(joined.team, id: invite.id)
        #expect(try await old.listInvites(joined.team).isEmpty)

        let fresh = try w.device().client
        let recovered = try await fresh.recoverSponsored(joined.team, name: "Alice", proof: proof,
            authorize: { key in try await old.authorizeReplacement(joined.team, key: key) }, removeOthers: true)
        #expect(recovered.entry == joined.entry)
        #expect(try await fresh.me(joined.team).role == .representative)
        #expect(try await old.me(joined.team).entry == joined.entry)
        try await old.cancelRecovery(joined.team, proof: proof)
        try await w.advance(73 * 3_600_000)
        #expect(await errorCode { _ = try await fresh.me(joined.team) } == "not_signed_in")
        #expect(try await old.me(joined.team).entry == joined.entry)
    }

    @Test func aSelfOnlyDeviceAddLinkRecoversAndNeverJoins() async throws {
        let w = try World()
        defer { w.stop() }
        let old = try w.device().client
        let proof = TeamProof.provider(.apple, signIn: { nonce in try await w.token("same-account", nonce, provider: "apple") })
        let joined = try await old.create("Alice", proof: proof)
        let link = "https://app.example.com/add#lbs1:\(joined.team).\(try await old.authorizeReplacement(joined.team))"
        let fresh = try w.device().client
        #expect(await errorCode { _ = try await fresh.join(link, name: "Alice", proof: proof) } == "qr_invalid")
        #expect(try await fresh.recover(link, name: "Alice", proof: proof).entry == joined.entry)
        #expect(try await fresh.me(joined.team).entry == joined.entry)
        let another = try w.device().client
        #expect(await errorCode { _ = try await another.recover(link, name: "Alice", proof: proof) } == "replacement_invalid")
    }

    @Test func createInviteAndQrThenJoinByTheQrAndByTheSamePhoneLink() async throws {
        let w = try World(); defer { w.stop() }
        let alice = try w.device()
        let created = try await alice.client.create("Alice", proof: .password(E2E.pw))
        let team = created.team
        #expect(created.role == .representative)
        #expect(try await alice.client.me(team).writable == false)
        let inv = try await alice.client.invite(team)
        #expect(try await w.qr(team, inv.secret).1["error"] as? String == "team_not_paid", "no QR while unpaid")
        #expect(try await alice.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(w.clock.now() + 31 * 86_400_000) / 1000)))
        let me = try await alice.client.me(team)
        #expect(me.writable); #expect(me.until != nil); #expect(alice.client.verifyUntil(me))
        // by the QR: a password; by the same-phone link (the same text, made from another q): a provider token
        let bob = try w.device()
        #expect(try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2)).role == .member)
        let carol = try w.device()
        #expect(try await carol.client.join(try await w.link(team, inv), name: "Carol", proof: w.google("sub-carol")).role == .member)
        #expect(try await bob.client.me(team).role == .member)
        #expect(try await alice.client.listInvites(team).count == 1)
        #expect(await errorCode { _ = try await w.device().client.join(try await w.link(team, inv), name: "bob", proof: .password(E2E.pw2)) } == "name_taken")
        let old = try await w.link(team, inv)
        try await w.advance(601_000)
        #expect(await errorCode { _ = try await w.device().client.join(old, name: "Dave", proof: .password(E2E.pw2)) } == "qr_expired")
    }

    @Test func recoverByPasswordAndByProviderTokenAndAWrongProofIsRefused() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); _ = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        let carol = try w.device(); _ = try await carol.client.join(try await w.link(team, inv), name: "Carol", proof: w.google("sub-carol"))
        let bob2 = try w.device()
        #expect(try await bob2.client.recover(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2)).team == team)
        #expect(try await bob2.client.me(team).role == .member)
        let carol2 = try w.device()
        _ = try await carol2.client.recover(try await w.link(team, inv), name: "Carol", proof: w.google("sub-carol"))
        #expect(try await carol2.client.me(team).role == .member)
        #expect(await errorCode { _ = try await w.device().client.recover(try await w.link(team, inv), name: "Bob", proof: .password("wrong password!!")) } == "recover_failed")
        #expect(await errorCode { _ = try await w.device().client.recover(try await w.link(team, inv), name: "Carol", proof: w.google("another-sub")) } == "recover_failed")
        #expect(await errorCode { _ = try await w.device().client.recover(try await w.link(team, inv), name: "Nobody", proof: .password(E2E.pw2)) } == "recover_failed")
        #expect(try await alice.client.me(team).role == .representative)
    }

    @Test func cancelRecoveryByTheOlderKeyRemovesTheRecoveredDevice() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); _ = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        let thief = try w.device()
        _ = try await thief.client.recover(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        #expect(try await thief.client.me(team).role == .member)
        #expect(await errorCode { _ = try await thief.client.cancelRecovery(team, proof: .password("a thief's password")) } == "not_allowed")
        _ = try await bob.client.cancelRecovery(team, proof: .password("a new long password"))
        #expect(await errorCode { _ = try await thief.client.me(team) } == "not_signed_in")
        #expect(try await bob.client.me(team).role == .member)
        #expect(await errorCode { _ = try await w.device().client.recover(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2)) } == "recover_failed")
        let again = try w.device()
        _ = try await again.client.recover(try await w.link(team, inv), name: "Bob", proof: .password("a new long password"))
        #expect(try await again.client.me(team).role == .member)
        _ = try await bob.client.rekey(team, proof: .password("yet another long one"))
        #expect(await errorCode { _ = try await w.device().client.recover(try await w.link(team, inv), name: "Bob", proof: .password("a new long password")) } == "recover_failed")
        #expect(try await alice.client.me(team).role == .representative)
    }

    @Test func recoverWithRemoveOthersHoldsTheLostDeviceForTheHoldAndThenRemovesItUnlessCancelled() async throws {
        let w = try World(); defer { w.stop() }
        let (_, team, inv) = try await w.paidTeam()
        let lost = try w.device(); _ = try await lost.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        let fresh = try w.device()
        _ = try await fresh.client.recover(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2), removeOthers: true)
        #expect(try await fresh.client.me(team).role == .member)
        #expect(try await lost.client.me(team).role == .member, "the lost device is still in during the hold")
        try await w.advance(71 * 3_600_000)
        #expect(try await lost.client.me(team).role == .member)
        try await w.advance(2 * 3_600_000) // 73 hours after the recovery
        #expect(await errorCode { _ = try await lost.client.me(team) } == "not_signed_in", "the hold has passed: the lost device is out")
        #expect(try await fresh.client.me(team).role == .member, "the device that asked stays")
        // a recovery with removeOthers that the older device cancels first: nothing is removed, the recovered key goes
        let lost2 = try w.device(); _ = try await lost2.client.join(try await w.link(team, inv), name: "Carol", proof: .password("a third long password"))
        let thief = try w.device()
        _ = try await thief.client.recover(try await w.link(team, inv), name: "Carol", proof: .password("a third long password"), removeOthers: true)
        _ = try await lost2.client.cancelRecovery(team, proof: .password("a new long password"))
        try await w.advance(80 * 3_600_000)
        #expect(try await lost2.client.me(team).role == .member, "the older device kept its place")
        #expect(await errorCode { _ = try await thief.client.me(team) } == "not_signed_in", "the recovered key was removed by the cancel")
    }

    private func ownRoute(_ w: World, _ header: String?, body: Data = Data("{}".utf8)) async throws -> (Int, [String: Any]) {
        var r = URLRequest(url: URL(string: w.base + "/p/own")!)
        r.httpMethod = "POST"; r.httpBody = body
        if let header { r.setValue(header, forHTTPHeaderField: "Login-Billing-Key") }
        let (data, response) = try await w.session.data(for: r)
        return ((response as! HTTPURLResponse).statusCode, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
    }

    @Test func aProductRouteSignedWithHeaderIsCheckedByTeamsVerifyAndATimeOffIsCorrectedByUseServerTime() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); _ = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        let url = URL(string: w.base + "/p/own")!
        let (s, v) = try await ownRoute(w, try alice.client.header(team, method: "POST", url: url, body: Data("{}".utf8)))
        #expect(s == 200); #expect(v["team"] as? String == team); #expect(v["role"] as? String == "representative")
        #expect(try await ownRoute(w, try bob.client.header(team, method: "POST", url: url, body: Data("{}".utf8))).1["role"] as? String == "member")
        #expect(try alice.client.header(team, method: "POST", url: URL(string: "https://elsewhere.example/p/own")!) == nil, "another origin")
        #expect(try alice.client.header("ZZZZZZZZZZZZZZZZZZZZZZ", method: "POST", url: url) == nil, "no key of that team")
        // the server's clock moves an hour: the header is time_off with the server's now; after useServerTime the next header is taken
        try await w.post("/test/clock", ["advanceMs": 3_600_000])
        let (s2, e) = try await ownRoute(w, try alice.client.header(team, method: "POST", url: url, body: Data("{}".utf8)))
        #expect(s2 == 401); #expect(e["error"] as? String == "time_off")
        alice.client.useServerTime((e["now"] as! NSNumber).int64Value)
        let (s3, again) = try await ownRoute(w, try alice.client.header(team, method: "POST", url: url, body: Data("{}".utf8)))
        #expect(s3 == 200); #expect(again["team"] as? String == team)
    }

    @Test func aMigratedMemberClaimsItsPlaceByPasswordAndByProviderTokenAndTheMigrationDateCounts() async throws {
        let w = try World(); defer { w.stop() }
        let team = Binding.b64u(Data(repeating: 0x42, count: 16))
        let (ms, mb) = try await w.post("/test/migrate", ["team": team, "days": 30, "names": [["Alice", "representative"], ["Bob", "member"], ["Carol", "member"]]])
        #expect(ms == 200)
        let ids = Dictionary(uniqueKeysWithValues: (mb["members"] as! [[String: Any]]).map { ($0["name"] as! String, $0["member"] as! String) })
        func ticket(_ name: String) async throws -> String { try await w.post("/test/ticket", ["team": team, "name": name]).1["ticket"] as! String }
        let alice = try w.device()
        let a = try await alice.client.claim(team, ticket: try await ticket("Alice"), name: "Alice", proof: .password(E2E.pw))
        #expect(a.entry == ids["Alice"]); #expect(a.role == .representative)
        let me = try await alice.client.me(team)
        #expect(me.until?.source == "migration"); #expect(me.writable)
        #expect(alice.client.verifyUntil(me), "the migration date is the operator's statement")
        #expect(me.members?.count == 3); #expect(me.members?.filter { $0.role != .representative }.allSatisfy { !$0.claimed } == true)
        let bob = try w.device()
        #expect(try await bob.client.claim(team, ticket: try await ticket("Bob"), name: "Bob", proof: w.google("sub-bob")).entry == ids["Bob"])
        let spent = try await ticket("Carol")
        _ = try await w.device().client.claim(team, ticket: spent, name: "Carol", proof: .password("a third long password"))
        #expect(await errorCode { _ = try await w.device().client.claim(team, ticket: spent, name: "Carol", proof: .password("a third long password")) } == "ticket_invalid")
        #expect(await errorCode { _ = try await w.device().client.claim(team, ticket: Binding.b64u(Data(repeating: 0x07, count: 16)), name: "Alice", proof: .password(E2E.pw)) } == "ticket_invalid")
        // the claimed member recovers by its password like any member
        let inv = try await alice.client.invite(team)
        #expect(try await alice.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(w.clock.now() + 60 * 86_400_000) / 1000)))
        #expect(try await w.device().client.recover(try await w.link(team, inv), name: "Alice", proof: .password(E2E.pw)).team == team)
    }

    @Test func theFixedInviteUrlJoinsAndRecoversWithoutAQrBecauseTheClientFetchesQ() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let url = "https://app.example.com/join#lbi1:\(team).\(inv.secret)"
        let bob = try w.device()
        #expect(try await bob.client.join(url, name: "Bob", proof: .password(E2E.pw2)).role == .member)
        let bob2 = try w.device()
        #expect(try await bob2.client.recover(url, name: "Bob", proof: .password(E2E.pw2)).team == team)
        #expect(try await bob2.client.me(team).role == .member)
        let gone = try await alice.client.invite(team); try await alice.client.revokeInvite(team, id: gone.id)
        #expect(await errorCode { _ = try await w.device().client.join("https://app.example.com/join#lbi1:\(team).\(gone.secret)", name: "Carol", proof: .password("a third long password")) } == "invite_invalid")
        #expect(await errorCode { _ = try await w.device().client.join("https://app.example.com/join#lbi1:nonsense", name: "Dave", proof: .password(E2E.pw2)) } == "invite_invalid")
        try await w.advance(40 * 86_400_000)
        #expect(await errorCode { _ = try await w.device().client.join(url, name: "Erin", proof: .password(E2E.pw2)) } == "team_not_paid")
    }

    @Test func twoTeamsPaidByTwoSubscriptionsOfOneAccountWriteSeparateDatesAndAPurchaseWithoutTheTokenPaysNone() async throws {
        let w = try World(); defer { w.stop() }
        let rep = try w.device()
        let t1 = try await rep.client.create("Alice", proof: .password(E2E.pw)).team
        let t2 = try await rep.client.create("Alice", proof: .password(E2E.pw)).team
        #expect(rep.client.teamToken(t1) != rep.client.teamToken(t2))
        let day: Int64 = 86_400_000, now = w.clock.now()
        func d(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }
        let held = [TeamPurchase(appAccountToken: rep.client.teamToken(t1), expiration: d(now + 20 * day)), TeamPurchase(appAccountToken: nil, expiration: d(now + 50 * day))]
        #expect(try await rep.client.writeUntilIfDue(t1, purchases: held))
        #expect(try await rep.client.writeUntilIfDue(t2, purchases: held) == false, "a purchase without the token pays no team")
        #expect(try await rep.client.me(t2).until == nil)
        #expect(try await rep.client.writeUntilIfDue(t2, purchases: held + [TeamPurchase(appAccountToken: rep.client.teamToken(t2), expiration: d(now + 33 * day))]))
        let u1 = try await rep.client.me(t1).writableUntil!, u2 = try await rep.client.me(t2).writableUntil!
        #expect(abs(u1 - (now + 20 * day)) < 5_000 && abs(u2 - (now + 33 * day)) < 5_000, "each team has its own subscription's date")
    }

    @Test func untilIsWrittenByTheRepresentativeAndRefusedFromAMember() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); let bobIn = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        #expect(try await bob.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(w.clock.now() + 40 * 86_400_000) / 1000)) == false, "a member's device does not even try")
        // the server refuses a member's signed statement all the same
        let raw = try bob.store.read("team:" + hexLabel(team, bobIn.entry))!
        let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
        let issued = w.clock.now(), until = issued + 40 * 86_400_000, signer = Keyholes.publicKey(of: key)
        let text = ["lbk1", "until", E2E.appId, team, String(until), String(issued), signer].joined(separator: "\n")
        let body = try JSONSerialization.data(withJSONObject: ["until": until, "issued": issued, "signer": signer, "s": try Keyholes.sign(text, with: key)], options: .sortedKeys)
        let path = "/p/team/until", t = w.clock.now(), n = Keyholes.newNonce()
        var r = URLRequest(url: URL(string: w.base + path)!)
        r.httpMethod = "POST"; r.httpBody = body
        r.setValue(Keyholes.headerValue(key: signer, t: t, nonce: n, signature: try Keyholes.sign(Keyholes.requestText(appId: E2E.appId, key: signer, method: "POST", path: path, body: body, origin: w.base, t: t, nonce: n), with: key)), forHTTPHeaderField: "Login-Billing-Key")
        let (data, response) = try await w.session.data(for: r)
        #expect((response as! HTTPURLResponse).statusCode == 403)
        #expect(((try JSONSerialization.jsonObject(with: data)) as! [String: Any])["error"] as? String == "until_signer")
        // a lower date from the representative changes nothing; a later one is written
        let before = try await alice.client.me(team).writableUntil!
        #expect(try await alice.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(before - 86_400_000) / 1000)) == false)
        #expect(try await alice.client.me(team).writableUntil == before)
        #expect(try await alice.client.writeUntilIfDue(team, storeUntil: Date(timeIntervalSince1970: Double(before + 5 * 86_400_000) / 1000)))
        #expect(try await alice.client.me(team).writableUntil! > before)
    }

    @Test func aRecordSealedByOneOpensAtTheServerAndAtTheOtherClients() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); _ = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        #expect(try await alice.client.dataKeys(team) == [1]); #expect(try await bob.client.dataKeys(team) == [1])
        let rec = try alice.client.seal(team, context: "row-1", plain: Data("from alice".utf8))
        #expect(String(decoding: try bob.client.open(team, context: "row-1", record: rec), as: UTF8.self) == "from alice")
        let atServer = try await w.post("/test/open", ["team": team, "context": "row-1", "record": rec]).1["plain"] as! String
        #expect(String(decoding: Binding.fromB64u(atServer)!, as: UTF8.self) == "from alice")
        let fromServer = try await w.post("/test/seal", ["team": team, "context": "row-2", "plain": Binding.b64u(Data("from the server".utf8))]).1["record"] as! String
        #expect(String(decoding: try alice.client.open(team, context: "row-2", record: fromServer), as: UTF8.self) == "from the server")
        #expect(String(decoding: try bob.client.open(team, context: "row-2", record: fromServer), as: UTF8.self) == "from the server")
        #expect(await errorCode { _ = try bob.client.open(team, context: "another context", record: rec) } == "record_invalid")
    }

    @Test func removeRotatesTheKeyReSealMovesARecordAndLeaveAndDeleteEndTheTeam() async throws {
        let w = try World(); defer { w.stop() }
        let (alice, team, inv) = try await w.paidTeam()
        let bob = try w.device(); let bobIn = try await bob.client.join(try await w.link(team, inv), name: "Bob", proof: .password(E2E.pw2))
        let carol = try w.device(); let carolIn = try await carol.client.join(try await w.link(team, inv), name: "Carol", proof: .password("a third long password"))
        _ = try await alice.client.dataKeys(team)
        let old = try alice.client.seal(team, context: "row", plain: Data("kept".utf8))
        try await alice.client.setRole(team, member: carolIn.entry, role: .administrator)
        try await alice.client.setRole(team, member: carolIn.entry, role: .member)
        try await alice.client.remove(team, member: bobIn.entry)
        #expect(await errorCode { _ = try await bob.client.me(team) } == "not_signed_in")
        #expect(try await alice.client.dataKeys(team) == [1, 2]); #expect(try await carol.client.dataKeys(team) == [1, 2])
        let moved = try alice.client.reseal(team, context: "row", record: old)
        #expect(moved != old)
        #expect(String(decoding: try carol.client.open(team, context: "row", record: moved), as: UTF8.self) == "kept")
        #expect(await errorCode { _ = try await alice.client.leave(team) } == "last_representative")
        #expect(try await carol.client.leave(team) == false)
        #expect(await errorCode { _ = try await carol.client.me(team) } == "not_member", "the device forgot its key")
        #expect(try await alice.client.leave(team) == true)
        #expect(try await w.count("team:") == 0); #expect(try await w.count("member:") == 0); #expect(try await w.count("invite:") == 0)
        let solo = try w.device()
        let t2 = try await solo.client.create("Solo", proof: .password(E2E.pw)).team
        #expect(try await solo.client.deleteTeam(t2) == true)
        #expect(try await w.count("team:") == 0); #expect(try await w.count("name:") == 0)
        #expect(await errorCode { _ = try await solo.client.me(t2) } == "not_member")
    }
}
