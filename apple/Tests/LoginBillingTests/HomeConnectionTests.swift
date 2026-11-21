import Foundation
import Testing
@testable import LoginBilling

/// The home calls (contract 1.21 section 9) against the shapes of vectors/home/sequence.json.
@Suite struct HomeConnectionTests {
    struct Proof: Equatable { let audience: String, nonce: String, ticketFor: String? }
    struct NoVectors: Error {}

    let queue = Locked<[Stub.Answer]>([])
    let stub: Stub
    let base: String
    let audience: String
    let store = InMemoryPassStore()
    let clock = Locked(Date(timeIntervalSince1970: 1_795_000_000))
    let proofs = Locked<[Proof]>([])
    let nextCode = Locked("CODE")
    let home: HomeConnection
    let steps: [[String: Any]]

    init() throws {
        let queue = self.queue
        // An empty queue is a dead connection.
        stub = Stub { _ in
            guard let a = queue.value.first else { throw URLError(.cannotConnectToHost) }
            queue.value.removeFirst()
            return a
        }
        base = "https://\(stub.host)/home/v1"
        audience = "https://\(stub.host)"
        let proofs = self.proofs, nextCode = self.nextCode, clock = self.clock
        home = HomeConnection(proveStart: { a, n, t in proofs.append(Proof(audience: a, nonce: n, ticketFor: t)); return nextCode.value },
                              store: store, reproveEvery: 7 * 86400, now: { clock.value }, configuration: stub.configuration)
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/home/sequence.json").path) {
            let up = dir.deletingLastPathComponent()
            if up == dir { throw NoVectors() }
            dir = up
        }
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/home/sequence.json"))) as? [String: Any]
        steps = json?["steps"] as? [[String: Any]] ?? []
    }

    func res(_ i: Int) -> [String: Any] { steps[i]["response"] as! [String: Any] }
    func resBody(_ i: Int) -> [String: Any] { res(i)["body"] as! [String: Any] }
    func req(_ i: Int) -> [String: Any] { steps[i]["request"] as! [String: Any] }
    func reqBody(_ i: Int) -> [String: Any] { req(i)["body"] as? [String: Any] ?? [:] }
    func answer(_ i: Int) -> Stub.Answer {
        Stub.Answer(status: res(i)["status"] as! Int, body: String(decoding: try! JSONSerialization.data(withJSONObject: resBody(i)), as: UTF8.self))
    }
    func enqueue(_ answers: Stub.Answer...) { queue.value.append(contentsOf: answers) }
    func str(_ o: [String: Any], _ k: String) -> String? { o[k] as? String }
    var record: String? { store.readString("home") }

    /// The request the part sent (the n-th seen) matches the vector's path, body keys and Authorization.
    func sameAs(_ n: Int, _ i: Int) {
        let s = stub.seen[n]
        #expect(s.path == req(i)["path"] as? String)
        var got = Set(s.json.keys)
        // ticketFor is optional on session/prove (docs/home-wire-v1.md); the part always sends it.
        if reqBody(i)["ticketFor"] == nil { got.remove("ticketFor") }
        #expect(got == Set(reqBody(i).keys))
        #expect(s.authorization == (req(i)["headers"] as? [String: String])?["authorization"])
    }

    func failure(_ op: () async throws -> Void) async -> LoginBillingError {
        do { try await op() } catch let e as LoginBillingError { return e } catch { Issue.record("not a LoginBillingError: \(error)") }
        Issue.record("expected a failure")
        return LoginBillingError(code: "none")
    }

    @discardableResult func connect() async throws -> HomeSession {
        nextCode.value = str(reqBody(2), "code")!
        enqueue(answer(1), answer(2))
        return try await home.connectHome(URL(string: base)!, kind: "android", setupCode: "swKIxK-8epw", ticketFor: "push-hash-1")
    }

    @Test func firstBindingThenReproveWhenDueThenA401DeletesTheRecord() async throws {
        let s = try await connect()
        #expect(s.sessionId == str(resBody(2), "sessionId"))
        sameAs(0, 1)
        sameAs(1, 2)
        let prove = stub.seen[1].json
        #expect(prove["audience"] as? String == audience)
        #expect(prove["kind"] as? String == "android")
        #expect(prove["setupCode"] as? String == "swKIxK-8epw")
        #expect(proofs.value == [Proof(audience: audience, nonce: str(resBody(1), "nonce")!, ticketFor: "push-hash-1")])
        let token = str(resBody(2), "token")!
        #expect(home.homeHeader(URL(string: base + "/api/chat")!) == "Bearer " + token)
        #expect(!String(describing: s).contains(token))

        clock.value += 6 * 86400
        let early = try await home.reproveIfDue()
        #expect(early == nil, "not due before 7 days")
        clock.value += 86400
        nextCode.value = str(reqBody(8), "code")!
        enqueue(answer(7), answer(8))
        let again = try #require(try await home.reproveIfDue())
        #expect(again.state == "active")
        sameAs(2, 7)
        sameAs(3, 8)
        #expect(proofs.value.last?.ticketFor == "push-hash-1")
        let proved = try await home.reproveIfDue()
        #expect(proved == nil, "proved now: not due")

        // The stopped session's next answer is 401 (step 11): the record goes.
        enqueue(answer(11))
        let e = await failure { try await home.endHomeSession() }
        #expect(e.status == 401)
        #expect(e.code == "UNAUTHORIZED")
        #expect(record == nil)
        #expect(home.homeHeader(URL(string: base)!) == nil)
    }

    @Test func theTokenGoesOnlyToTheHomeOrigin() async throws {
        try await connect()
        #expect(home.homeHeader(URL(string: base.replacingOccurrences(of: "/home/v1", with: "/other"))!) != nil)
        #expect(home.homeHeader(URL(string: "https://evil.example/home/v1")!) == nil)
        #expect(home.homeHeader(URL(string: base.replacingOccurrences(of: "https://", with: "http://"))!) == nil)
        #expect(home.homeHeader(URL(string: audience + ":8443/home/v1")!) == nil)
    }

    @Test func cannotJudgeKeepsTheRecordAndANewTicketForIsDue() async throws {
        try await connect()
        let kept = record
        enqueue(answer(7), Stub.Answer(status: 503, body: #"{"error":"LOGIN_OPERATOR_UNREACHABLE"}"#))
        let e = await failure { _ = try await home.reproveIfDue(ticketFor: "push-hash-2") }
        #expect(e.code == "LOGIN_OPERATOR_UNREACHABLE")
        #expect(record == kept)
        #expect(proofs.value.last?.ticketFor == "push-hash-2")
        enqueue(Stub.Answer(status: 500, body: "{}"))
        #expect(await failure { try await home.endHomeSession() }.status == 500)
        #expect(record == kept, "a failed end keeps the record for a retry")
        // No answer at all (a dead connection) keeps it too.
        #expect(await failure { try await home.endHomeSession() }.code == "network")
        #expect(record == kept)
    }

    @Test func withoutTicketForARandomValueIsKeptAndEndClears() async throws {
        enqueue(answer(1), answer(2))
        _ = try await home.connectHome(URL(string: base + "/")!, kind: "android")
        let tv = try #require(proofs.value.first?.ticketFor)
        #expect(tv.range(of: "^[A-Za-z0-9_-]{22}$", options: .regularExpression) != nil, "\(tv)")
        clock.value += 8 * 86400
        enqueue(answer(7), answer(8))
        _ = try await home.reproveIfDue()
        #expect(proofs.value.last?.ticketFor == tv, "the same kept value")
        enqueue(Stub.Answer(body: #"{"ok":true}"#))
        try await home.endHomeSession()
        #expect(stub.seen.count == 5)
        #expect(stub.seen.last?.path == "sessions/" + str(resBody(2), "sessionId")!)
        #expect(stub.seen.last?.rawBody == "")
        #expect(record == nil)
    }

    @Test func refusedInputSendsNothing() async throws {
        #expect(await failure { _ = try await home.connectHome(URL(string: "ftp://home.example")!, kind: "android") }.code == "bad_request")
        #expect(await failure { _ = try await home.connectHome(URL(string: base)!, kind: "android", ticketFor: String(repeating: "x", count: 65)) }.code == "bad_request")
        #expect(await failure { _ = try await home.connectHome(URL(string: base)!, kind: "android", ticketFor: "") }.code == "bad_request")
        #expect(stub.seen.isEmpty)
        #expect(homeAudience(of: URL(string: "https://Home.Example:8443/home/v1")!) == "https://home.example:8443")
        #expect(homeAudience(of: URL(string: "https://home.example:443/x")!) == "https://home.example")
        #expect(homeAudience(of: URL(string: "http://192.168.1.5:4180/")!) == "http://192.168.1.5:4180")
    }

    @Test func aRefusedProofKeepsNoRecord() async throws {
        enqueue(answer(5), answer(6))
        #expect(await failure { _ = try await home.connectHome(URL(string: base)!, kind: "android") }.code == "NOT_OWNER_ACCOUNT")
        #expect(record == nil)
    }
}
