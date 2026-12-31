import AuthenticationServices
import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// The team model (contract 1.64 section 12, docs/team.md; vectors/team/cases.json): every vector, then the calls against an in-test fake server.
enum TV {
    nonisolated(unsafe) static let root: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/team/cases.json").path) { dir.deleteLastPathComponent() }
        return try! JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/team/cases.json"))) as! [String: Any]
    }()
    static func obj(_ k: String) -> [String: Any] { root[k] as! [String: Any] }
    static var appId: String { root["appId"] as! String }
    static var team: String { root["team"] as! String }
    static var q: String { root["q"] as! String }
    static var joinLink: String { ((obj("links")["lbt1"] as! [[String: Any]])[0])["text"] as! String }
    static func data(_ b64u: String) -> Data { Binding.fromB64u(b64u)! }
    static func int(_ o: [String: Any], _ k: String) -> Int64 { (o[k] as! NSNumber).int64Value }
    static var aliceHash: String { (root["names"] as! [[String: Any]])[0]["nameHash"] as! String }
    static let password = "correct horse battery"
}

final class ListStore: PassStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    var keys: [String] { lock.withLock { items.keys.sorted() } }
    /// An account whose deletion fails, as a Keychain error does.
    var stuck: String? { get { lock.withLock { _stuck } } set { lock.withLock { _stuck = newValue } } }
    private var _stuck: String?
    func read(_ account: String) throws -> Data? { lock.withLock { items[account] } }
    func write(_ account: String, _ data: Data) throws { lock.withLock { items[account] = data } }
    func delete(_ account: String) throws {
        if account == stuck { throw LoginBillingError(code: "keychain") }
        lock.withLock { items[account] = nil }
    }
}

struct Env {
    let stub: Stub
    let store: ListStore
    let client: TeamClient
    let secrets: Locked<[TeamSecret]>
    var origin: String { "https://" + stub.host }
}

let clockNow = KeyholeClientTests.clockNow

func js(_ o: Any) -> String { String(decoding: try! JSONSerialization.data(withJSONObject: o), as: UTF8.self) }
func jwt(_ sub: String) -> String { "e30." + Binding.b64u(Data(js(["sub": sub]).utf8)) + ".c2ln" }
func hexLabel(_ team: String, _ entry: String) -> String { SHA256.hash(data: Data(("lbt1:" + TV.appId + ":" + team + ":" + entry).utf8)).map { String(format: "%02x", $0) }.joined() }
func b64uSha(_ text: String) -> String { Binding.b64u(Data(SHA256.hash(data: Data(text.utf8)))) }

func makeEnv(store: ListStore = ListStore(), _ respond: @escaping @Sendable (Stub.Seen) throws -> Stub.Answer) throws -> Env {
    let stub = Stub(respond)
    let session = URLSession(configuration: stub.configuration, delegate: NoRedirect(), delegateQueue: nil)
    let client = try TeamClient(origin: stub.baseURL, appId: TV.appId, store: store, session: session, clock: { clockNow })
    let secrets = Locked([TeamSecret]())
    client.onSecret = { secrets.append($0) }
    return Env(stub: stub, store: store, client: client, secrets: secrets)
}

/// A device already in the team: its D is kept as docs/team.md says.
@discardableResult
func enrolled(_ env: Env, team: String = TV.team, entry: String = "ENTRY", nameHash: String = TV.aliceHash) throws -> P256.Signing.PrivateKey {
    let d = P256.Signing.PrivateKey()
    try TeamKeys(appId: TV.appId, store: env.store).adopt(d, team: team, entry: entry, nameHash: nameHash)
    return d
}

/// The signed header of a request verifies byte for byte as docs/keyholes.md says.
@discardableResult
func checked(_ env: Env, _ s: Stub.Seen) throws -> KeyholeClientTests.Parsed {
    let p = try KeyholeClientTests.parse(try #require(s.keyHeader))
    #expect(KeyholeClientTests.verified(p, method: "POST", path: "/auth/v1/" + s.path, body: s.rawBody, origin: env.origin), "\(s.path)")
    return p
}

func add(of s: Stub.Seen) throws -> Add { try JSONDecoder().decode(Add.self, from: JSONSerialization.data(withJSONObject: try #require(s.json["add"]))) }

// MARK: the shared vectors

@Suite struct TeamVectorTests {
    @Test func namesNormaliseAndHashAsTheVectorsSay() throws {
        for c in TV.root["names"] as! [[String: Any]] {
            let input = c["input"] as! String
            if let norm = c["norm"] as? String {
                #expect(try TeamCrypto.norm(input) == norm, "\(input)")
                #expect(try TeamCrypto.nameHash(appId: TV.appId, team: TV.team, name: input) == c["nameHash"] as? String)
            } else {
                #expect(throws: LoginBillingError(code: "name_invalid")) { _ = try TeamCrypto.norm(input) }
            }
        }
    }

    @Test func thePasswordPathDerivesMKencKauthAndCheck() throws {
        let p = TV.obj("password"), salt = "lbt1/pw|" + TV.appId + "|" + TV.team + "|" + TV.aliceHash + "|" + (p["v"] as! String)
        #expect(salt == p["salt"] as? String)
        let m = try TeamCrypto.pbkdf2(p["password"] as! String, salt: salt)
        #expect(Binding.b64u(m) == p["M"] as? String)
        #expect(Binding.b64u(TeamCrypto.sha("lbt1/enc|", m)) == p["Kenc"] as? String)
        let kauth = TeamCrypto.sha("lbt1/auth|", m)
        #expect(Binding.b64u(kauth) == p["Kauth"] as? String)
        #expect(Binding.b64u(TeamCrypto.sha("", kauth)) == p["check"] as? String)
        #expect(TV.root["iterations"] as? Int == TeamCrypto.iterations)
    }

    @Test func aPasswordIsTakenAfterNFKC() throws {
        let n = TV.obj("nfkc")
        #expect((n["password"] as! String).precomposedStringWithCompatibilityMapping == n["nfkc"] as! String)
        #expect(Binding.b64u(try TeamCrypto.pbkdf2(n["password"] as! String, salt: n["salt"] as! String)) == n["M"] as? String)
        #expect(Binding.b64u(try TeamCrypto.pbkdf2(n["nfkc"] as! String, salt: n["salt"] as! String)) == n["M"] as? String)
    }

    @Test func theProviderPathDerivesKencAndCheck() {
        let p = TV.obj("provider"), v = p["v"] as! String, tail = "|" + v + "|" + (p["provider"] as! String) + ":" + (p["sub"] as! String)
        #expect(Binding.b64u(TeamCrypto.sha("lbt1/k|" + TV.appId + tail)) == p["Kenc"] as? String)
        #expect(b64uSha("lbt1/id|" + TV.appId + tail) == p["check"] as? String)
    }

    @Test func theRBlobOpensAndIsMadeWithItsNonceAndScalarGivesItsKey() throws {
        let r = TV.obj("R"), kenc = TV.data(r["rblobKey"] as! String), aad = r["aad"] as! String, d = TV.data(r["d"] as! String)
        let key = try P256.Signing.PrivateKey(rawRepresentation: d)
        #expect(Keyholes.publicKey(of: key) == r["pub"] as? String)
        #expect(aad == "lbt1/r|" + TV.appId + "|" + TV.team + "|" + (r["pub"] as! String))
        #expect(TeamCrypto.open(TV.data(r["rblob"] as! String), key: kenc, aad: aad) == d)
        #expect(Binding.b64u(try TeamCrypto.seal(d, key: kenc, nonce: TV.data(r["rblobNonce"] as! String), aad: aad)) == r["rblob"] as? String)
    }

    @Test func theAddAndTheUntilTextsAreByteExactAndTheirSignaturesVerify() throws {
        let a = TV.obj("add")
        let text = Keyholes.addText(appId: TV.appId, key: a["key"] as! String, role: .child, issued: TV.int(a, "issued"), signer: a["signer"] as! String)
        #expect(text == a["text"] as? String)
        #expect(Keyholes.verifyAdd(appId: TV.appId, Add(key: a["key"] as! String, role: .child, issued: TV.int(a, "issued"), signer: a["signer"] as! String, s: a["s"] as! String)))
        let u = TV.obj("until")
        #expect(TeamTexts.until(appId: TV.appId, team: u["team"] as! String, until: TV.int(u, "until"), issued: TV.int(u, "issued"), signer: u["signer"] as! String) == u["text"] as? String)
        #expect(Keyholes.verify(key: u["signer"] as! String, text: u["text"] as! String, signature: u["s"] as! String))
    }

    @Test func theDataRecordAndTheWindowBlobAreByteExact() throws {
        let l = TV.obj("lbd1"), w = TV.obj("window")
        let blob = try TeamCrypto.seal(Data((l["plain"] as! String).utf8), key: TV.data(l["dk"] as! String), nonce: TV.data(l["nonce"] as! String), aad: l["aad"] as! String)
        #expect(Binding.b64u(Data("lbd1".utf8) + Data([0, 0, 0, 1]) + blob) == l["record"] as? String)
        let wb = try TeamCrypto.seal(TV.data(w["data"] as! String), key: TV.data(w["key"] as! String), nonce: TV.data(w["nonce"] as! String), aad: w["aad"] as! String)
        #expect(Binding.b64u(wb) == w["blob"] as? String)
        #expect(TeamCrypto.open(wb, key: TV.data(w["key"] as! String), aad: w["aad"] as! String) == TV.data(w["data"] as! String))
    }

    @Test func linksParseAsOkOrRefused() throws {
        let links = TV.obj("links")
        for c in links["lbt1"] as! [[String: Any]] {
            let text = c["text"] as! String
            if c["ok"] as! Bool {
                #expect(try TeamClient.parseTeamLink(text) == TeamLink(team: c["team"] as! String, q: c["q"] as! String))
                #expect(isTeamQR(text) && isLibraryQR(text) && scannerAccepts(text), "\(text)")
            } else {
                #expect(throws: LoginBillingError(code: "qr_invalid")) { _ = try TeamClient.parseTeamLink(text) }
                #expect(isLibraryQR(text) == ((try? TeamInviteLink.parse(text)) != nil), "\(text)") // a refused team link may still be a valid invite (section 12.2)
            }
        }
        for c in links["lbi1"] as! [[String: Any]] {
            let text = c["text"] as! String
            if c["ok"] as! Bool { #expect(try TeamClient.parseInvite(text) == TeamInviteLink(team: c["team"] as! String, secret: c["secret"] as! String)) }
            else { #expect(throws: LoginBillingError(code: "invite_invalid")) { _ = try TeamClient.parseInvite(text) } }
            #expect(isTeamQR(text) == (c["ok"] as! Bool) && isLibraryQR(text) == (c["ok"] as! Bool) && scannerAccepts(text) == (c["ok"] as! Bool), "\(text)") // section 12.2
        }
    }

    @Test func selfDeviceLinksParseAsOkOrRefusedAndNeverGoToJoin() throws {
        for c in TV.obj("links")["lbs1"] as! [[String: Any]] {
            let text = c["text"] as! String, ok = c["ok"] as! Bool
            if ok { #expect(try TeamClient.parseSelfDeviceLink(text) == TeamSelfDeviceLink(team: c["team"] as! String, replacement: c["replacement"] as! String)) }
            else { #expect(throws: LoginBillingError(code: "qr_invalid")) { _ = try TeamClient.parseSelfDeviceLink(text) } }
            #expect(isSelfDeviceQR(text) == ok, "\(text)")
            if ok { #expect(isLibraryQR(text) && scannerAccepts(text) && !isTeamQR(text), "\(text)") }
        }
    }

    @Test func everyTokenNonceIsRebuilt() {
        for c in TV.root["tokenNonces"] as! [[String: Any]] {
            #expect(TeamTexts.tokenNonce(op: c["op"] as! String, q: c["q"] as! String, key: c["D"] as! String) == c["nonce"] as? String)
        }
    }

    @Test func theDataKeyOpensTheVectorRecordAndSealsItWithAGivenNonce() async throws {
        let l = TV.obj("lbd1"), dk = l["dk"] as! String
        let env = try makeEnv { _ in .init(body: js(["keys": [["n": 1, "key": dk]]])) }
        try enrolled(env)
        #expect(try await env.client.dataKeys(TV.team) == [1])
        #expect(try env.client.open(TV.team, context: "rec-1", record: l["record"] as! String) == Data("hello team".utf8))
        #expect(try env.client.seal(TV.team, context: "rec-1", plain: Data("hello team".utf8), nonce: TV.data(l["nonce"] as! String)) == l["record"] as? String)
    }
}

// MARK: the lbt1 link is not the local form's

@Suite struct TeamLinkScannerTests {
    @Test func theLibrarysScannerTakesOnlyTheLibrarysLinkOrTheBareText() {
        #expect(!scannerAccepts("https://example.com/join/dev.example.app#lbt1:" + TV.team + "." + TV.q))
        #expect(!scannerAccepts("https://login-billing.kitepon.dev/join/bad app#lbt1:" + TV.team + "." + TV.q))
        #expect(scannerAccepts("lbt1:" + TV.team + "." + TV.q))
    }

    @Test func localFormAnswerRefusesItLikeAReturnLink() async throws {
        #expect(await LF.code { _ = try await LF.device().answer(qr: TV.joinLink, confirm: { true }) } == "qr_invalid")
        #expect(await LF.code { _ = try await LF.device().answer(qr: "lbt1:" + TV.team + "." + TV.q, confirm: { true }) } == "qr_invalid")
    }
}

// MARK: create, join

@Suite struct TeamEnrolTests {
    static func created(_ s: Stub.Seen, role: String = "representative") -> Stub.Answer {
        .init(body: js(["team": s.json["team"] as! String, "entry": "ENTRY", "role": role]))
    }

    /// R's public key out of the blob of a body, opened under Kenc.
    static func rPub(_ s: Stub.Seen, kenc: Data, team: String) throws -> String {
        let blob = try #require(Binding.fromCanonicalB64u(s.json["rblob"] as! String))
        #expect(blob.count == 60)
        let a = try add(of: s)
        let scalar = try #require(TeamCrypto.open(blob, key: kenc, aad: "lbt1/r|" + TV.appId + "|" + team + "|" + a.signer))
        #expect(Keyholes.publicKey(of: try P256.Signing.PrivateKey(rawRepresentation: scalar)) == a.signer)
        return a.signer
    }

    @Test func createWithAPasswordSendsTheDocumentedSignedBody() async throws {
        let store = ListStore()
        let during = Locked([String]())
        let env = try makeEnv(store: store) { s in during.value = store.keys; return Self.created(s) }
        let joined = try await env.client.create("Alice", proof: .password(TV.password))
        let s = try #require(env.stub.seen.first)
        let team = s.json["team"] as! String
        #expect(s.path == "team/create" && joined == TeamJoined(team: team, entry: "ENTRY", role: .representative))
        #expect(Set(s.json.keys) == ["team", "add", "nameHash", "kind", "v", "kauth", "rblob"])
        let expectedHash = try TeamCrypto.nameHash(appId: TV.appId, team: team, name: "alice")
        #expect(s.json["kind"] as? String == "password" && s.json["nameHash"] as? String == expectedHash)
        let v = try #require(s.json["v"] as? String)
        #expect(Binding.fromCanonicalB64u(v)?.count == 32 && Binding.fromCanonicalB64u(team)?.count == 16)
        let m = try TeamCrypto.pbkdf2(TV.password, salt: "lbt1/pw|" + TV.appId + "|" + team + "|" + (s.json["nameHash"] as! String) + "|" + v)
        #expect(s.json["kauth"] as? String == Binding.b64u(TeamCrypto.sha("lbt1/auth|", m)))
        let rpub = try Self.rPub(s, kenc: TeamCrypto.sha("lbt1/enc|", m), team: team)
        // the add: signed by R, naming D, as docs/keyholes.md says; D signs the request with its own nonce
        let a = try add(of: s), p = try checked(env, s)
        #expect(Keyholes.verifyAdd(appId: TV.appId, a) && a.key == p.k && a.signer == rpub && a.role == .child && a.issued == clockNow)
        // while the call ran D was in the pending slot; afterwards it is under its label and the slot is empty
        #expect(during.value == ["team:pending"])
        #expect(store.keys == ["team:" + hexLabel(team, "ENTRY"), "teamref:" + team])
        #expect(Keyholes.publicKey(of: try P256.Signing.PrivateKey(rawRepresentation: try #require(try store.read("team:" + hexLabel(team, "ENTRY"))))) == p.k)
        // R's scalar was zeroed
        #expect(env.secrets.value.count == 1 && env.secrets.value.allSatisfy { $0.isZero })
    }

    @Test func joinSendsTheQAndTheTeamOfTheLinkAndIsAMember() async throws {
        let env = try makeEnv { s in Self.created(s, role: "member") }
        let joined = try await env.client.join(TV.joinLink, name: "  Alice ", proof: .password(TV.password))
        let s = try #require(env.stub.seen.first)
        #expect(s.path == "team/join" && joined == TeamJoined(team: TV.team, entry: "ENTRY", role: .member))
        #expect(Set(s.json.keys) == ["team", "q", "add", "nameHash", "kind", "v", "kauth", "rblob"])
        #expect(s.json["team"] as? String == TV.team && s.json["q"] as? String == TV.q && s.json["nameHash"] as? String == TV.aliceHash)
        let v = s.json["v"] as! String
        let m = try TeamCrypto.pbkdf2(TV.password, salt: "lbt1/pw|" + TV.appId + "|" + TV.team + "|" + TV.aliceHash + "|" + v)
        #expect(s.json["kauth"] as? String == Binding.b64u(TeamCrypto.sha("lbt1/auth|", m)))
        _ = try Self.rPub(s, kenc: TeamCrypto.sha("lbt1/enc|", m), team: TV.team)
        let p = try checked(env, s), a = try add(of: s)
        #expect(Keyholes.verifyAdd(appId: TV.appId, a) && a.key == p.k)
        #expect(env.store.keys == ["team:" + hexLabel(TV.team, "ENTRY"), "teamref:" + TV.team])
    }

    @Test func joinWithAProviderSendsTheTokenAndKeysTheBlobByItsSub() async throws {
        let env = try makeEnv { s in Self.created(s, role: "member") }
        _ = try await env.client.join(TV.joinLink, name: "Alice", proof: .provider(.apple, signIn: { _ in jwt("001.sub") }))
        let s = try #require(env.stub.seen.first), v = s.json["v"] as! String
        #expect(s.json["kind"] as? String == "apple" && s.json["token"] as? String == jwt("001.sub") && s.json["kauth"] == nil)
        _ = try Self.rPub(s, kenc: TeamCrypto.sha("lbt1/k|" + TV.appId + "|" + v + "|apple:001.sub"), team: TV.team)
    }

    @Test(arguments: ["create", "join", "recover", "cancel", "rekey"])
    func theProviderNonceIsBoundToTheOpTheQAndTheSigningKey(_ op: String) async throws {
        let sub = "1234567890", v = Binding.b64u(Data(repeating: 0x44, count: 32))
        let r = P256.Signing.PrivateKey(), rpub = Keyholes.publicKey(of: r)
        let rblob = Binding.b64u(try TeamCrypto.seal(r.rawRepresentation, key: TeamCrypto.sha("lbt1/k|" + TV.appId + "|" + v + "|google:" + sub), nonce: Data(repeating: 1, count: 12), aad: "lbt1/r|" + TV.appId + "|" + TV.team + "|" + rpub))
        let env = try makeEnv { s in
            switch s.path {
            case "team/create", "team/join": return Self.created(s)
            case "team/recover/begin": return .init(body: js(["kind": "google", "v": v]))
            case "team/recover": return .init(body: js(["entry": "ENTRY", "rpub": rpub, "rblob": rblob]))
            case "keys/accept": return .init(body: js(["entry": "ENTRY", "role": "child"]))
            default: return .init(body: js(["entry": "ENTRY"]))
            }
        }
        let nonces = Locked([String]())
        let proof = TeamProof.provider(.google, signIn: { nonces.append($0); return jwt(sub) })
        let route: String
        switch op {
        case "create": route = "team/create"; _ = try await env.client.create("Alice", proof: proof)
        case "join": route = "team/join"; _ = try await env.client.join(TV.joinLink, name: "Alice", proof: proof)
        case "recover": route = "team/recover"; _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: proof)
        default:
            route = op == "cancel" ? "team/cancel-recovery" : "team/rekey"
            try enrolled(env)
            _ = op == "cancel" ? try await env.client.cancelRecovery(TV.team, proof: proof) : try await env.client.rekey(TV.team, proof: proof)
        }
        let s = try #require(env.stub.seen.first { $0.path == route }), p = try checked(env, s)
        // q is the QR's for join and recover, and the request's own header nonce n (chosen before the provider is asked) for the others
        let q = op == "join" || op == "recover" ? TV.q : p.n
        #expect(nonces.value == [b64uSha("lbt1|" + op + "|" + q + "|" + p.k)])
        #expect(s.json["token"] as? String == jwt(sub) && s.json["kauth"] == nil)
    }

    @Test func theNonceOfTheRequestIsKeptWhenTheServerSaysTimeOff() async throws {
        let calls = Locked(0)
        let env = try makeEnv { s in calls.value += 1; return calls.value == 1 ? .init(status: 401, body: #"{"error":"time_off","now":\#(clockNow + 500_000)}"#) : Self.created(s) }
        let asked = Locked([String]())
        _ = try await env.client.create("Alice", proof: .provider(.google, signIn: { asked.append($0); return jwt("s") }))
        #expect(env.stub.seen.count == 2 && asked.value.count == 1)
        let first = try checked(env, env.stub.seen[0]), second = try checked(env, env.stub.seen[1])
        #expect(first.n == second.n && first.t == clockNow && second.t == clockNow + 500_000)
        #expect(asked.value == [b64uSha("lbt1|create|" + first.n + "|" + first.k)])
    }

    @Test func aRefusedJoinLeavesNoKeyAndTheKeyWasPendingMeanwhile() async throws {
        let store = ListStore(), during = Locked([String]())
        let env = try makeEnv(store: store) { _ in during.value = store.keys; return .init(status: 409, body: #"{"error":"name_taken"}"#) }
        await #expect(throws: LoginBillingError(code: "name_taken", status: 409)) { _ = try await env.client.join(TV.joinLink, name: "Alice", proof: .password(TV.password)) }
        #expect(env.stub.seen.count == 1 && during.value == ["team:pending"])
        #expect(store.keys.isEmpty)
        #expect(env.secrets.value.allSatisfy { $0.isZero })
    }

    @Test func aFailingSignInOrAnUnreachableServerLeavesNoKeyEither() async throws {
        let store = ListStore()
        let env = try makeEnv(store: store) { _ in throw URLError(.notConnectedToInternet) }
        await #expect(throws: LoginBillingError(code: "signin_failed")) { _ = try await env.client.create("Alice", proof: .provider(.google, signIn: { _ in throw URLError(.cancelled) })) }
        #expect(store.keys.isEmpty && env.stub.seen.isEmpty)
        await #expect(throws: LoginBillingError(code: "request_failed")) { _ = try await env.client.join(TV.joinLink, name: "Alice", proof: .password(TV.password)) }
        #expect(store.keys.isEmpty)
    }

    @Test func aShortPasswordOrABadNameIsRefusedBeforeAnythingIsSent() async throws {
        let env = try makeEnv { s in Self.created(s) }
        for short in ["", "short", "1234567", "ｐａｓｓ１２３"] { // the last is 7 code points after NFKC
            await #expect(throws: LoginBillingError(code: "password_too_short")) { _ = try await env.client.create("Alice", proof: .password(short)) }
            await #expect(throws: LoginBillingError(code: "password_too_short")) { _ = try await env.client.join(TV.joinLink, name: "Alice", proof: .password(short)) }
            await #expect(throws: LoginBillingError(code: "password_too_short")) { _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(short)) }
        }
        for bad in ["", "   ", "a\u{1}b", String(repeating: "x", count: 33)] {
            await #expect(throws: LoginBillingError(code: "name_invalid")) { _ = try await env.client.create(bad, proof: .password(TV.password)) }
            await #expect(throws: LoginBillingError(code: "name_invalid")) { _ = try await env.client.join(TV.joinLink, name: bad, proof: .password(TV.password)) }
        }
        #expect(env.stub.seen.isEmpty && env.store.keys.isEmpty)
        await #expect(throws: LoginBillingError(code: "qr_invalid")) { _ = try await env.client.join("lbt1:x.y", name: "Alice", proof: .password(TV.password)) }
    }
}

// MARK: recover, cancel, rekey

@Suite struct TeamRecoveryTests {
    static func server(kind: String = "password", paths: Locked<[String]> = Locked([])) -> @Sendable (Stub.Seen) throws -> Stub.Answer {
        let rpub = TV.obj("R")["pub"] as! String, rblob = TV.obj("R")["rblob"] as! String, v = TV.obj("password")["v"] as! String
        return { s in
            paths.append(s.path)
            switch s.path {
            case "team/recover/begin": return .init(body: js(["kind": kind, "v": v]))
            case "team/recover": return .init(body: js(["entry": "ENTRY", "rpub": rpub, "rblob": rblob]))
            default: return .init(body: js(["entry": "ENTRY", "role": "child"]))
            }
        }
    }

    @Test func recoverRunsBeginRecoverAcceptWithOneNewKeyAndWipesR() async throws {
        let paths = Locked([String]()), r = TV.obj("R"), pw = TV.obj("password")
        let env = try makeEnv(Self.server(paths: paths))
        let entry = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(TV.password))
        #expect(entry == TeamEntry(team: TV.team, entry: "ENTRY") && paths.value == ["team/recover/begin", "team/recover", "keys/accept"])
        let seen = env.stub.seen, ps = try seen.map { try checked(env, $0) }
        #expect(Set(ps.map { $0.k }).count == 1) // the fresh D signs all three
        #expect(seen[0].json as NSDictionary == ["team": TV.team, "q": TV.q, "nameHash": TV.aliceHash] as NSDictionary)
        #expect(seen[1].json as NSDictionary == ["team": TV.team, "q": TV.q, "nameHash": TV.aliceHash, "kauth": pw["Kauth"] as! String] as NSDictionary)
        // the add is signed by R (opened from the blob), names D and is taken by keys/accept signed by D
        let a = try add(of: seen[2])
        #expect(Set(seen[2].json.keys) == ["add"])
        #expect(a.signer == (r["pub"] as! String) && a.key == ps[0].k)
        #expect(a.role == .child && a.issued == clockNow)
        #expect(Keyholes.verifyAdd(appId: TV.appId, a))
        #expect(env.store.keys == ["team:" + hexLabel(TV.team, "ENTRY"), "teamref:" + TV.team])
        // R's opened scalar was zeroed
        #expect(env.secrets.value.count == 1 && env.secrets.value.allSatisfy { $0.isZero })
    }

    @Test func recoverWithAProviderAndTheTokenPath() async throws {
        let paths = Locked([String]())
        let env = try makeEnv(Self.server(kind: "google", paths: paths))
        // the vector's blob is under the password's Kenc, so the provider's key cannot open it: a failure, nothing kept
        await #expect(throws: LoginBillingError(code: "recover_failed")) { _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .provider(.google, signIn: { _ in jwt("s") })) }
        #expect(paths.value == ["team/recover/begin", "team/recover"] && env.store.keys.isEmpty)
        #expect(env.stub.seen[1].json["token"] as? String == jwt("s"))
    }

    @Test func aProofOfAnotherKindThanTheMemberHasFailsAsAWrongProofDoes() async throws {
        let env = try makeEnv(Self.server(kind: "google"))
        await #expect(throws: LoginBillingError(code: "recover_failed")) { _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(TV.password)) }
        #expect(env.stub.seen.count == 1 && env.store.keys.isEmpty)
    }

    @Test func anAnswerThatDoesNotMatchTheCallIsRefusedAndKeepsNoKey() async throws {
        // keys/accept names another entry than team/recover did
        let base = Self.server()
        let env = try makeEnv { s in s.path == "keys/accept" ? .init(body: js(["entry": "OTHER", "role": "child"])) : try base(s) }
        await #expect(throws: LoginBillingError(code: "bad_response")) { _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(TV.password)) }
        #expect(env.store.keys.isEmpty)
        // a server that makes its own team at create breaks the name hash, the salt and R's aad: refused, not adopted
        let other = try makeEnv { _ in .init(body: js(["team": "EiIiIiIiIiIiIiIiIiIiIg", "entry": "ENTRY", "role": "representative"])) }
        await #expect(throws: LoginBillingError(code: "bad_response")) { _ = try await other.client.create("Alice", proof: .password(TV.password)) }
        #expect(other.store.keys.isEmpty)
    }

    @Test func aRefusedRecoverLeavesNoKey() async throws {
        let env = try makeEnv { s in s.path == "team/recover/begin" ? .init(body: js(["kind": "password", "v": TV.obj("password")["v"] as! String])) : .init(status: 403, body: #"{"error":"recover_failed"}"#) }
        await #expect(throws: LoginBillingError(code: "recover_failed", status: 403)) { _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(TV.password)) }
        #expect(env.store.keys.isEmpty)
    }

    @Test(arguments: [("cancel", "team/cancel-recovery"), ("rekey", "team/rekey")])
    func cancelAndRekeyAreSignedByTheMembershipsKeyAndMakeANewR(_ op: String, _ route: String) async throws {
        let env = try makeEnv { _ in .init(body: js(["entry": "ENTRY"])) }
        let d = try enrolled(env)
        let entry = op == "cancel" ? try await env.client.cancelRecovery(TV.team, proof: .password(TV.password)) : try await env.client.rekey(TV.team, proof: .password(TV.password))
        #expect(entry == "ENTRY")
        let s = try #require(env.stub.seen.first), p = try checked(env, s), a = try add(of: s)
        #expect(s.path == route && Set(s.json.keys) == ["add", "kind", "v", "kauth", "rblob"] && s.json["kind"] as? String == "password")
        #expect(p.k == Keyholes.publicKey(of: d) && a.key == p.k && Keyholes.verifyAdd(appId: TV.appId, a) && a.signer != p.k)
        // the salt holds the name hash the device kept at join
        let v = s.json["v"] as! String
        let m = try TeamCrypto.pbkdf2(TV.password, salt: "lbt1/pw|" + TV.appId + "|" + TV.team + "|" + TV.aliceHash + "|" + v)
        #expect(s.json["kauth"] as? String == Binding.b64u(TeamCrypto.sha("lbt1/auth|", m)))
        _ = try TeamEnrolTests.rPub(s, kenc: TeamCrypto.sha("lbt1/enc|", m), team: TV.team)
        #expect(env.secrets.value.count == 1 && env.secrets.value.allSatisfy { $0.isZero })
        #expect(env.store.keys.count == 2) // the same two items: no new key
    }

    @Test func aTeamTheDeviceIsNotInSignsNothing() async throws {
        let env = try makeEnv { _ in .init(body: "{}") }
        await #expect(throws: LoginBillingError(code: "not_member")) { _ = try await env.client.rekey(TV.team, proof: .password(TV.password)) }
        await #expect(throws: LoginBillingError(code: "not_member")) { _ = try await env.client.me(TV.team) }
        #expect(env.stub.seen.isEmpty)
    }
}

// MARK: members, invites, leave, delete

@Suite struct TeamCallsTests {
    @Test func everyCallPostsItsRouteAndBodySignedByTheMembershipsKey() async throws {
        let env = try makeEnv { s in
            switch s.path {
            case "team/invite": return .init(body: js(["id": "I", "team": TV.team, "secret": "S"]))
            case "team/invite/list": return .init(body: js(["invites": [["id": "I", "member": "M", "created": 5]]]))
            case "team/me": return .init(body: js(["team": TV.team, "entry": "ENTRY", "role": "administrator", "until": NSNull(), "writableUntil": NSNull(), "writable": false, "representativeKeys": ["K"]]))
            default: return .init(body: "{}")
            }
        }
        let d = try enrolled(env), c = env.client
        #expect(try await c.invite(TV.team) == TeamInvite(id: "I", team: TV.team, secret: "S"))
        try await c.revokeInvite(TV.team, id: "I")
        #expect(try await c.listInvites(TV.team) == [TeamInviteInfo(id: "I", member: "M", created: 5)])
        try await c.setRole(TV.team, member: "M", role: .administrator)
        try await c.remove(TV.team, member: "M")
        #expect(try await c.me(TV.team) == TeamMe(team: TV.team, entry: "ENTRY", role: .administrator, until: nil, writableUntil: nil, writable: false, representativeKeys: ["K"]))
        let seen = env.stub.seen
        #expect(seen.map { $0.path } == ["team/invite", "team/invite/revoke", "team/invite/list", "team/role", "team/remove", "team/me"])
        #expect(seen.map { $0.rawBody } == ["{}", #"{"id":"I"}"#, "{}", #"{"member":"M","role":"administrator"}"#, #"{"member":"M"}"#, "{}"])
        for s in seen { #expect(try checked(env, s).k == Keyholes.publicKey(of: d)) }
    }

    @Test func forgetAsksNothingDropsTheKeyRefAndPendingSlotAndRecoveryWorksAfter() async throws {
        let env = try makeEnv(TeamRecoveryTests.server())
        try enrolled(env)
        try enrolled(env, team: "OTHER", entry: "E2")
        try env.store.write("team:pending", Data([1]))
        try env.client.forget(TV.team)
        try env.client.forget(TV.team)
        #expect(env.stub.seen.isEmpty && env.store.keys == ["team:" + hexLabel("OTHER", "E2"), "teamref:OTHER"])
        _ = try await env.client.recover(TV.joinLink, name: "Alice", proof: .password(TV.password))
        #expect(env.store.keys.contains("teamref:" + TV.team))
    }

    @Test func aForgetThatCannotDeleteThrowsAndASecondOneFinishes() async throws {
        let env = try makeEnv { _ in .init(body: "{}") }
        try enrolled(env)
        env.store.stuck = "team:" + hexLabel(TV.team, "ENTRY")
        #expect(throws: LoginBillingError(code: "keychain")) { try env.client.forget(TV.team) }
        env.store.stuck = nil
        try env.client.forget(TV.team)
        #expect(env.store.keys.isEmpty)
    }

    @Test func aDataKeysAnswerOvertakenByForgetIsNotKept() async throws {
        let holder = Locked<TeamClient?>(nil)
        let env = try makeEnv { _ in
            try holder.value?.forget(TV.team)
            return .init(body: js(["keys": [["n": 1, "key": Binding.b64u(Data(repeating: 7, count: 32))]]]))
        }
        holder.value = env.client
        try enrolled(env)
        #expect(try await env.client.dataKeys(TV.team) == [])
        #expect(env.secrets.value.allSatisfy { $0.isZero })
    }

    @Test func leaveReportsWhetherTheTeamWentAndDropsTheKeyAfterTheAnswer() async throws {
        for (answer, deleted) in [("{}", false), (#"{"deleted":true}"#, true)] {
            let env = try makeEnv { _ in .init(body: answer) }
            try enrolled(env)
            #expect(try await env.client.leave(TV.team) == deleted)
            #expect(env.stub.seen.map { $0.path } == ["team/leave"] && env.store.keys.isEmpty)
        }
    }

    @Test func aRefusedLeaveKeepsTheKey() async throws {
        let env = try makeEnv { _ in .init(status: 403, body: #"{"error":"last_representative"}"#) }
        try enrolled(env)
        await #expect(throws: LoginBillingError(code: "last_representative", status: 403)) { try await env.client.leave(TV.team) }
        #expect(env.store.keys.count == 2)
    }

    @Test func deleteTeamPostsItsRouteAndWipesTheMembershipKey() async throws {
        let env = try makeEnv { _ in .init(body: #"{"deleted":true}"#) }
        let d = try enrolled(env)
        #expect(try await env.client.deleteTeam(TV.team))
        let s = try #require(env.stub.seen.first)
        #expect(s.path == "team/delete" && s.rawBody == "{}" && env.stub.seen.count == 1)
        #expect(try checked(env, s).k == Keyholes.publicKey(of: d))
        #expect(env.store.keys.isEmpty)
    }

    @Test func aRefusedDeleteKeepsTheKey() async throws {
        let env = try makeEnv { _ in .init(status: 403, body: #"{"error":"not_allowed"}"#) }
        try enrolled(env)
        await #expect(throws: LoginBillingError(code: "not_allowed", status: 403)) { try await env.client.deleteTeam(TV.team) }
        #expect(env.store.keys.count == 2)
    }

    @Test func leavingOrDeletingZeroesTheDataKeysOfThatTeam() async throws {
        for deleting in [false, true] {
            let env = try makeEnv { s in s.path == "team/key" ? .init(body: js(["keys": [["n": 1, "key": TV.obj("lbd1")["dk"] as! String]]])) : .init(body: #"{"deleted":true}"#) }
            try enrolled(env)
            try await env.client.dataKeys(TV.team)
            #expect(env.secrets.value.count == 1 && !env.secrets.value[0].isZero)
            if deleting { try await env.client.deleteTeam(TV.team) } else { try await env.client.leave(TV.team) }
            #expect(env.secrets.value[0].isZero)
        }
    }
}

// MARK: the data key

@Suite struct TeamDataKeyTests {
    static func env() throws -> Env {
        let k1 = TV.obj("lbd1")["dk"] as! String, k2 = Binding.b64u(Data(repeating: 0x72, count: 32))
        let env = try makeEnv { _ in .init(body: js(["keys": [["n": 1, "key": k1], ["n": 2, "key": k2]]])) }
        try enrolled(env)
        return env
    }

    @Test func sealOpenAndResealUseTheCurrentVersionAndTheAad() async throws {
        let env = try Self.env(), c = env.client, old = TV.obj("lbd1")["record"] as! String
        #expect(try await c.dataKeys(TV.team) == [1, 2])
        let sealed = try c.seal(TV.team, context: "rec-2", plain: Data("x".utf8))
        let raw = try #require(Binding.fromCanonicalB64u(sealed))
        #expect(raw.prefix(8) == Data("lbd1".utf8) + Data([0, 0, 0, 2]) && raw.count == 8 + 12 + 1 + 16)
        #expect(try c.open(TV.team, context: "rec-2", record: sealed) == Data("x".utf8))
        #expect(try c.open(TV.team, context: "rec-1", record: old) == Data("hello team".utf8)) // an old version is still opened
        let again = try c.reseal(TV.team, context: "rec-1", record: old)
        #expect(Binding.fromCanonicalB64u(again)?.prefix(8) == Data("lbd1".utf8) + Data([0, 0, 0, 2]) && again != old)
        #expect(try c.open(TV.team, context: "rec-1", record: again) == Data("hello team".utf8))
        // the context is in the aad, and a changed record is refused
        #expect(throws: LoginBillingError(code: "record_invalid")) { _ = try c.open(TV.team, context: "rec-9", record: sealed) }
        var changed = raw; changed[changed.count - 1] ^= 1
        #expect(throws: LoginBillingError(code: "record_invalid")) { _ = try c.open(TV.team, context: "rec-2", record: Binding.b64u(changed)) }
        #expect(throws: LoginBillingError(code: "record_invalid")) { _ = try c.open(TV.team, context: "rec-2", record: "bGJkMQ") }
    }

    @Test func noKeyIsNoSealAndAVersionNotHeldIsNamed() async throws {
        let env = try Self.env(), c = env.client
        #expect(throws: LoginBillingError(code: "no_data_key")) { _ = try c.seal(TV.team, context: "r", plain: Data("x".utf8)) }
        try await c.dataKeys(TV.team)
        var raw = try #require(Binding.fromCanonicalB64u(try c.seal(TV.team, context: "r", plain: Data("x".utf8))))
        raw[7] = 9 // version 9 is not held
        #expect(throws: LoginBillingError(code: "no_data_key")) { _ = try c.open(TV.team, context: "r", record: Binding.b64u(raw)) }
    }

    @Test func wipeZeroesEveryKeyAndSealingStops() async throws {
        let env = try Self.env(), c = env.client
        try await c.dataKeys(TV.team)
        #expect(env.secrets.value.count == 2 && env.secrets.value.allSatisfy { !$0.isZero })
        c.wipe()
        #expect(env.secrets.value.allSatisfy { $0.isZero })
        #expect(throws: LoginBillingError(code: "no_data_key")) { _ = try c.seal(TV.team, context: "r", plain: Data("x".utf8)) }
    }

    @Test(arguments: [false, true])
    func anAnswerOvertakenByAWipeIsNotKept(_ oneTeam: Bool) async throws {
        final class Box: @unchecked Sendable { var client: TeamClient? }
        let box = Box(), k1 = TV.obj("lbd1")["dk"] as! String
        let env = try makeEnv { _ in box.client?.wipe(oneTeam ? TV.team : nil); return .init(body: js(["keys": [["n": 1, "key": k1]]])) }
        try enrolled(env)
        box.client = env.client
        #expect(try await env.client.dataKeys(TV.team) == [])
        #expect(env.secrets.value.allSatisfy { $0.isZero })
        #expect(throws: LoginBillingError(code: "no_data_key")) { _ = try env.client.seal(TV.team, context: "r", plain: Data("x".utf8)) }
    }

    @Test func teamRoutesRefusePlainHttpOnAPrivateLan() throws {
        for bad in ["http://192.168.1.10:8080", "http://10.0.0.5", "http://mybox.local"] {
            #expect(throws: LoginBillingError(code: "bad_request")) { _ = try TeamClient(origin: URL(string: bad)!, appId: TV.appId, store: ListStore()) }
        }
        for ok in ["http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "https://192.168.1.10"] {
            _ = try TeamClient(origin: URL(string: ok)!, appId: TV.appId, store: ListStore())
        }
    }

    @Test func aSecondFetchZeroesTheFirstOnes() async throws {
        let env = try Self.env()
        try await env.client.dataKeys(TV.team)
        try await env.client.dataKeys(TV.team)
        #expect(env.secrets.value.count == 4 && env.secrets.value.prefix(2).allSatisfy { $0.isZero } && env.secrets.value.suffix(2).allSatisfy { !$0.isZero })
    }

    @Test func aMalformedKeyIsRefusedAndHoldsNothing() async throws {
        let env = try makeEnv { _ in .init(body: js(["keys": [["n": 1, "key": TV.obj("lbd1")["dk"] as! String], ["n": 2, "key": "AAAA"]]])) }
        try enrolled(env)
        await #expect(throws: LoginBillingError(code: "bad_response")) { try await env.client.dataKeys(TV.team) }
        #expect(env.secrets.value.allSatisfy { $0.isZero })
        #expect(throws: LoginBillingError(code: "no_data_key")) { _ = try env.client.seal(TV.team, context: "r", plain: Data("x".utf8)) }
    }
}

// MARK: the until statement

@Suite struct TeamUntilTests {
    static func statement() -> (UntilStatement, [String]) {
        let u = TV.obj("until")
        return (UntilStatement(until: TV.int(u, "until"), issued: TV.int(u, "issued"), signer: u["signer"] as! String, s: u["s"] as! String), [u["signer"] as! String])
    }
    static func client() throws -> TeamClient { try makeEnv { _ in .init(body: "{}") }.client }

    @Test func aGoodStatementVerifies() throws {
        let (st, reps) = Self.statement()
        #expect(try Self.client().verifyUntil(TV.team, until: st, representativeKeys: reps))
        let me = TeamMe(team: TV.team, entry: "E", role: .member, until: st, writableUntil: st.until, writable: true, representativeKeys: reps)
        #expect(try Self.client().verifyUntil(me))
        #expect(try !Self.client().verifyUntil(TeamMe(team: TV.team, entry: "E", role: .member, until: nil, writableUntil: nil, writable: false, representativeKeys: reps)))
    }

    @Test func aSignerThatIsNotTheRepresentativesIsRefused() throws {
        let (st, _) = Self.statement(), c = try Self.client()
        #expect(!c.verifyUntil(TV.team, until: st, representativeKeys: []))
        #expect(!c.verifyUntil(TV.team, until: st, representativeKeys: [TV.obj("R")["pub"] as! String]))
    }

    @Test func aBadSignatureOrATamperedStatementIsRefused() throws {
        let (st, reps) = Self.statement(), c = try Self.client()
        let device = try P256.Signing.PrivateKey(rawRepresentation: TV.data((TV.obj("until")["device"] as! [String: String])["d"]!))
        #expect(Keyholes.publicKey(of: device) == st.signer)
        let other = try Keyholes.sign("another text", with: device)
        #expect(!c.verifyUntil(TV.team, until: UntilStatement(until: st.until, issued: st.issued, signer: st.signer, s: other), representativeKeys: reps))
        #expect(!c.verifyUntil(TV.team, until: UntilStatement(until: st.until + 1, issued: st.issued, signer: st.signer, s: st.s), representativeKeys: reps))
        #expect(!c.verifyUntil(TV.team, until: UntilStatement(until: st.until, issued: st.issued + 1, signer: st.signer, s: st.s), representativeKeys: reps))
        #expect(!c.verifyUntil("EiIiIiIiIiIiIiIiIiIiIg", until: st, representativeKeys: reps))
    }

    @Test func theHighSTwinAndANonCanonicalSignatureAreRefused() throws {
        let (st, reps) = Self.statement(), c = try Self.client()
        let order: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51]
        let raw = [UInt8](TV.data(st.s))
        var s = Array(raw.suffix(32)), borrow = 0
        for i in stride(from: 31, through: 0, by: -1) { var d = Int(order[i]) - Int(s[i]) - borrow; borrow = d < 0 ? 1 : 0; if d < 0 { d += 256 }; s[i] = UInt8(d) }
        let high = Binding.b64u(Data(raw.prefix(32)) + Data(s))
        #expect(!c.verifyUntil(TV.team, until: UntilStatement(until: st.until, issued: st.issued, signer: st.signer, s: high), representativeKeys: reps))
        #expect(!c.verifyUntil(TV.team, until: UntilStatement(until: st.until, issued: st.issued, signer: st.signer, s: st.s + "="), representativeKeys: reps))
    }

    // writeUntilIfDue

    static func me(role: String = "representative", writable: Int64?) -> Stub.Answer {
        .init(body: js(["team": TV.team, "entry": "ENTRY", "role": role, "until": NSNull(), "writableUntil": writable.map { $0 as Any } ?? NSNull(), "writable": true, "representativeKeys": []]))
    }
    static func date(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }

    @Test func nothingIsAskedWhenTheStoreHasNoExpiry() async throws {
        let env = try makeEnv { _ in Self.me(writable: nil) }
        try enrolled(env)
        #expect(try await env.client.writeUntilIfDue(TV.team, storeUntil: nil) == false)
        #expect(env.stub.seen.isEmpty)
    }

    @Test func itPostsOnlyWhenTheStoreIsMoreThanAnHourBeyondTheKeptDate() async throws {
        let kept = clockNow + 86_400_000
        for (delta, due) in [(Int64(-1000), false), (3_600_000, false), (3_600_001, true), (30 * 86_400_000, true)] {
            let env = try makeEnv { s in s.path == "team/me" ? Self.me(writable: kept) : .init(body: js(["until": kept + delta, "writable": true])) }
            let d = try enrolled(env)
            #expect(try await env.client.writeUntilIfDue(TV.team, storeUntil: Self.date(kept + delta)) == due, "\(delta)")
            #expect(env.stub.seen.map { $0.path } == (due ? ["team/me", "team/until"] : ["team/me"]), "\(delta)")
            guard due else { continue }
            // the signed until text, issued now by the device clock, signed by D, which also signs the request
            let s = env.stub.seen[1], p = try checked(env, s)
            let st = UntilStatement(until: kept + delta, issued: clockNow, signer: Keyholes.publicKey(of: d), s: s.json["s"] as! String)
            #expect(Set(s.json.keys) == ["until", "issued", "signer", "s"] && p.k == st.signer)
            #expect(s.json["until"] as? Int64 == st.until && s.json["issued"] as? Int64 == st.issued && s.json["signer"] as? String == st.signer)
            #expect(try env.client.verifyUntil(TV.team, until: st, representativeKeys: [st.signer]))
        }
    }

    @Test func twoTeamsPaidByTwoSubscriptionsOfOneAccountWriteSeparateDatesAndAPurchaseWithoutTheTokenPaysNone() async throws {
        let env = try makeEnv { s in s.path == "team/me" ? Self.me(writable: nil) : .init(body: js(["until": 0, "writable": true])) }
        try enrolled(env)
        let c = env.client
        let t1 = c.teamToken(TV.team), other = c.teamToken("ZZZZZZZZZZZZZZZZZZZZZZ")
        #expect(t1 != other)
        let soon = clockNow + 20 * 86_400_000, later = clockNow + 40 * 86_400_000
        // the account holds a subscription for this team (20 days left), one for another team (40 days) and one bought with no token
        let held = [TeamPurchase(appAccountToken: t1, expiration: Self.date(soon)), TeamPurchase(appAccountToken: other, expiration: Self.date(later)), TeamPurchase(appAccountToken: nil, expiration: Self.date(later))]
        #expect(try await c.writeUntilIfDue(TV.team, purchases: held))
        let posted = env.stub.seen.filter { $0.path == "team/until" }
        #expect(posted.count == 1 && posted[0].json["until"] as? Int64 == soon, "this team's date is its own subscription's, not the later ones")
        #expect(try await c.writeUntilIfDue(TV.team, purchases: [TeamPurchase(appAccountToken: nil, expiration: Self.date(later)), TeamPurchase(appAccountToken: other, expiration: Self.date(later))]) == false, "a purchase without the token pays no team")
        #expect(env.stub.seen.filter { $0.path == "team/until" }.count == 1)
    }

    @Test func aTeamWithNoKeptDateTakesTheFirstExpiryAndAFarOneIsCapped() async throws {
        let env = try makeEnv { s in s.path == "team/me" ? Self.me(writable: nil) : .init(body: js(["until": 0, "writable": true])) }
        try enrolled(env)
        #expect(try await env.client.writeUntilIfDue(TV.team, storeUntil: Self.date(clockNow + 1000 * 86_400_000)))
        #expect(env.stub.seen[1].json["until"] as? Int64 == clockNow + 400 * 86_400_000)
    }

    @Test func aDeviceThatIsNotTheRepresentativePostsNothing() async throws {
        let env = try makeEnv { _ in Self.me(role: "administrator", writable: nil) }
        try enrolled(env)
        #expect(try await env.client.writeUntilIfDue(TV.team, storeUntil: Self.date(clockNow + 86_400_000)) == false)
        #expect(env.stub.seen.map { $0.path } == ["team/me"])
    }
}


// 0.27.2: the ready proofs give the team nonce to the provider exactly as the server's check expects it.
@Suite struct TeamSignInTests {
    /// What the server expects for a join: b64u(SHA-256("lbt1|join|" + q + "|" + D)).
    static func expected() -> String { Binding.b64u(Data(SHA256.hash(data: Data(("lbt1|join|" + TV.q + "|" + "DPUB").utf8)))) }

    @MainActor @Test func appleGetsTheNonceUnhashedAndNoScope() async throws {
        let n = Self.expected()
        let request = AppleSignIn.makeRequest(nonce: n)
        #expect(request.nonce == n, "Apple puts into the token what the request carries: the server compares this text")
        #expect(request.requestedScopes?.isEmpty ?? true)    }

    @Test func googleCarriesTheNonceAsIsAndOpenidOnly() throws {
        let n = Self.expected()
        let url = try #require(GoogleSignIn.authURL(clientId: "123-abc.apps.googleusercontent.com", nonce: n, state: "s", challenge: "c"))
        let items = Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        #expect(items["nonce"] == n); #expect(items["scope"] == "openid")
    }

    @Test func theProofsAreProviderProofsOfTheRightKind() {
        let anchor: @MainActor () -> ASPresentationAnchor = { ASPresentationAnchor() }
        if case .provider(let p, _) = TeamProof.apple(anchor: anchor) { #expect(p == .apple) } else { Issue.record("not a provider proof") }
        if case .provider(let p, _) = TeamProof.google(clientId: "123-abc.apps.googleusercontent.com", anchor: anchor) { #expect(p == .google) } else { Issue.record("not a provider proof") }
    }
}


// 0.27.2 (12.5): which purchase pays which team.
@Suite struct TeamTokenTests {
    @Test func theTokenOfEachStoreIsTheVectors() {
        let t = TV.obj("teamToken")
        #expect(Binding.b64u(TeamCrypto.slot(appId: TV.appId, team: t["team"] as! String)) == t["hash"] as! String)
        let u = TeamCrypto.appleToken(appId: TV.appId, team: t["team"] as! String)
        #expect(u.uuidString.lowercased() == t["appleAppAccountToken"] as! String)
        #expect(u.uuid.6 >> 4 == 5); #expect(u.uuid.8 >> 6 == 0b10)
        #expect(t["playObfuscatedProfileId"] as! String == t["hash"] as! String)
    }

}
