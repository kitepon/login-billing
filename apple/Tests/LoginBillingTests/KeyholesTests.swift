import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// The shared vectors of contract 1.47 (docs/keyholes.md; vectors/keyholes/cases.json): every case, text byte for byte, valid and tampered signatures.
struct KeyholeVectors {
    struct Request: Sendable, CustomTestStringConvertible {
        let name, k, method, path, body, origin, n, text, header, s: String
        let t: Int64
        let tampered: [String: String]
        var testDescription: String { name }
    }
    struct AddCase: Sendable, CustomTestStringConvertible {
        let name, key, signer, text, s: String
        let role: KeyholeRole
        let issued: Int64
        let tampered: [String: String]
        var testDescription: String { name }
    }

    nonisolated(unsafe) static let root: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/keyholes/cases.json").path) { dir.deleteLastPathComponent() }
        return try! JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/keyholes/cases.json"))) as! [String: Any]
    }()
    static var appId: String { root["appId"] as! String }
    /// d (b64u scalar) by public point.
    static var privateByPub: [String: String] {
        Dictionary(uniqueKeysWithValues: (root["keys"] as! [String: [String: String]]).values.map { ($0["pub"]!, $0["d"]!) })
    }
    static func privateKey(_ pub: String) -> P256.Signing.PrivateKey { try! .init(rawRepresentation: Binding.fromB64u(privateByPub[pub]!)!) }

    static var requests: [Request] {
        (root["requests"] as! [[String: Any]]).map {
            Request(name: $0["name"] as! String, k: $0["k"] as! String, method: $0["method"] as! String, path: $0["path"] as! String, body: $0["body"] as! String,
                    origin: $0["origin"] as! String, n: $0["n"] as! String, text: $0["text"] as! String, header: $0["header"] as! String, s: $0["s"] as! String,
                    t: ($0["t"] as! NSNumber).int64Value, tampered: $0["tampered"] as! [String: String])
        }
    }
    static var adds: [AddCase] {
        (root["adds"] as! [[String: Any]]).map {
            AddCase(name: $0["name"] as! String, key: $0["key"] as! String, signer: $0["signer"] as! String, text: $0["text"] as! String, s: $0["s"] as! String,
                    role: KeyholeRole(rawValue: $0["role"] as! String)!, issued: ($0["issued"] as! NSNumber).int64Value, tampered: $0["tampered"] as! [String: String])
        }
    }
}

@Suite struct KeyholeVectorsTests {
    static let appId = KeyholeVectors.appId

    private func text(_ r: KeyholeVectors.Request) -> String {
        Keyholes.requestText(appId: Self.appId, key: r.k, method: r.method, path: r.path, body: Data(r.body.utf8), origin: r.origin, t: r.t, nonce: r.n)
    }

    @Test(arguments: KeyholeVectors.requests) func requestTextAndHeaderAreByteExact(_ r: KeyholeVectors.Request) {
        #expect(text(r) == r.text)
        #expect(Keyholes.headerValue(key: r.k, t: r.t, nonce: r.n, signature: r.s) == r.header)
    }

    @Test(arguments: KeyholeVectors.requests) func requestSignatureVerifiesAndTamperedOnesAreRefused(_ r: KeyholeVectors.Request) {
        #expect(Keyholes.verify(key: r.k, text: r.text, signature: r.s))
        #expect(!Keyholes.verify(key: r.k, text: r.text, signature: r.tampered["s"]!))
        #expect(!Keyholes.verify(key: r.k, text: r.tampered["otherPath"]!, signature: r.s))
        #expect(!Keyholes.verify(key: r.k, text: r.tampered["otherOrigin"]!, signature: r.s))
    }

    @Test(arguments: KeyholeVectors.requests) func ownSignatureOfTheVectorTextVerifies(_ r: KeyholeVectors.Request) throws {
        let s = try Keyholes.sign(text(r), with: KeyholeVectors.privateKey(r.k))
        #expect(Binding.fromB64u(s)?.count == 64)
        #expect(Keyholes.verify(key: r.k, text: r.text, signature: s))
        #expect(!Keyholes.verify(key: r.k, text: r.tampered["otherPath"]!, signature: s))
        #expect(Keyholes.publicKey(of: KeyholeVectors.privateKey(r.k)) == r.k)
    }

    @Test(arguments: KeyholeVectors.adds) func addTextIsByteExactAndItsSignatureVerifies(_ a: KeyholeVectors.AddCase) {
        #expect(Keyholes.addText(appId: Self.appId, key: a.key, role: a.role, issued: a.issued, signer: a.signer) == a.text)
        #expect(Keyholes.verifyAdd(appId: Self.appId, Add(key: a.key, role: a.role, issued: a.issued, signer: a.signer, s: a.s)))
    }

    @Test(arguments: KeyholeVectors.adds) func tamperedAddsAreRefused(_ a: KeyholeVectors.AddCase) {
        for s in a.tampered.values { #expect(!Keyholes.verifyAdd(appId: Self.appId, Add(key: a.key, role: a.role, issued: a.issued, signer: a.signer, s: s))) }
        #expect(!Keyholes.verifyAdd(appId: Self.appId, Add(key: a.key, role: a.role == .parent ? .child : .parent, issued: a.issued, signer: a.signer, s: a.s)))
        #expect(!Keyholes.verifyAdd(appId: Self.appId, Add(key: a.key, role: a.role, issued: a.issued + 1, signer: a.signer, s: a.s)))
        #expect(!Keyholes.verifyAdd(appId: "other.app", Add(key: a.key, role: a.role, issued: a.issued, signer: a.signer, s: a.s)))
    }

    @Test(arguments: KeyholeVectors.adds) func signAddWithTheVectorKeyMakesTheVectorTextAndVerifies(_ a: KeyholeVectors.AddCase) throws {
        let add = try Keyholes.signAdd(appId: Self.appId, key: a.key, role: a.role, issued: a.issued, signer: KeyholeVectors.privateKey(a.signer))
        #expect(add.signer == a.signer && add.key == a.key && add.role == a.role && add.issued == a.issued)
        #expect(Keyholes.verifyAdd(appId: Self.appId, add))
        #expect(Keyholes.verify(key: a.signer, text: a.text, signature: add.s))
    }

    @Test func anAddIsSentAsKeyRoleIssuedSignerS() throws {
        let a = KeyholeVectors.adds[0]
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(Add(key: a.key, role: a.role, issued: a.issued, signer: a.signer, s: a.s))) as! [String: Any]
        #expect(Set(json.keys) == ["key", "role", "issued", "signer", "s"])
        #expect(json["role"] as? String == "child" && (json["issued"] as? NSNumber)?.int64Value == a.issued)
    }

    @Test func signAddWithTheDeviceKeyNamesItselfAsSigner() async throws {
        let keys = DeviceKeys(store: InMemoryPassStore())
        let own = try await keys.use(provider: "apple", subject: "001", leave: {})
        let child = KeyholeVectors.adds[0].key
        let add = try Keyholes.signAdd(appId: Self.appId, key: child, role: .child, issued: Date(timeIntervalSince1970: 1795000000), keys: keys)
        #expect(add.signer == own && add.issued == 1795000000000)
        #expect(Keyholes.verifyAdd(appId: Self.appId, add))
        #expect(throws: LoginBillingError(code: "bad_request")) { try Keyholes.signAdd(appId: Self.appId, key: "short", role: .child, keys: keys) }
        #expect(throws: LoginBillingError(code: "not_signed_in")) { try Keyholes.signAdd(appId: Self.appId, key: child, role: .child, keys: DeviceKeys(store: InMemoryPassStore())) }
    }

    @Test func garbageKeysAndSignaturesAreRefused() {
        let r = KeyholeVectors.requests[0]
        for bad in ["", "AAAA", r.k + "A", "!!!"] {
            #expect(!Keyholes.verify(key: bad, text: r.text, signature: r.s))
            #expect(!Keyholes.verify(key: r.k, text: r.text, signature: bad))
        }
    }

    @Test func theAppIdIsOneToHundredTwentyEightCharactersWithoutANewline() throws {
        try Keyholes.validate(appId: String(repeating: "a", count: 128))
        for bad in ["", String(repeating: "a", count: 129), "a\nb"] { #expect(throws: LoginBillingError(code: "bad_request")) { try Keyholes.validate(appId: bad) } }
    }
}

// MARK: 1.48 vectors and rules

@Suite struct Keyholes148Tests {
    private static var section: (String) -> [[String: Any]] { { KeyholeVectors.root[$0] as! [[String: Any]] } }

    @Test func refusedCasesAreRefused() {
        let cases = Self.section("refused")
        #expect(!cases.isEmpty)
        for c in cases {
            let key = c["key"] as! String, text = c["text"] as! String, s = c["s"] as! String
            #expect(!Keyholes.verify(key: key, text: text, signature: s), "\(c["name"] as! String)")
        }
    }

    @Test func helloHashesAreByteExact() {
        for c in Self.section("helloHash") {
            #expect(Keyholes.helloHash(t: c["t"] as! String, k: c["k"] as? String, r: c["r"] as? String) == c["h"] as? String, "\(c["name"] as! String)")
        }
        #expect(Keyholes.helloHash(t: "t", k: "k", r: nil) == nil && Keyholes.helloHash(t: "t", k: nil, r: "child") == nil)
    }

    @Test func addNoncesAreByteExact() {
        for c in Self.section("addNonce") {
            let signer = Binding.fromB64u(c["signer"] as! String)!
            #expect(Keyholes.addNonce(id: c["id"] as! String, signer: signer) == c["nonce"] as? String, "\(c["name"] as! String)")
            #expect(localNonce(prefix: "lbp2", id: c["id"] as! String) == c["plain"] as? String)
        }
    }

    /// Signing is low s whatever the key and text: about half of the raw CryptoKit signatures are high.
    @Test func everySignatureIsLowS() throws {
        let key = P256.Signing.PrivateKey()
        var turned = 0
        for i in 0..<64 {
            let text = "text \(i)"
            let raw = try key.signature(for: Data(text.utf8)).rawRepresentation
            if !Keyholes.isLowS(raw) { turned += 1 }
            let s = try Keyholes.sign(text, with: key)
            #expect(Keyholes.isLowS(Binding.fromB64u(s)!))
            #expect(Keyholes.verify(key: Keyholes.publicKey(of: key), text: text, signature: s))
        }
        #expect(turned > 0)                     // the check had something to turn
    }

    @Test func aHighSTwinTurnsIntoTheLowSOne() {
        let r = KeyholeVectors.requests[0]
        let high = Binding.fromB64u(Self.section("refused")[0]["s"] as! String)!
        #expect(!Keyholes.isLowS(high) && Binding.b64u(Keyholes.lowS(high)) == r.s)
    }

    @Test func nonCanonicalTextsAreRefused() {
        let r = KeyholeVectors.requests[0]
        #expect(Binding.fromCanonicalB64u(r.k) != nil && Binding.fromCanonicalB64u(r.k + "=") == nil)
        let spare = Self.section("refused")[1]["s"] as! String      // the vector's spare-bit spelling of a signature
        #expect(Binding.fromB64u(spare) != nil && Binding.fromCanonicalB64u(spare) == nil)
    }

    @Test func theAppIdIsCountedInUTF16CodeUnits() throws {
        try Keyholes.validate(appId: String(repeating: "😀", count: 64))                // 128 units
        #expect(throws: LoginBillingError(code: "bad_request")) { try Keyholes.validate(appId: String(repeating: "😀", count: 65)) }   // 65 characters, 130 units
    }
}

@Suite struct DeviceKeysTests {
    @Test func theAccountIsTheHexHashOfProviderColonSubject() {
        #expect(DeviceKeys.accountHash(provider: "apple", subject: "001234.abcd") == "d81e6dcfdbefb4f2ce3228800565ff9cabdb2872ad33881def2383fbd1371279")
        #expect(DeviceKeys.accountHash(provider: "apple", subject: "x").count == 64)
        #expect(DeviceKeys.accountHash(provider: "apple", subject: "x") != DeviceKeys.accountHash(provider: "google", subject: "x"))
    }

    @Test func theSameAccountGoesOnWithTheSameKeyAndNeverLeaves() async throws {
        let store = InMemoryPassStore()
        let first = try await DeviceKeys(store: store).use(provider: "apple", subject: "a", leave: {})
        let left = Locked(0)
        let again = try await DeviceKeys(store: store).use(provider: "apple", subject: "a", leave: { left.value += 1 })
        #expect(again == first && left.value == 0)
        #expect(Binding.fromB64u(first)?.count == 65)
        #expect(try DeviceKeys(store: store).publicKey() == first)
    }

    @Test func theKeyIsKeptAsItsRawRepresentationUnderTheAccountHash() async throws {
        let store = InMemoryPassStore()
        let pub = try await DeviceKeys(store: store).use(provider: "google", subject: "s", leave: {})
        let hash = DeviceKeys.accountHash(provider: "google", subject: "s")
        let raw = try #require(try store.read("keyhole:" + hash))
        #expect(Keyholes.publicKey(of: try P256.Signing.PrivateKey(rawRepresentation: raw)) == pub)
        #expect(try store.read("keyhole") == Data(hash.utf8))
    }

    @Test func anotherAccountLeavesWithTheOldKeyThenDeletesItAndMakesANewOne() async throws {
        let store = InMemoryPassStore(), keys = DeviceKeys(store: store)
        let old = try await keys.use(provider: "apple", subject: "a", leave: {})
        let seenInLeave = Locked<String?>(nil), calls = Locked(0)
        let new = try await keys.use(provider: "google", subject: "b", leave: { calls.value += 1; seenInLeave.value = try keys.publicKey() })
        #expect(calls.value == 1 && seenInLeave.value == old)
        #expect(try new != old && keys.publicKey() == new)
        #expect(try store.read("keyhole:" + DeviceKeys.accountHash(provider: "apple", subject: "a")) == nil)
        #expect(try store.read("keyhole:" + DeviceKeys.accountHash(provider: "google", subject: "b")) != nil)
    }

    // 1.73 (11.2): a parent has a key before any sign-in; the first sign-in binds that very key in place.
    @Test func anUnboundKeyIsMadeOnceReusedAndBoundInPlaceByTheFirstSignIn() async throws {
        let store = InMemoryPassStore(), keys = DeviceKeys(store: store)
        #expect(try keys.publicKey() == nil)
        let unbound = try keys.ensureUnboundKey()
        #expect(try DeviceKeys(store: store).ensureUnboundKey() == unbound && keys.publicKey() == unbound)
        #expect(try keys.privateKey(provider: "apple", subject: "a") == nil)   // no account owns it yet
        let left = Locked(0)
        let bound = try await keys.use(provider: "apple", subject: "a", leave: { left.value += 1 })
        #expect(bound == unbound && left.value == 0)
        let hash = DeviceKeys.accountHash(provider: "apple", subject: "a")
        #expect(try store.read("keyhole") == Data(hash.utf8) && store.read("keyhole:" + hash) != nil && store.read("keyhole:unbound") == nil)
        #expect(try keys.privateKey(provider: "apple", subject: "a") != nil)
        // bound now: the same account keeps it, ensure reuses it, another account leaves and rotates
        #expect(try await keys.use(provider: "apple", subject: "a", leave: { left.value += 1 }) == unbound && left.value == 0)
        #expect(try keys.ensureUnboundKey() == unbound)
        let other = try await keys.use(provider: "google", subject: "b", leave: { left.value += 1 })
        #expect(left.value == 1 && other != unbound)
    }

    @Test func anUnboundKeyStartsAndSignsAndIsTheSameKeyAfterBinding() async throws {
        let stub = Stub { _ in .init(body: #"{"entry":"ENTRY","role":"parent"}"#) }
        let keys = DeviceKeys(store: InMemoryPassStore())
        let unbound = try keys.ensureUnboundKey()
        let (client, _, _) = try await KeyholeClientTests.make(stub, keys: keys, signedIn: false)
        _ = try await client.start()
        _ = try await keys.use(provider: "apple", subject: "a", leave: {})
        _ = try await client.start()
        let keysSeen = try stub.seen.map { try KeyholeClientTests.parse(try #require($0.keyHeader)).k }
        #expect(keysSeen == [unbound, unbound])
    }

    @Test func aFailedLeaveDoesNotKeepTheOldKey() async throws {
        let keys = DeviceKeys(store: InMemoryPassStore())
        let old = try await keys.use(provider: "apple", subject: "a", leave: {})
        let new = try await keys.use(provider: "apple", subject: "b", leave: { throw LoginBillingError(code: "network") })
        #expect(try new != old && keys.publicKey() == new)
    }

    @Test func deleteKeyRemovesEverythingAndTwiceIsFine() async throws {
        let store = InMemoryPassStore(), keys = DeviceKeys(store: store)
        _ = try await keys.use(provider: "apple", subject: "a", leave: {})
        try keys.deleteKey()
        try keys.deleteKey()
        #expect(try keys.publicKey() == nil)
        #expect(try store.read("keyhole") == nil && store.read("keyhole:" + DeviceKeys.accountHash(provider: "apple", subject: "a")) == nil)
        #expect(throws: LoginBillingError(code: "not_signed_in")) { _ = try keys.privateKey() }
    }

    @Test func aDamagedKeyItemIsReplacedForTheSameAccount() async throws {
        let store = InMemoryPassStore(), keys = DeviceKeys(store: store)
        let old = try await keys.use(provider: "apple", subject: "a", leave: {})
        try store.write("keyhole:" + DeviceKeys.accountHash(provider: "apple", subject: "a"), Data([1, 2, 3]))
        let new = try await keys.use(provider: "apple", subject: "a", leave: {})
        #expect(try new != old && keys.publicKey() == new)
    }
}

@Suite struct KeyholeClientTests {
    static let appId = "dev.example.app"
    static let clockNow: Int64 = 1_795_000_000_000

    struct Parsed { let k: String, t: Int64, n: String, s: String }
    static func parse(_ header: String) throws -> Parsed {
        let parts = header.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        #expect(parts.count == 5 && parts[0] == "v1")
        func field(_ i: Int, _ name: String) throws -> String { try #require(parts[i].hasPrefix(name + "=") ? String(parts[i].dropFirst(name.count + 1)) : nil) }
        return Parsed(k: try field(1, "k"), t: Int64(try field(2, "t")) ?? -1, n: try field(3, "n"), s: try field(4, "s"))
    }

    static func make(_ stub: Stub, keys: DeviceKeys? = nil, signedIn: Bool = true) async throws -> (KeyholeClient, DeviceKeys, String) {
        let keys = keys ?? DeviceKeys(store: InMemoryPassStore())
        let pub = signedIn ? try await keys.use(provider: "apple", subject: "a", leave: {}) : ""
        let session = URLSession(configuration: stub.configuration, delegate: NoRedirect(), delegateQueue: nil)
        let client = try KeyholeClient(origin: stub.baseURL, appId: appId, keys: keys, session: session, clock: { clockNow })
        return (client, keys, pub)
    }

    static func verified(_ p: Parsed, method: String, path: String, body: String, origin: String) -> Bool {
        let text = Keyholes.requestText(appId: appId, key: p.k, method: method, path: path, body: Data(body.utf8), origin: origin, t: p.t, nonce: p.n)
        return Keyholes.verify(key: p.k, text: text, signature: p.s)
    }

    @Test func aProductsOwnCallRefusedForTheTimeGivesTheServerTimeBack() async throws {
        // 1.48 11.10: the product read "now" from its own call's 401 time_off answer; the next header is signed with it
        let stub = Stub { _ in .init(body: "{}") }
        let (client, _, _) = try await Self.make(stub)
        let url = stub.baseURL.appendingPathComponent("x")
        #expect(try Self.parse(try #require(try client.header(method: "GET", url: url, body: Data()))).t == Self.clockNow)
        client.useServerTime(Self.clockNow + 300_000)
        #expect(try Self.parse(try #require(try client.header(method: "GET", url: url, body: Data()))).t == Self.clockNow + 300_000)
    }

    @Test func startSendsASignedRequestWithTheDocumentedFields() async throws {
        let stub = Stub { _ in .init(body: #"{"entry":"ENTRY","role":"parent"}"#) }
        let (client, _, pub) = try await Self.make(stub)
        let answer = try await client.start()
        #expect(answer == KeyholeEntry(entry: "ENTRY", role: .parent))
        let seen = try #require(stub.seen.first)
        #expect(seen.path == "keys/start" && seen.rawBody == #"{"role":"parent"}"#)
        let p = try Self.parse(try #require(seen.keyHeader))
        #expect(p.k == pub && p.t == Self.clockNow && Binding.fromB64u(p.n)?.count == 16 && Binding.fromB64u(p.s)?.count == 64)
        #expect(Self.verified(p, method: "POST", path: "/auth/v1/keys/start", body: seen.rawBody, origin: "https://" + stub.host))
    }

    @Test func timeOffSetsTheOffsetAndTheSameCallIsRetriedOnceWithANewNonce() async throws {
        let calls = Locked(0)
        let serverNow: Int64 = Self.clockNow + 500_000
        let stub = Stub { _ in
            calls.value += 1
            return calls.value == 1 ? .init(status: 401, body: #"{"error":"time_off","now":\#(serverNow)}"#) : .init(body: #"{"entry":"E","role":"parent"}"#)
        }
        let (client, _, _) = try await Self.make(stub)
        _ = try await client.start()
        #expect(stub.seen.count == 2)
        let first = try Self.parse(try #require(stub.seen[0].keyHeader)), second = try Self.parse(try #require(stub.seen[1].keyHeader))
        #expect(first.t == Self.clockNow && second.t == serverNow && first.n != second.n && first.s != second.s)
        #expect(stub.seen[1].rawBody == stub.seen[0].rawBody)
        #expect(Self.verified(second, method: "POST", path: "/auth/v1/keys/start", body: stub.seen[1].rawBody, origin: "https://" + stub.host))
        // the offset is kept: the next call is already on the server's time
        _ = try await client.start()
        #expect(try Self.parse(try #require(stub.seen[2].keyHeader)).t == serverNow)
    }

    @Test func aSecondTimeOffGivesUp() async throws {
        let stub = Stub { _ in .init(status: 401, body: #"{"error":"time_off","now":1795000500000}"#) }
        let (client, _, _) = try await Self.make(stub)
        await #expect(throws: LoginBillingError(code: "time_off", status: 401)) { _ = try await client.start() }
        #expect(stub.seen.count == 2)
    }

    @Test func otherErrorsAreNotRetriedAndKeepCodeAndStatus() async throws {
        let stub = Stub { _ in .init(status: 403, body: #"{"error":"not_parent"}"#) }
        let (client, _, _) = try await Self.make(stub)
        await #expect(throws: LoginBillingError(code: "not_parent", status: 403)) { _ = try await client.signOutOthers() }
        #expect(stub.seen.count == 1)
        let bare = Stub { _ in .init(status: 500, body: "oops") }
        let (client2, _, _) = try await Self.make(bare)
        await #expect(throws: LoginBillingError(code: "internal", status: 500)) { _ = try await client2.start() }
    }

    @Test func sendAddPostsTheAddUnderAddAndSignOutOthersAnswersTheCount() async throws {
        let stub = Stub { seen in seen.path == "keys/others" ? .init(body: #"{"removed":3}"#) : .init(body: #"{"entry":"E","role":"child"}"#) }
        let (client, _, _) = try await Self.make(stub)
        let a = KeyholeVectors.adds[0]
        let add = Add(key: a.key, role: a.role, issued: a.issued, signer: a.signer, s: a.s)
        #expect(try await client.sendAdd(add) == KeyholeEntry(entry: "E", role: .child))
        let sent = try #require(stub.seen[0].json["add"] as? [String: Any])
        #expect(stub.seen[0].path == "keys/accept" && sent["key"] as? String == a.key && sent["role"] as? String == "child" && sent["signer"] as? String == a.signer && sent["s"] as? String == a.s)
        #expect(try await client.signOutOthers() == 3)
        #expect(stub.seen[1].path == "keys/others" && stub.seen[1].rawBody == "{}")
    }

    @Test func leaveSendsTheSignedCallThenDeletesTheKey() async throws {
        let stub = Stub { _ in .init(body: "{}") }
        let (client, keys, _) = try await Self.make(stub)
        try await client.leave()
        #expect(stub.seen.map(\.path) == ["keys/leave"] && stub.seen[0].keyHeader != nil)
        #expect(try keys.publicKey() == nil)
    }

    @Test func leaveDeletesTheKeyEvenWhenTheServerCannotBeReached() async throws {
        let stub = Stub { _ in throw URLError(.notConnectedToInternet) }
        let (client, keys, _) = try await Self.make(stub)
        await #expect(throws: LoginBillingError(code: "request_failed")) { try await client.leave() }
        #expect(try keys.publicKey() == nil)
    }

    @Test func leaveWithoutAKeyHasNothingToDo() async throws {
        let stub = Stub { _ in .init(body: "{}") }
        let (client, _, _) = try await Self.make(stub, signedIn: false)
        try await client.leave()
        #expect(stub.seen.isEmpty)
    }

    @Test func aCallWithoutAKeyIsNotSignedInAndNothingIsSent() async throws {
        let stub = Stub { _ in .init(body: "{}") }
        let (client, _, _) = try await Self.make(stub, signedIn: false)
        await #expect(throws: LoginBillingError(code: "not_signed_in")) { _ = try await client.start() }
        #expect(stub.seen.isEmpty)
    }

    @Test func headerIsGivenOnlyForTheConfiguredOrigin() async throws {
        let stub = Stub { _ in .init(body: "{}") }
        let (client, _, pub) = try await Self.make(stub)
        let url = URL(string: "https://\(stub.host)/api/v1/items?x=1&y=%20z")!
        let value = try #require(try client.header(method: "post", url: url, body: Data(#"{"a":1}"#.utf8)))
        let p = try Self.parse(value)
        #expect(p.k == pub)
        #expect(Self.verified(p, method: "POST", path: "/api/v1/items?x=1&y=%20z", body: #"{"a":1}"#, origin: "https://" + stub.host))
        #expect(try client.header(method: "GET", url: URL(string: "https://\(stub.host)")!, body: Data()) != nil)
        for other in ["https://evil.example/api/v1/items", "http://\(stub.host)/x", "https://\(stub.host):8443/x"] {
            #expect(try client.header(method: "GET", url: URL(string: other)!, body: Data()) == nil)
        }
        let (signedOut, _, _) = try await Self.make(stub, signedIn: false)
        #expect(try signedOut.header(method: "GET", url: url, body: Data()) == nil)
    }

    @Test func theClientRefusesABadAppIdOrOrigin() throws {
        let keys = DeviceKeys(store: InMemoryPassStore())
        #expect(throws: LoginBillingError(code: "bad_request")) { _ = try KeyholeClient(origin: URL(string: "https://a.example")!, appId: "a\nb", keys: keys) }
        #expect(throws: LoginBillingError(code: "bad_request")) { _ = try KeyholeClient(origin: URL(string: "ftp://a.example")!, appId: "app", keys: keys) }
    }

    /// 1.76 (11.8): plain http for loopback and private-LAN hosts, never for a public one.
    @Test func plainHttpIsForLoopbackAndPrivateLanOnly() {
        let keys = DeviceKeys(store: InMemoryPassStore())
        for bad in ["http://example.com", "http://8.8.8.8", "http://8.8.8.8:18891", "http://172.15.0.1", "http://172.32.0.1", "http://192.169.1.1", "http://169.255.1.1", "http://[2001:db8::1]", "http://[fec0::1]", "http://[::ffff:8.8.8.8]", "http://x.local.evil.example", "http://mybox.locale"] {
            #expect(throws: LoginBillingError(code: "bad_request"), Comment(rawValue: bad)) { _ = try KeyholeClient(origin: URL(string: bad)!, appId: "app", keys: keys) }
            #expect(throws: LoginBillingError(code: "bad_request"), Comment(rawValue: bad)) { _ = try TeamClient(origin: URL(string: bad)!, appId: "app", store: InMemoryPassStore()) }
        }
        for ok in ["https://example.com", "http://192.168.1.10:18891", "http://10.0.0.5:8080", "http://172.16.0.1", "http://172.31.255.254", "http://169.254.7.7", "http://mybox.local:18891", "http://MyBox.LOCAL", "http://[fd12:3456::1]:18891", "http://[fe80::1]", "http://[::ffff:192.168.1.10]", "http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"] {
            #expect(throws: Never.self, Comment(rawValue: ok)) { _ = try KeyholeClient(origin: URL(string: ok)!, appId: "app", keys: keys) }
        }
    }

    @Test func theAudienceIsSchemeHostAndNonDefaultPort() {
        #expect(homeAudience(of: URL(string: "https://Home.Example:8443/home/v1")!) == "https://home.example:8443")
        #expect(homeAudience(of: URL(string: "https://home.example:443/x")!) == "https://home.example")
        #expect(homeAudience(of: URL(string: "http://192.168.1.5:4180/")!) == "http://192.168.1.5:4180")
        #expect(homeAudience(of: URL(string: "ftp://home.example")!) == nil)
    }
}
