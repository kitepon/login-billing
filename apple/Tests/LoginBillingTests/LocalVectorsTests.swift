import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// The shared vectors of the local form (contract 1.36 section 10; vectors/local/cases.json): every case, at the case file's own `now`.
struct Expect: Decodable, Sendable {
    let ok: Bool?
    let error: String?
    let productId: String?
    let until: Double?
    let original: String?
    let token: String?
    let sub: String?
    let iat: Double?
    let plain: String?
    let id: String?
    let addresses: [String]?
    let port: Int?
    let hash: String?
}

struct FrameCase: Sendable, CustomTestStringConvertible {
    let name: String
    let dir: String
    let frame: String
    let expect: Expect
    var testDescription: String { name }
}

struct QRCase: Sendable, CustomTestStringConvertible {
    let name: String
    let qr: String
    let expect: Expect
    var testDescription: String { name }
}

struct LocalCase: Sendable, CustomTestStringConvertible {
    let name: String
    let a: String
    let b: String
    let expect: Expect
    var testDescription: String { name }
}

enum LocalVectors {
    nonisolated(unsafe) static let root: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/local/cases.json").path) { dir.deleteLastPathComponent() }
        return try! JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/local/cases.json"))) as! [String: Any]
    }()

    static func section(_ key: String) -> [String: Any] { root[key] as! [String: Any] }
    static func date(_ ms: Double) -> Date { Date(timeIntervalSince1970: ms / 1000) }
    static func expect(_ o: Any) throws -> Expect { try JSONDecoder().decode(Expect.self, from: JSONSerialization.data(withJSONObject: o)) }

    static func cases(_ list: Any, _ a: String, _ b: String) -> [LocalCase] {
        (list as! [[String: Any]]).map { LocalCase(name: $0["name"] as! String, a: $0[a] as? String ?? "", b: $0[b] as? String ?? "", expect: try! expect($0["expect"]!)) }
    }

    static var appleCases: [LocalCase] { cases(section("apple")["cases"]!, "jws", "jws") }
    static var sandboxOn: LocalCase { cases([section("apple")["sandboxOn"]!], "jws", "jws")[0] }
    static var playCases: [LocalCase] { cases(section("play")["cases"]!, "data", "sig") }
    static var tokenCases: [LocalCase] {
        (section("tokens")["cases"] as! [[String: Any]]).map {
            LocalCase(name: $0["name"] as! String, a: $0["token"] as! String, b: ($0["use"] as! String) + ":" + ($0["provider"] as! String), expect: try! expect($0["expect"]!))
        }
    }

    static func appleRules(sandbox: Bool) -> AppleRules {
        let a = section("apple"), c = a["config"] as! [String: Any]
        let pem = (a["testRoot"] as! String).split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        return AppleRules(bundleIds: c["bundleIds"] as! [String], products: c["products"] as! [String], sandbox: sandbox, roots: [Data(base64Encoded: pem)!])
    }

    static func playRules() -> PlayRules {
        let c = section("play")["config"] as! [String: Any]
        return PlayRules(packageName: c["packageName"] as! String, products: c["products"] as! [String], publicKey: c["publicKey"] as! String)
    }

    static var frameCases: [FrameCase] {
        (section("frames")["cases"] as! [[String: Any]]).map { FrameCase(name: $0["name"] as! String, dir: $0["dir"] as! String, frame: $0["frame"] as! String, expect: try! frameExpect($0["expect"]!)) }
    }
    static var qrCases: [QRCase] {
        (section("qr")["cases"] as! [[String: Any]]).map { QRCase(name: $0["name"] as! String, qr: $0["qr"] as! String, expect: try! frameExpect($0["expect"]!)) }
    }
    static func frameExpect(_ o: Any) throws -> Expect { try JSONDecoder().decode(Expect.self, from: JSONSerialization.data(withJSONObject: o)) }

    static func ms(_ d: Date?) -> Double? { d.map { ($0.timeIntervalSince1970 * 1000).rounded() } }
}

@Suite struct LocalVectorsTests {
    @Test(arguments: LocalVectors.appleCases) func apple(_ c: LocalCase) throws {
        try appleCheck(c, sandbox: false)
    }

    @Test func appleSandboxOn() throws { try appleCheck(LocalVectors.sandboxOn, sandbox: true) }

    private func appleCheck(_ c: LocalCase, sandbox: Bool) throws {
        let now = LocalVectors.date(LocalVectors.section("apple")["now"] as! Double)
        let rules = LocalVectors.appleRules(sandbox: sandbox)
        if let code = c.expect.error {
            #expect(throws: LoginBillingError(code: code)) { try verifyAppleTransaction(c.a, rules: rules, now: now) }
        } else {
            let proof = try verifyAppleTransaction(c.a, rules: rules, now: now)
            #expect(proof.productId == c.expect.productId)
            #expect(LocalVectors.ms(proof.until) == c.expect.until)
            #expect(proof.original == c.expect.original)
        }
    }

    @Test(arguments: LocalVectors.playCases) func play(_ c: LocalCase) throws {
        let rules = LocalVectors.playRules()
        if let code = c.expect.error {
            #expect(throws: LoginBillingError(code: code)) { try verifyPlayPurchase(data: c.a, signature: c.b, rules: rules) }
        } else {
            let proof = try verifyPlayPurchase(data: c.a, signature: c.b, rules: rules)
            #expect(proof.productId == c.expect.productId)
            #expect(proof.until == nil)
            #expect(proof.original == c.expect.token)
        }
    }

    @Test(arguments: LocalVectors.tokenCases) func token(_ c: LocalCase) throws {
        let t = LocalVectors.section("tokens")
        let now = LocalVectors.date(t["now"] as! Double)
        let jwks = try JSONSerialization.data(withJSONObject: t["jwks"]!)
        let audiences = (t["config"] as! [String: Any])["audiences"] as! [String]
        let parts = c.b.split(separator: ":").map(String.init)
        let nonce = localNonce(prefix: parts[0] == "request" ? "lbl2" : "lbp2", id: t["requestId"] as! String)
        if let code = c.expect.error {
            #expect(throws: LoginBillingError(code: code)) { try verifyIdentityToken(c.a, provider: parts[1], jwks: jwks, audiences: audiences, expectedNonce: nonce, now: now) }
        } else {
            let got = try verifyIdentityToken(c.a, provider: parts[1], jwks: jwks, audiences: audiences, expectedNonce: nonce, now: now)
            #expect(got.sub == c.expect.sub)
            #expect(got.iat.timeIntervalSince1970 == c.expect.iat)
        }
    }

    @Test func nonces() {
        let t = LocalVectors.section("tokens")
        let id = t["requestId"] as! String
        #expect(localNonce(prefix: "lbl2", id: id) == t["requestNonce"] as? String)
        #expect(localNonce(prefix: "lbp2", id: id) == t["replyNonce"] as? String)
    }

    /// Every frame of the vectors opens, or is refused, as the case says.
    @Test(arguments: LocalVectors.frameCases) func frame(_ c: FrameCase) throws {
        let f = LocalVectors.section("frames")
        let key = Binding.fromB64u(f["key"] as! String)!, id = f["requestId"] as! String
        let frame = Data(base64Encoded: c.frame)!
        if let code = c.expect.error {
            #expect(throws: LoginBillingError(code: code)) { try LocalSeal.open(frame: frame, key: key, id: id, direction: c.dir) }
        } else {
            #expect(String(decoding: try LocalSeal.open(frame: frame, key: key, id: id, direction: c.dir), as: UTF8.self) == c.expect.plain)
        }
    }

    /// What this part seals, this part opens, and a frame never exceeds 16 KiB.
    @Test func sealRoundTrip() throws {
        let key = Data(repeating: 3, count: 16)
        let frame = try LocalSeal.seal(Data("{\"v\":1}".utf8), key: key, id: "id", direction: "hello")
        #expect(try LocalSeal.open(frame: frame, key: key, id: "id", direction: "hello") == Data("{\"v\":1}".utf8))
        #expect(throws: LoginBillingError(code: "frame_too_long")) { try LocalSeal.seal(Data(count: LocalSeal.maxFrame), key: key, id: "id", direction: "reply") }
    }

    /// 1.53: isLibraryQR is true for exactly what the scanner takes: every QR case the parse takes (link and bare text); false for a foreign text and for the older lbq1/lbq2 forms.
    @Test func isLibraryQRMatchesTheScanner() {
        for c in LocalVectors.qrCases { #expect(isLibraryQR(c.qr) == (c.expect.error == nil), "\(c.name)") }
        #expect(!isLibraryQR("lbq1:AAAAAAAAAAAAAAAAAAAAAA") && !isLibraryQR("lbq2:AAAAAAAAAAAAAAAAAAAAAA"))
        #expect(!isLibraryQR("https://example.com/") && !isLibraryQR("WIFI:S:home;;"))
    }

    @Test(arguments: LocalVectors.qrCases) func qr(_ c: QRCase) throws {
        if let code = c.expect.error {
            #expect(throws: LoginBillingError(code: code)) { try LocalQR.parse(c.qr) }
        } else {
            let q = try LocalQR.parse(c.qr)
            #expect(q.id == c.expect.id)
            #expect(q.addresses == c.expect.addresses)
            #expect(Int(q.port) == c.expect.port)
            #expect(q.hash == c.expect.hash)
            #expect(try LocalQR.parse(q.encoded()) == q)
        }
    }

    @Test(arguments: [("10.0.0.5", true), ("10.255.255.255", true), ("172.16.0.1", true), ("172.31.255.1", true), ("192.168.1.20", true), ("fd12:3456:789a::5", true), ("fc00::1", true),
                      ("172.15.0.1", false), ("172.32.0.1", false), ("192.169.0.1", false), ("11.0.0.1", false), ("8.8.8.8", false), ("100.64.0.1", false), ("169.254.1.1", false),
                      ("127.0.0.1", false), ("0.0.0.0", false), ("::1", false), ("fe80::1", false), ("2001:4860:4860::8888", false), ("::ffff:10.0.0.1", false), ("example.test", false), ("", false)])
    func privateRule(_ c: (String, Bool)) { #expect(LocalAddress.isPrivate(c.0) == c.1) }

    /// This machine's own list never yields a public, shared, link-local or loopback address; 0.22.2: the default route's address comes first (the request takes four).
    @Test func currentAddresses() {
        let list = LocalAddress.current()
        #expect(list.allSatisfy { LocalAddress.isPrivate($0) })
        if let route = LocalAddress.routeAddresses().first, LocalAddress.isPrivate(route) { #expect(list.first == route) }
    }

    /// 0.22.2 (1.51): Indivilia's Linux PC: four Docker bridges listed before the LAN; the LAN address must be in the QR.
    @Test func fiveAddressesWithTheLanLastPutTheLanFirst() {
        let found: [(address: String, interface: String)] = [("172.22.0.1", "br-1a2b3c"), ("172.18.0.1", "docker0"), ("172.23.0.1", "br-4d5e6f"), ("172.19.0.1", "veth01"), ("192.168.1.5", "enp46s0")]
        #expect(LocalAddress.byReach(found, route: ["192.168.1.5"]).first == "192.168.1.5")
        #expect(LocalAddress.byReach(found, route: []).first == "192.168.1.5") // no route told: the names still put the LAN before the bridges
        #expect(LocalAddress.byReach([("fd00::1", "en0"), ("192.168.1.9", "en0"), ("10.0.0.2", "utun3")], route: ["10.0.0.2"]) == ["10.0.0.2", "192.168.1.9", "fd00::1"])
    }

    @Test func embeddedAppleRoot() {
        #expect(SHA256.hash(data: AppleRoot.der).map { String(format: "%02X", $0) }.joined() == "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179")
    }
}
