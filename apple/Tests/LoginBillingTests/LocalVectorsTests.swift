import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// The shared vectors of the local form (contract 1.35 section 10; vectors/local/cases.json): every case, at the case file's own `now`.
struct Expect: Decodable, Sendable {
    let ok: Bool?
    let error: String?
    let productId: String?
    let until: Double?
    let original: String?
    let token: String?
    let sub: String?
    let iat: Double?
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
        let nonce = localNonce(prefix: parts[0] == "request" ? "lbl1" : "lbr1", id: t["requestId"] as! String, serverOrigin: t["server"] as! String)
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
        let id = t["requestId"] as! String, server = t["server"] as! String
        #expect(localNonce(prefix: "lbl1", id: id, serverOrigin: server) == t["requestNonce"] as? String)
        #expect(localNonce(prefix: "lbr1", id: id, serverOrigin: server) == t["replyNonce"] as? String)
    }

    @Test func embeddedAppleRoot() {
        #expect(SHA256.hash(data: AppleRoot.der).map { String(format: "%02X", $0) }.joined() == "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179")
    }
}
