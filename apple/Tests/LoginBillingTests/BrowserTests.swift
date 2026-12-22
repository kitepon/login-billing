import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// The shared vectors of a browser's QR (contract 1.57; vectors/browser/cases.json).
struct BrowserCase: Sendable, CustomTestStringConvertible {
    let name: String
    let qr: String
    let ok: Bool
    let id: String?, key: String?, provider: String?, exp: String?, s: String?, token: String?
    var testDescription: String { name }
}

enum BrowserVectors {
    nonisolated(unsafe) static let root: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/browser/cases.json").path) { dir.deleteLastPathComponent() }
        return try! JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/browser/cases.json"))) as! [String: Any]
    }()

    static var cases: [BrowserCase] {
        (root["cases"] as! [[String: Any]]).map {
            BrowserCase(name: $0["name"] as! String, qr: $0["qr"] as! String, ok: $0["ok"] as! Bool,
                        id: $0["id"] as? String, key: $0["key"] as? String, provider: $0["provider"] as? String, exp: $0["exp"] as? String, s: $0["s"] as? String, token: $0["token"] as? String)
        }
    }
}

/// A browser's QR and a phone that can admit it.
enum BW {
    static let clock: Int64 = 1_795_000_000_000

    /// The browser: a fresh key and request id, and the link its page would show, with a token of `sub` (nonce: the browser's own unless told otherwise).
    static func link(provider: String = "google", sub: String = "acct-1", nonce: String? = nil, expiresIn: Double = 3000, key: String? = nil, app: String = LF.appId, consent: Bool = true) -> (qr: String, key: String, id: String, exp: Int64, s: String) {
        let id = Binding.b64u(randomBytes(16))
        let key = key ?? Binding.b64u(P256.Signing.PrivateKey().publicKey.x963Representation)
        let own = localNonce(prefix: "lbw1", id: id + "|" + key)
        let token = LF.idp.token(provider, sub: sub, nonce: nonce ?? own, now: LF.now, expiresIn: expiresIn)
        // 1.59: the browser's consent; the phone does not check its signature (the server does), it carries it unchanged
        let exp = clock + 600_000, s = Binding.b64u(randomBytes(64))
        return ("https://login-billing.kitepon.dev/join/\(app)#lbw1:\(id).\(key).\(provider)." + (consent ? "\(exp).\(s)." : "") + token, key, id, exp, s)
    }

    /// A phone signed in to `provider` as acct-1 whose admit goes through a KeyholeClient to `stub`. The phone's own public key comes back too.
    static func phone(_ provider: String = "google", stub: Stub, admit: Bool = true, audiences: [String]? = nil, store: PassStore = InMemoryPassStore()) async throws -> (form: LocalForm, keys: DeviceKeys, pub: String) {
        let keys = DeviceKeys(store: store)
        let session = URLSession(configuration: stub.configuration, delegate: NoRedirect(), delegateQueue: nil)
        let client = try KeyholeClient(origin: stub.baseURL, appId: LF.appId, keys: keys, session: session, clock: { clock })
        var admitter: (@Sendable (Add, AdmitConsent) async throws -> Void)?
        if admit { admitter = { @Sendable (add: Add, consent: AdmitConsent) async throws in try await client.admit(add, consent) } }
        let kh = try LocalKeyholes(appId: LF.appId, keys: keys, admit: admitter)
        let form = LF.device(keyholes: kh, audiences: audiences ?? ["ios-client.apps.googleusercontent.com", "dev.example.app"])
        try await form.signInLocal(provider)
        let pub = try #require(try keys.publicKey())
        return (form, keys, pub)
    }

    static func admitted() -> Stub { Stub { _ in .init(body: #"{"entry":"E","role":"child"}"#) } }
}

@Suite struct BrowserTests {
    // MARK: the shared vectors

    @Test(arguments: BrowserVectors.cases) func theParserTakesExactlyTheOkCases(_ c: BrowserCase) throws {
        #expect(BrowserQR.accepts(c.qr) == c.ok)
        #expect(scannerAccepts(c.qr) == c.ok)
        #expect(isLibraryQR(c.qr) == c.ok)
        if c.ok {
            let b = try BrowserQR.parse(c.qr)
            #expect(b.id == c.id! && b.key == c.key! && b.provider == c.provider! && b.token == c.token!)
            #expect(b.consent == AdmitConsent(id: c.id!, exp: Int64(c.exp!)!, s: c.s!)) // 1.59
            #expect(b.nonce == Binding.b64u(Data(SHA256.hash(data: Data("lbw1|\(c.id!)|\(c.key!)".utf8)))))
        } else {
            #expect(throws: LoginBillingError(code: "qr_invalid")) { try BrowserQR.parse(c.qr) }
        }
        // the local form's parse never takes a browser's QR
        #expect(throws: LoginBillingError(code: "qr_invalid")) { try LocalQR.parse(c.qr) }
    }

    // MARK: the phone admits

    @Test(arguments: ["google", "apple"]) func theParentPhoneSignsTheAddAndPostsItSignedWithItsOwnKey(_ provider: String) async throws {
        let stub = BW.admitted()
        let phone = try await BW.phone(provider, stub: stub)
        let (qr, browserKey, id, exp, s) = BW.link(provider: provider)
        let seen = Locked(false)
        #expect(try await phone.form.answerBrowser(qr: qr, confirm: { seen.value = true; return true }) == .sent)
        #expect(seen.value)
        let call = try #require(stub.seen.first)
        #expect(stub.seen.count == 1 && call.path == "keys/admit")
        struct Body: Decodable { let add: Add; let consent: AdmitConsent }
        let body = try JSONDecoder().decode(Body.self, from: Data(call.rawBody.utf8))
        let add = body.add
        // 1.59: the consent of the QR, unchanged, beside the add
        #expect(body.consent == AdmitConsent(id: id, exp: exp, s: s))
        #expect(Keyholes.verifyAdd(appId: LF.appId, add))
        #expect(add.key == browserKey && add.role == .child && add.signer == phone.pub)
        #expect(add.issued == Int64(LF.now.timeIntervalSince1970 * 1000))
        // the POST is the phone's own signed request (11.8)
        let p = try KeyholeClientTests.parse(try #require(call.keyHeader))
        let text = Keyholes.requestText(appId: LF.appId, key: p.k, method: "POST", path: "/auth/v1/keys/admit", body: Data(call.rawBody.utf8), origin: "https://" + stub.host, t: p.t, nonce: p.n)
        #expect(p.k == phone.pub && p.t == BW.clock && Keyholes.verify(key: p.k, text: text, signature: p.s))
        // the phone keeps nothing from it
        #expect(await phone.form.paidUntil() == nil)
        #expect(try await phone.form.keptSignIn()?.provider == provider)
    }

    @Test func answerRoutesABrowsersQrWithRoleChildInBothOverloads() async throws {
        let stub = BW.admitted()
        let phone = try await BW.phone(stub: stub)
        let role = Locked<KeyholeRole?>(nil)
        #expect(try await phone.form.answer(qr: BW.link().qr, confirm: { (r: KeyholeRole?) async -> Bool in role.value = r; return true }) == .sent)
        #expect(role.value == .child)
        #expect(try await phone.form.answer(qr: BW.link().qr, confirm: { true }) == .sent)
        #expect(try await phone.form.answer(qr: BW.link().qr, confirm: { false }) == .declined)
        #expect(stub.seen.count == 2)
    }

    @Test func declinedSendsNothing() async throws {
        let stub = BW.admitted()
        let phone = try await BW.phone(stub: stub)
        #expect(try await phone.form.answerBrowser(qr: BW.link().qr, confirm: { false }) == .declined)
        #expect(stub.seen.isEmpty)
    }

    @Test(arguments: [
        "another account", "expired", "wrong nonce", "token of another provider", "another audience", "not a browser qr",
        "signed out", "signed out while confirming", "no key", "no admit", "another app", "no consent",
    ]) func theseAreRefusedWithTheirCodeAndNothingIsSent(_ kind: String) async throws {
        let stub = BW.admitted()
        // the audience case: a phone whose audiences hold only Apple's bundle id reads a Google browser's token
        let phone = try await BW.phone(kind == "another audience" ? "apple" : "google", stub: stub, admit: kind != "no admit", audiences: kind == "another audience" ? ["dev.example.app"] : nil)
        let (qr, expected): (String, String) = switch kind {
        case "another account": (BW.link(sub: "acct-2").qr, "other_account")
        case "expired": (BW.link(expiresIn: -10).qr, "request_expired")
        case "wrong nonce": (BW.link(nonce: localNonce(prefix: "lbw1", id: "x|y")).qr, "other_request")
        case "token of another provider": (BW.link(provider: "apple").qr.replacingOccurrences(of: ".apple.", with: ".google."), "request_invalid")
        case "another audience": (BW.link().qr, "request_invalid")
        case "not a browser qr": ("https://login-billing.kitepon.dev/join/app-1#lbw1:x.y.google.1.s.a.b.c", "qr_invalid")
        case "signed out", "signed out while confirming": (BW.link().qr, "signin_required")
        case "no key": (BW.link().qr, "no_key")
        case "another app": (BW.link(app: "dev.other.app").qr, "wrong_app")
        case "no consent": (BW.link(consent: false).qr, "qr_invalid") // the QR of 0.24.0
        default: (BW.link().qr, "admit_missing")
        }
        if kind == "signed out" { try await phone.form.signOutLocal() }
        if kind == "no key" { try phone.keys.deleteKey() }
        let confirmed = Locked(false)
        let code = await LF.code { _ = try await phone.form.answerBrowser(qr: qr, confirm: { confirmed.value = true; if kind == "signed out while confirming" { try? await phone.form.signOutLocal() }; return true }) }
        #expect(code == expected)
        #expect(stub.seen.isEmpty)
        // a refusal before the confirm never asks the person
        #expect(confirmed.value == (kind == "signed out while confirming"))
    }

    @Test func theServersRefusalIsThrownWithItsCode() async throws {
        let stub = Stub { _ in .init(status: 403, body: #"{"error":"signer_not_parent"}"#) }
        let phone = try await BW.phone(stub: stub)
        #expect(await LF.code { _ = try await phone.form.answerBrowser(qr: BW.link().qr, confirm: { true }) } == "signer_not_parent")
        #expect(stub.seen.count == 1)
    }
}
