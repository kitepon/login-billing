import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.20 in the apple part: web sign-in (the signed kind), the signed-device handoff, approve outcomes, proof, check, the error reason.
@Suite struct WebSignInTests {
    static let address = "dev.example.app:/login-billing"
    static let started = #"{"loginId":"LOGIN-ID-0000000000000","providerUrl":"https://accounts.google.com/o/oauth2/v2/auth?x=1"}"#

    static func webStub(entitlements: String = "[]", extra: @escaping @Sendable (Stub.Seen) throws -> Stub.Answer? = { _ in nil }) -> Stub {
        serverStub { seen in
            if let a = try extra(seen) { return a }
            switch seen.path {
            case "websignin/start": return .init(body: started)
            case "websignin/take": return .init(body: #"{"pass":"pass-signed","k":"\#(testK)","entitlements":\#(entitlements)}"#)
            case "check": return .init(body: #"{"k":"\#(testK)","kind":"signed","passId":"pid-s","entitlements":\#(entitlements)}"#)
            default: return nil
            }
        }
    }

    static func hex(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }

    static func signedClient(_ stub: Stub) async throws -> LoginBillingClient {
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        try await client.signInWeb(provider: "google", stopOthers: false, address: address) { _ in URL(string: address + "?result=RESULT-CODE")! }
        return client
    }

    @Test func signInWebSendsTheHashThenTheSecretAndKeepsASignedPass() async throws {
        let stub = Self.webStub()
        let client = try await Self.signedClient(stub)
        let start = try #require(stub.seen.first { $0.path == "websignin/start" })
        let take = try #require(stub.seen.first { $0.path == "websignin/take" })
        #expect(start.json["return"] as? String == Self.address)
        #expect(start.json["secretHash"] as? String == Self.hex(try #require(take.json["secret"] as? String)))
        #expect(take.json["resultCode"] as? String == "RESULT-CODE")
        #expect(await client.pass == "pass-signed")
        #expect(await client.passKind == .signed)
        await #expect(throws: LoginBillingError(code: "not_store_device")) { _ = try await client.linkedDevices() }
    }

    @Test func theReturnDecidesTheErrorAndAForeignReturnTakesNothing() async throws {
        for (back, code) in [(Self.address + "?error=signin_cancelled", "signin_cancelled"), (Self.address + "?error=other", "signin_failed"), ("other.app:/x?result=R", "signin_failed")] {
            let stub = Self.webStub()
            let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
            await #expect(throws: LoginBillingError(code: code)) {
                try await client.signInWeb(provider: "google", stopOthers: false, address: Self.address) { _ in URL(string: back)! }
            }
            #expect(!stub.seen.contains { $0.path == "websignin/take" })
            #expect(await client.pass == nil)
        }
    }

    @Test func aProviderAddressOffTheProvidersOwnHttpsHostIsNeverOpened() async throws {
        for bad in ["http://accounts.google.com/o/oauth2/v2/auth", "https://evil.example/o/oauth2/v2/auth", "https://accounts.google.com.evil.example/o/oauth2/v2/auth",
                    "https://appleid.apple.com/auth/authorize", "https://user@accounts.google.com/o/oauth2/v2/auth", "https://accounts.google.com:8443/o/oauth2/v2/auth"] {
            let stub = Self.webStub(extra: { $0.path == "websignin/start" ? .init(body: #"{"loginId":"LOGIN-ID-0000000000000","providerUrl":"\#(bad)"}"#) : nil })
            let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
            let opened = Locked(false)
            await #expect(throws: LoginBillingError(code: "signin_failed")) {
                try await client.signInWeb(provider: "google", stopOthers: false, address: Self.address) { _ in opened.value = true; return URL(string: Self.address + "?result=R")! }
            }
            #expect(!opened.value && !stub.seen.contains { $0.path == "websignin/take" })
            #expect(await client.pass == nil)
        }
    }

    @Test func aSignedDeviceReceivesTheContractIntoItsOwnPass() async throws {
        let polls = Locked(0)
        let stub = Self.webStub(extra: { seen in
            switch seen.path {
            case "handoff/start": return .init(body: HandoffPassTests.started)
            case "handoff/take":
                polls.value += 1
                return .init(body: polls.value > 1 ? #"{"status":"ready","pass":"pass-reissued"}"# : #"{"status":"pending"}"#)
            default: return nil
            }
        })
        let client = try await Self.signedClient(stub)
        await client.setPoll(1_000_000)
        let s = try #require(try await client.startLogin(deviceLabel: "iPad"))
        #expect(s.checkNumber == "42")
        try await client.waitForPass()
        #expect(stub.seen.filter { $0.path.hasPrefix("handoff/") }.allSatisfy { $0.authorization == "Bearer pass-signed" })
        #expect(await client.pass == "pass-reissued")
        #expect(await client.passKind == .signed)
    }

    @Test func anEntitledSignedDeviceOffersNoHandoffAndAStorePassStillRefuses() async throws {
        let stub = Self.webStub(entitlements: #"[{"productId":"monthly","kind":"subscription","store":"exempt"}]"#)
        let client = try await Self.signedClient(stub)
        #expect(try await client.startLogin(deviceLabel: "iPad") == nil)
        #expect(!stub.seen.contains { $0.path == "handoff/start" })
        let store = try await signedInClient(serverStub())
        await #expect(throws: LoginBillingError(code: "signed_in")) { _ = try await store.startLogin(deviceLabel: "iPad") }
    }

    @Test func approveAnswersNotNeededWithoutTheConfirmScreen() async throws {
        let stub = serverStub { $0.path == "handoff/approve" ? .init(body: #"{"outcome":"not_needed"}"#) : nil }
        let client = try await signedInClient(stub)
        let asked = Locked(false)
        let r = try await client.approve("lbq1:" + slot) { _, _, _ in asked.value = true; return true }
        #expect(r == .notNeeded)
        #expect(!asked.value)
    }

    @Test func proveStartAndCheck() async throws {
        let stub = serverStub { seen in
            switch seen.path {
            case "prove/start": return .init(body: #"{"code":"PROOF-CODE"}"#)
            case "check": return .init(body: #"{"k":"\#(testK)","kind":"store","passId":"pid-1","entitlements":[]}"#)
            default: return nil
            }
        }
        let client = try await signedInClient(stub)
        #expect(try await client.proveStart(audience: "https://home.example:8443", nonce: "nonce-123", ticketFor: "push") == "PROOF-CODE")
        let prove = try #require(stub.seen.first { $0.path == "prove/start" })
        #expect(prove.authorization == "Bearer pass-1" && prove.json["audience"] as? String == "https://home.example:8443")
        let c = try await client.check()
        #expect(c.kind == .store && c.passId == "pid-1")
    }

    @Test func aHandoffPassMayNotProve() async throws {
        let stub = HandoffPassTests.receiverStub()
        let client = try HandoffPassTests.receiver(stub)
        try await HandoffPassTests.loggedIn(client)
        let before = stub.seen.count
        await #expect(throws: LoginBillingError(code: "not_store_device")) { _ = try await client.proveStart(audience: "https://home.example", nonce: "nonce-123") }
        #expect(stub.seen.count == before)
    }

    @Test func theWebReasonComesBackAsTheDetail() async throws {
        for (back, detail) in [("?error=signin_failed&reason=exchange_failed:invalid_grant", "exchange_failed:invalid_grant"), ("?error=signin_failed&reason=free%20text", nil)] as [(String, String?)] {
            let stub = Self.webStub()
            let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
            do {
                try await client.signInWeb(provider: "google", stopOthers: false, address: Self.address) { _ in URL(string: Self.address + back)! }
                Issue.record("expected a failure")
            } catch let e as LoginBillingError {
                #expect(e.code == "signin_failed" && e.detail == detail)
            }
        }
    }

    @Test func theReasonIsPartOfTheError() {
        #expect(LoginBillingError(code: "signin_failed", reason: 1001) != LoginBillingError(code: "signin_failed"))
        #expect(LoginBillingError(code: "signin_failed", reason: 1001).description == "signin_failed")
    }
}
