import Foundation
import Testing
@testable import LoginBilling

/// Google's sign-in for an iOS client (1.36): everything but the browser sheet.
@Suite struct LocalGoogleTests {
    let client = "123-abc.apps.googleusercontent.com"

    @Test func pkceChallengeIsS256OfTheVerifier() {
        // RFC 7636 appendix B.
        #expect(GoogleSignIn.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func theRedirectIsTheReversedClientId() {
        #expect(GoogleSignIn.scheme(clientId: client) == "com.googleusercontent.apps.123-abc")
        #expect(GoogleSignIn.redirect(clientId: client) == "com.googleusercontent.apps.123-abc:/oauth2redirect")
    }

    @Test func theAuthURLAsksForOpenIdOnlyWithPKCEAndTheNonce() throws {
        let url = try #require(GoogleSignIn.authURL(clientId: client, nonce: "n-1", state: "s-1", challenge: "c-1"))
        let items = Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        #expect(url.host == "accounts.google.com")
        #expect(items["scope"] == "openid" && items["response_type"] == "code" && items["code_challenge_method"] == "S256")
        #expect(items["nonce"] == "n-1" && items["state"] == "s-1" && items["code_challenge"] == "c-1" && items["client_id"] == client)
    }

    @Test func theCallbackNeedsOurStateAndACode() throws {
        #expect(try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?state=s&code=abc")!, state: "s") == "abc")
        #expect(throws: LoginBillingError(code: "signin_failed")) { try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?state=other&code=abc")!, state: "s") }
        #expect(throws: LoginBillingError(code: "signin_cancelled")) { try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?state=s&error=access_denied")!, state: "s") }
        #expect(throws: LoginBillingError(code: "signin_failed")) { try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?state=s&error=server_error")!, state: "s") }
        #expect(throws: LoginBillingError(code: "signin_failed")) { try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?state=other&error=access_denied")!, state: "s") }
        #expect(throws: LoginBillingError(code: "signin_failed")) { try GoogleSignIn.code(from: URL(string: "x:/oauth2redirect?error=access_denied")!, state: "s") }
    }

    @Test func theCodeIsExchangedWithoutASecret() async throws {
        let stub = Stub { _ in .init(body: #"{"id_token":"the-token","access_token":"x"}"#) }
        let url = URL(string: "https://\(stub.host)/token")!
        let token = try await GoogleSignIn.exchange(code: "4/0A+b", clientId: client, verifier: "v-1", session: URLSession(configuration: stub.configuration), endpoint: url)
        #expect(token == "the-token")
        let body = try #require(stub.seen.first).rawBody
        #expect(body.contains("grant_type=authorization_code") && body.contains("code=4%2F0A%2Bb") && body.contains("code_verifier=v-1") && body.contains("client_id="))
        #expect(!body.contains("client_secret"))
    }

    @Test(arguments: [(400, #"{"error":"invalid_grant"}"#), (200, #"{"access_token":"x"}"#), (200, "not json")])
    func aFailedExchangeIsOnlyACode(_ c: (Int, String)) async {
        let stub = Stub { _ in .init(status: c.0, body: c.1) }
        do {
            _ = try await GoogleSignIn.exchange(code: "c", clientId: client, verifier: "v", session: URLSession(configuration: stub.configuration), endpoint: URL(string: "https://\(stub.host)/token")!)
            Issue.record("must fail")
        } catch { #expect((error as? LoginBillingError)?.code == "signin_failed") }
    }
}
