import AuthenticationServices
import CryptoKit
import Foundation

/// Google's sign-in for an iOS client (1.36, the local form): the system browser, PKCE S256, scope openid, then the code at the token endpoint.
/// An iOS client has no secret. The redirect is the client id's reversed form, which only this app's auth session sees.
/// Not unit-tested end to end: it needs the real browser sheet; the URL, the challenge, the callback and the exchange are (LocalGoogleTests).
enum GoogleSignIn {
    static let authEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
    static let tokenEndpoint = URL(string: "https://oauth2.googleapis.com/token")!

    /// "123-abc.apps.googleusercontent.com" -> "com.googleusercontent.apps.123-abc"
    static func scheme(clientId: String) -> String { clientId.split(separator: ".").reversed().joined(separator: ".") }
    static func redirect(clientId: String) -> String { scheme(clientId: clientId) + ":/oauth2redirect" }

    static func challenge(_ verifier: String) -> String { Binding.b64u(Data(SHA256.hash(data: Data(verifier.utf8)))) }

    static func authURL(clientId: String, nonce: String, state: String, challenge: String) -> URL? {
        var c = URLComponents(string: authEndpoint)
        c?.queryItems = [
            ("client_id", clientId), ("redirect_uri", redirect(clientId: clientId)), ("response_type", "code"), ("scope", "openid"),
            ("code_challenge", challenge), ("code_challenge_method", "S256"), ("nonce", nonce), ("state", state),
        ].map { URLQueryItem(name: $0.0, value: $0.1) }
        return c?.url
    }

    /// The code from the callback, only when its state is ours. Our state with error=access_denied is signin_cancelled (1.36, as the other parts); any other error, or no code, is signin_failed.
    static func code(from callback: URL, state: String) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
        guard value("state") == state else { throw LoginBillingError(code: "signin_failed") }
        if let error = value("error"), !error.isEmpty { throw LoginBillingError(code: error == "access_denied" ? "signin_cancelled" : "signin_failed") }
        guard let code = value("code"), !code.isEmpty else { throw LoginBillingError(code: "signin_failed") }
        return code
    }

    static func exchange(code: String, clientId: String, verifier: String, session: URLSession, endpoint: URL = tokenEndpoint) async throws -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        let form = [("grant_type", "authorization_code"), ("code", code), ("client_id", clientId), ("redirect_uri", redirect(clientId: clientId)), ("code_verifier", verifier)]
            .map { "\($0.0)=\($0.1.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }.joined(separator: "&")
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(form.utf8)
        // Only a code leaves: the response body can carry the grant.
        guard let (data, response) = try? await session.data(for: request), (response as? HTTPURLResponse)?.statusCode == 200,
              let token = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["id_token"] as? String else { throw LoginBillingError(code: "signin_failed") }
        return token
    }

    /// The id token Google made for this nonce.
    @MainActor
    static func idToken(clientId: String, nonce: String, anchor: @escaping @MainActor () -> ASPresentationAnchor, session: URLSession = .shared) async throws -> String {
        let verifier = Binding.b64u(Data((0..<32).map { _ in UInt8.random(in: 0...255) })), state = Binding.b64u(Data((0..<16).map { _ in UInt8.random(in: 0...255) }))
        guard let url = authURL(clientId: clientId, nonce: nonce, state: state, challenge: challenge(verifier)) else { throw LoginBillingError(code: "bad_request") }
        let callback = try await WebAuthSession.run(url: url, scheme: scheme(clientId: clientId), anchor: anchor)
        return try await exchange(code: try code(from: callback, state: state), clientId: clientId, verifier: verifier, session: session)
    }
}
