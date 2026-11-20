import AuthenticationServices
import CryptoKit
import Foundation
import Security

enum AppleNonce {
    static func random() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return UUID().uuidString + UUID().uuidString }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
    static func sha256Hex(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// One Sign in with Apple run. No scopes: the id token carries no e-mail and no name.
@MainActor
final class AppleSignIn: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var continuation: CheckedContinuation<(idToken: String, nonce: String), Error>?
    private var controller: ASAuthorizationController?
    private let rawNonce = AppleNonce.random()

    private init(anchor: @escaping @MainActor () -> ASPresentationAnchor) { self.anchor = anchor }

    static func makeRequest(rawNonce: String) -> ASAuthorizationAppleIDRequest {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = []
        request.nonce = AppleNonce.sha256Hex(rawNonce)
        return request
    }

    /// Returns the id token and the raw nonce (the server accepts the raw or the hashed form).
    static func authorize(anchor: @escaping @MainActor () -> ASPresentationAnchor) async throws -> (idToken: String, nonce: String) {
        try await AppleSignIn(anchor: anchor).run()
    }

    private func run() async throws -> (idToken: String, nonce: String) {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [Self.makeRequest(rawNonce: rawNonce)])
            controller.delegate = self
            controller.presentationContextProvider = self
            self.controller = controller
            controller.performRequests()
        }
    }

    private func finish(_ result: Result<(idToken: String, nonce: String), LoginBillingError>) {
        continuation?.resume(with: result)
        continuation = nil
        controller = nil
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor { anchor() }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        guard let token = (authorization.credential as? ASAuthorizationAppleIDCredential)?.identityToken.flatMap({ String(data: $0, encoding: .utf8) }) else {
            return finish(.failure(LoginBillingError(code: "signin_failed")))
        }
        finish(.success((token, rawNonce)))
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let canceled = (error as? ASAuthorizationError)?.code == .canceled
        finish(.failure(LoginBillingError(code: canceled ? "signin_cancelled" : "signin_failed")))
    }
}
