import AuthenticationServices
import Foundation

/// One Sign in with Apple run. No scopes: the id token carries no e-mail and no name.
@MainActor
final class AppleSignIn: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var continuation: CheckedContinuation<String, Error>?
    private var controller: ASAuthorizationController?

    private init(anchor: @escaping @MainActor () -> ASPresentationAnchor) { self.anchor = anchor }

    /// The nonce goes into the id token as given (1.36), so whoever checks the token rebuilds it from what it already holds.
    static func makeRequest(nonce: String) -> ASAuthorizationAppleIDRequest {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = []
        request.nonce = nonce
        return request
    }

    /// Returns the id token carrying `nonce`.
    static func authorize(anchor: @escaping @MainActor () -> ASPresentationAnchor, nonce: String) async throws -> String {
        try await AppleSignIn(anchor: anchor).run(nonce: nonce)
    }

    private func run(nonce: String) async throws -> String {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                // A cancel that came before this point found no continuation to end: end here, before the sheet shows.
                if Task.isCancelled { return finish(.failure(LoginBillingError(code: "signin_cancelled"))) }
                let controller = ASAuthorizationController(authorizationRequests: [Self.makeRequest(nonce: nonce)])
                controller.delegate = self
                controller.presentationContextProvider = self
                self.controller = controller
                controller.performRequests()
            }
        } onCancel: {
            Task { @MainActor in
                self.controller?.cancel()
                self.finish(.failure(LoginBillingError(code: "signin_cancelled")))
            }
        }
    }

    private func finish(_ result: Result<String, LoginBillingError>) {
        continuation?.resume(with: result)
        continuation = nil
        controller = nil
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor { anchor() }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        guard let token = (authorization.credential as? ASAuthorizationAppleIDCredential)?.identityToken.flatMap({ String(data: $0, encoding: .utf8) }) else {
            return finish(.failure(LoginBillingError(code: "signin_failed")))
        }
        finish(.success(token))
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let canceled = (error as? ASAuthorizationError)?.code == .canceled
        // The number only (contract 1.21 request from BellTeam's first run): never the error's text.
        finish(.failure(canceled ? LoginBillingError(code: "signin_cancelled") : LoginBillingError(code: "signin_failed", reason: (error as NSError).code)))
    }
}
