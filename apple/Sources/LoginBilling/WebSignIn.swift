import AuthenticationServices
import Foundation

/// Runs ASWebAuthenticationSession once: the return reaches only this session, never another app. Ends with the callback URL,
/// signin_cancelled, signin_failed (with the session's error number), or return_not_received when the 10 minutes pass.
@MainActor
final class WebAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var session: ASWebAuthenticationSession?
    private var continuation: CheckedContinuation<URL, Error>?
    static let loginSeconds: Double = 600

    private init(anchor: @escaping @MainActor () -> ASPresentationAnchor) { self.anchor = anchor }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }

    private func finish(_ result: Result<URL, Error>) {
        continuation?.resume(with: result)
        continuation = nil
        session = nil
    }

    static func run(url: URL, scheme: String, anchor: @escaping @MainActor () -> ASPresentationAnchor) async throws -> URL {
        let box = WebAuthSession(anchor: anchor)
        return try await withCheckedThrowingContinuation { continuation in
            box.continuation = continuation
            let handler: (URL?, Error?) -> Void = { url, error in
                Task { @MainActor in
                    if let url { return box.finish(.success(url)) }
                    if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin { return box.finish(.failure(LoginBillingError(code: "signin_cancelled"))) }
                    box.finish(.failure(LoginBillingError(code: "signin_failed", reason: (error as NSError?)?.code)))
                }
            }
            let s = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme, completionHandler: handler)
            s.presentationContextProvider = box
            box.session = s
            guard s.start() else { return box.finish(.failure(LoginBillingError(code: "signin_failed"))) }
            // The login lives 10 minutes: after that no return can come.
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: UInt64(loginSeconds * 1_000_000_000))
                guard box.continuation != nil else { return }
                box.session?.cancel()
                box.finish(.failure(LoginBillingError(code: "return_not_received")))
            }
        }
    }
}
