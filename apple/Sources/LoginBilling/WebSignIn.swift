import AuthenticationServices
import Foundation

/// Where the operator sends the browser back after a web sign-in (contract 1.20). Give what the operator lists:
/// a verified https link (an associated domain of the app; used from iOS 17.4 / macOS 14.4) and a scheme only the auth session sees (below that).
public struct WebSignInReturn: Sendable {
    public let link: URL?
    public let scheme: String?
    public init(link: URL? = nil, scheme: String? = nil) { self.link = link; self.scheme = scheme }

    enum Callback { case https(host: String, path: String), scheme(String) }

    /// The address the server is given, and how the session catches it; nil when nothing usable is configured.
    func choose() -> (address: String, callback: Callback)? {
        if let link, link.scheme == "https", let host = link.host, #available(iOS 17.4, macOS 14.4, *) {
            return (link.absoluteString, .https(host: host, path: link.path.isEmpty ? "/" : link.path))
        }
        if let scheme { return (scheme + ":/login-billing", .scheme(scheme)) }
        return nil
    }
}

/// Runs ASWebAuthenticationSession once: the return reaches only this session, never another app. Ends with the callback URL,
/// signin_cancelled, signin_failed (with the session's error number), or return_not_received when the login's 10 minutes pass.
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

    static func run(url: URL, callback: WebSignInReturn.Callback, anchor: @escaping @MainActor () -> ASPresentationAnchor) async throws -> URL {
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
            let s: ASWebAuthenticationSession
            switch callback {
            case .https(let host, let path):
                if #available(iOS 17.4, macOS 14.4, *) {
                    s = ASWebAuthenticationSession(url: url, callback: .https(host: host, path: path), completionHandler: handler)
                } else {
                    return box.finish(.failure(LoginBillingError(code: "bad_request")))
                }
            case .scheme(let scheme):
                s = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme, completionHandler: handler)
            }
            s.presentationContextProvider = box
            box.session = s
            guard s.start() else { return box.finish(.failure(LoginBillingError(code: "signin_failed"))) }
            // The login lives 10 minutes at the operator: after that no return can come.
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: UInt64(loginSeconds * 1_000_000_000))
                guard box.continuation != nil else { return }
                box.session?.cancel()
                box.finish(.failure(LoginBillingError(code: "return_not_received")))
            }
        }
    }
}
