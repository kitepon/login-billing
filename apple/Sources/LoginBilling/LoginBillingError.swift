import Foundation

/// Carries the wire code and HTTP status only, never request or person data.
/// status 0: raised on the device (see docs/function-diagram.md); "keychain" carries the OSStatus.
/// reason (device side only): the provider's own number where the platform gives one (ASAuthorizationError's code, an
/// ASWebAuthenticationSession error code), so a first run can be read from the error. Never sent to the server, never logged by the library.
/// detail (device side only): a provider's error code word (Apple's web sign-in: signin_failed with Apple's code, 1.58).
public struct LoginBillingError: Error, Equatable, Sendable, LocalizedError, CustomStringConvertible {
    public let code: String
    public let status: Int
    public let reason: Int?
    public let detail: String?
    public init(code: String, status: Int = 0, reason: Int? = nil, detail: String? = nil) { self.code = code; self.status = status; self.reason = reason; self.detail = detail }
    public var description: String { code }
    public var errorDescription: String? { code }
}
