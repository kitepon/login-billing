import Foundation

/// Carries the wire code and HTTP status only, never request or person data.
/// status 0: raised on the device (see docs/function-diagram.md); "keychain" carries the OSStatus.
public struct LoginBillingError: Error, Equatable, Sendable, LocalizedError, CustomStringConvertible {
    public let code: String
    public let status: Int
    public init(code: String, status: Int = 0) { self.code = code; self.status = status }
    public var description: String { code }
    public var errorDescription: String? { code }
}
