import CryptoKit
import Foundation
import Testing
@testable import LoginBilling

// 1.43: accounts outside billing, apple part. A device checks the list against its own kept sign-in only. A listed account (lowercase hex SHA-256 of provider + ":" + subject) is paid with no purchase.

private func hash(_ provider: String, _ subject: String) -> String {
    SHA256.hash(data: Data("\(provider):\(subject)".utf8)).map { String(format: "%02x", $0) }.joined()
}
private let free = LocalPaid(productId: "", until: nil, store: "free")

@Suite(.serialized, .timeLimit(.minutes(1))) struct LocalFreeAccountsTests {
    /// paidUntil on the device itself: no reply, no paid record. Upper case in the list matches, an unlisted account and a signed-out device do not.
    @Test func aKeptSignInThatIsListedIsPaidWithNoReply() async throws {
        let listed = LF.device(freeAccounts: ["0000", hash("google", "acct-1").uppercased()])
        #expect(await listed.paidUntil() == nil)
        try await listed.signInLocal("google")
        #expect(await listed.paidUntil() == free)
        let other = LF.device(sub: Locked("acct-2"), freeAccounts: [hash("google", "acct-1")])
        try await other.signInLocal("google")
        #expect(await other.paidUntil() == nil)
        let apple = LF.device(freeAccounts: [hash("google", "acct-1")]) // same subject at another provider is another account
        try await apple.signInLocal("apple")
        #expect(await apple.paidUntil() == nil)
        try await listed.signOutLocal()
        #expect(await listed.paidUntil() == nil)
    }

    /// A listed hash does not help a sign-in whose token fails verification (here: signed by a key the provider does not publish): it throws, nothing is kept, the device is not paid.
    @Test func aListedAccountWhoseSignInTokenFailsIsNotKeptOrPaid() async throws {
        let other = TestIdP()
        let device = LF.device(freeAccounts: [hash("google", "acct-1")], jwks: { _ in other.jwks })
        let code = await LF.code { try await device.signInLocal("google") }
        #expect(code != nil && !code!.hasPrefix("other:"))
        #expect(try await device.signedIn == nil)
        #expect(await device.paidUntil() == nil)
    }
}
