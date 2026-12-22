import Foundation
import Testing
@testable import LoginBilling

/// t10n: the Owner's iPhone said the QR could not be read for Windows' local-form QR; the scanner dropped lbq4:.
@Suite struct ScannerTests {
    private func local(_ address: String) -> String {
        LocalQR(id: Binding.b64u(Data(repeating: 1, count: 16)), key: Data(repeating: 7, count: 16), addresses: [address], port: 47123, hash: nil).encoded()
    }

    @Test func passesALocalFormQr() { #expect(scannerAccepts(local("192.168.1.20")) && !isTeamQR(local("192.168.1.20"))) }

    @Test func stillIgnoresOtherCodes() {
        #expect(!scannerAccepts("https://example.com/lbq4:"))
        #expect(!scannerAccepts("lbq4:not-a-qr"))
        #expect(!scannerAccepts(local("8.8.8.8"))) // a public address is not the local form's
    }

    /// section 12.2: the Mac's team invite QR is the product's page URL with #lbi1:; the scanner hands it on (to TeamClient.join), also bare.
    @Test func passesTheTeamInviteUrl() {
        let id = Binding.b64u(Data(repeating: 3, count: 16)), secret = Binding.b64u(Data(repeating: 4, count: 16))
        let url = "https://bank.kitepon.dev/app#lbi1:\(id).\(secret)"
        #expect(scannerAccepts(url) && isLibraryQR(url) && scannerAccepts("lbi1:\(id).\(secret)"))
        #expect(!scannerAccepts("https://bank.kitepon.dev/app#lbi1:\(id)") && !scannerAccepts("https://bank.kitepon.dev/app"))
    }

    @Test func refusesTheOlderHandoffQrs() {
        let text = Binding.b64u(Data(repeating: 2, count: 16))
        #expect(!scannerAccepts("lbq1:" + text) && !scannerAccepts("lbq2:" + text))
    }
}
