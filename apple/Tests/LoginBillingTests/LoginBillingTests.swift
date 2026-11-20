import Testing
@testable import LoginBilling

@Test func wireVersion() { #expect(LoginBilling.wireVersion == "v1") }
