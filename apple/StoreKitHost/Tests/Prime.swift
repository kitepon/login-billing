import Foundation
import StoreKitTest
import Testing

// storekitd decides whether a process is a StoreKit Testing client when the process first connects, by whether a configuration is saved for the app.
// SKTestSession connects before it saves, so in the first process after an install purchase() goes to the sandbox store: a sign-in alert and no answer.
// This bundle runs first (scheme order), in its own launch of the host, and only saves the configuration for the launch that runs StoreKitTests.
@Test func savesTheStoreKitConfiguration() throws {
    let url = try #require(Bundle(for: PrimeAnchor.self).url(forResource: "LoginBilling", withExtension: "storekit"))
    _ = try SKTestSession(contentsOf: url)
}

final class PrimeAnchor {}
