import SwiftUI

// An empty app: StoreKit testing (SKTestSession) only works inside a process that is an app.
@main struct HostApp: App {
    var body: some Scene { WindowGroup { Text("StoreKit test host") } }
}
