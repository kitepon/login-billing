// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "LoginBilling",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "LoginBilling", targets: ["LoginBilling"])],
    targets: [
        .target(name: "LoginBilling", path: "apple/Sources/LoginBilling"),
        .testTarget(name: "LoginBillingTests", dependencies: ["LoginBilling"], path: "apple/Tests/LoginBillingTests"),
    ]
)
