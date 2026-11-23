import Foundation
import Testing
@testable import LoginBilling

@Suite struct LocalAppleChainTests {
    // MARK: item 3: Anis, the built-in root

    @Test func appleRealChainPassesWithTheBuiltInRootOnly() throws {
        let chain = LocalVectors.section("apple")["realChain"] as! [String: Any]
        let x5c = (chain["x5c"] as! [String]).map { Data(base64Encoded: $0)! }
        let expect = chain["expect"] as! [String: Any], before = expect["beforeTheLeaf"] as! [String: Any]
        let at = LocalVectors.date(chain["at"] as! Double)
        #expect(AppleRules(bundleIds: [], products: []).roots == [AppleRoot.der])
        try verifyAppleChain(x5c, roots: AppleRules(bundleIds: [], products: []).roots, at: at)
        #expect(throws: LoginBillingError(code: before["error"] as! String)) { try verifyAppleChain(x5c, roots: [AppleRoot.der], at: LocalVectors.date(before["at"] as! Double)) }
        #expect(throws: LoginBillingError(code: expect["testRootOnly"] as! String)) { try verifyAppleChain(x5c, roots: LocalVectors.appleRules(sandbox: false).roots, at: at) }
    }
}
