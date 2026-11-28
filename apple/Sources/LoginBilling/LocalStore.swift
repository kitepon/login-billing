import Foundation
import StoreKit

/// One purchase of this device's own store account, as the store signed it: what verifyAppleTransaction checks, here or on another device.
public struct OwnPurchase: Sendable, Equatable {
    public let productId: String
    public let jws: String
}

/// What purchaseLocal answers. A purchase is handed back with its signed transaction; nothing reaches any server (contract 1.36 section 10).
public enum LocalPurchaseResult: Sendable, Equatable { case purchased(OwnPurchase), cancelled, pending }

/// The local form's store calls: no account, so no appAccountToken, and this part finishes every verified transaction itself (nobody else will).
/// Not unit-tested: it needs StoreKit's own store (the StoreKitHost tests); the checks on its answers are in LocalProofs.swift.
public enum LocalStore {
    /// The verified current entitlements with their signed transactions. Unverified ones are ignored; any unfinished verified transaction is finished.
    public static func ownPurchases() async -> [OwnPurchase] {
        var out: [OwnPurchase] = []
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else { continue }
            out.append(OwnPurchase(productId: transaction.productID, jws: result.jwsRepresentation))
            await transaction.finish()
        }
        for await result in Transaction.unfinished {
            if case .verified(let transaction) = result { await transaction.finish() }
        }
        return out
    }

    /// `appAccountToken` (0.27.2, 12.5): a purchase for a team carries `TeamClient.teamToken(team)`; one made without it pays no team.
    public static func purchaseLocal(_ productId: String, appAccountToken: UUID? = nil) async throws -> LocalPurchaseResult {
        // StoreKit's own errors can carry text about the purchase; only a code leaves.
        let products: [Product]
        do { products = try await Product.products(for: [productId]) } catch { throw LoginBillingError(code: "purchase_failed") }
        guard let product = products.first else { throw LoginBillingError(code: "product_unknown") }
        let outcome: Product.PurchaseResult
        do { outcome = try await product.purchase(options: appAccountToken.map { [.appAccountToken($0)] } ?? []) } catch { throw LoginBillingError(code: "purchase_failed") }
        switch outcome {
        case .success(let result):
            guard case .verified(let transaction) = result else { throw LoginBillingError(code: "purchase_unverified") }
            await transaction.finish()
            return .purchased(OwnPurchase(productId: transaction.productID, jws: result.jwsRepresentation))
        case .userCancelled: return .cancelled
        case .pending: return .pending
        @unknown default: return .pending
        }
    }
}
