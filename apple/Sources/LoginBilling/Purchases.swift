import Foundation
import StoreKit

/// What purchase() answers (contract 1.13). The first five are the server's word on that transaction; a refused purchase is never an error.
/// - attached: bought for this account; finished.
/// - otherAccount: it carries another account's mark (this store account bought for another account of the app). Kept unfinished; show it as a failure, never as bought.
/// - notConfirmed: the server could not ask the store yet (store_unreachable); kept and sent again.
/// - invalid: the server will not take it (unknown product, not this app, not alive). Kept unfinished.
/// - ended: the store says it is already over (refunded, revoked, expired); finished.
/// - cancelled, pending: StoreKit's own answer; nothing reached the server.
public enum PurchaseResult: Sendable, Equatable { case attached, otherAccount, notConfirmed, invalid, ended, cancelled, pending }

/// A receipt to send and the StoreKit transaction to finish once the server answered OK.
struct PendingReceipt: Sendable {
    let receipt: Receipt
    /// Kept on the device only (otherAccountProducts); never sent.
    let productId: String
    let finish: @Sendable () async -> Void

    init(receipt: Receipt, productId: String = "", finish: @escaping @Sendable () async -> Void) {
        self.receipt = receipt
        self.productId = productId
        self.finish = finish
    }

    init(_ transaction: Transaction) {
        receipt = Receipt(transactionId: String(transaction.id))
        productId = transaction.productID
        finish = { await transaction.finish() }
    }
}

enum StoreKitReceipts {
    /// Current entitlements (subscriptions, non-consumables) and unfinished transactions (consumables, a purchase whose send failed). Unverified ones are ignored.
    static func pending() async -> [PendingReceipt] {
        var seen = Set<UInt64>()
        var out: [PendingReceipt] = []
        for await result in Transaction.currentEntitlements { collect(result, &seen, &out) }
        for await result in Transaction.unfinished { collect(result, &seen, &out) }
        return out
    }

    private static func collect(_ result: VerificationResult<Transaction>, _ seen: inout Set<UInt64>, _ out: inout [PendingReceipt]) {
        guard case .verified(let transaction) = result, seen.insert(transaction.id).inserted else { return }
        out.append(PendingReceipt(transaction))
    }

    /// Verified transactions that complete outside purchase(): a pending (Ask to Buy) purchase approved later, a renewal, an offer code, a purchase from the App Store.
    static func listen(_ handler: @escaping @Sendable (PendingReceipt) async -> Void) -> Task<Void, Never> {
        Task {
            for await result in Transaction.updates {
                if case .verified(let transaction) = result { await handler(PendingReceipt(transaction)) }
            }
        }
    }

    /// A receipt to send (answered .notConfirmed until the server spoke), or none: the user cancelled or the purchase waits for approval (it arrives as an unfinished transaction later).
    static func buy(_ productId: String, mark: UUID) async throws -> (PurchaseResult, PendingReceipt?) {
        // StoreKit's own errors can carry text about the purchase; only a code leaves.
        let products: [Product]
        do { products = try await Product.products(for: [productId]) } catch { throw LoginBillingError(code: "purchase_failed") }
        guard let product = products.first else { throw LoginBillingError(code: "product_unknown") }
        let outcome: Product.PurchaseResult
        do { outcome = try await product.purchase(options: [.appAccountToken(mark)]) } catch { throw LoginBillingError(code: "purchase_failed") }
        switch outcome {
        case .success(.verified(let transaction)): return (.notConfirmed, PendingReceipt(transaction))
        case .success(.unverified): throw LoginBillingError(code: "purchase_unverified")
        case .userCancelled: return (.cancelled, nil)
        case .pending: return (.pending, nil)
        @unknown default: return (.pending, nil)
        }
    }
}
