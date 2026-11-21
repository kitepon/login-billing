// VisionKit's DataScannerViewController does not exist on Mac Catalyst; a Mac approves by the typed code (contract 1.17).
#if os(iOS) && !targetEnvironment(macCatalyst)
import SwiftUI
import VisionKit

/// Scans one QR code (lbq1: or lbq2:) and hands its payload string to onPayload (once). The Mac uses short-code entry instead.
public struct QRScannerView: UIViewControllerRepresentable {
    public let onPayload: @MainActor (String) -> Void
    public init(onPayload: @escaping @MainActor (String) -> Void) { self.onPayload = onPayload }

    /// False on the simulator and on devices without a camera; show the short-code field then.
    @MainActor public static var isAvailable: Bool { DataScannerViewController.isSupported && DataScannerViewController.isAvailable }

    public func makeCoordinator() -> Coordinator { Coordinator(onPayload) }

    public func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .balanced, recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false, isPinchToZoomEnabled: true, isGuidanceEnabled: true, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        return scanner
    }

    public func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        if Self.isAvailable, !scanner.isScanning { try? scanner.startScanning() }
    }

    public static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) { scanner.stopScanning() }

    @MainActor public final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onPayload: @MainActor (String) -> Void
        private var done = false
        init(_ onPayload: @escaping @MainActor (String) -> Void) { self.onPayload = onPayload }

        public func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !done else { return }
            for case .barcode(let code) in addedItems {
                // Other QR codes in view are ignored and the scan goes on.
                if let payload = code.payloadStringValue, (payload.hasPrefix("lbq1:") || (payload.hasPrefix("lbq2:") && (try? LoginBillingClient.parseHandoffInput(payload)) != nil)) {
                    done = true
                    scanner.stopScanning()
                    return onPayload(payload)
                }
            }
        }
    }
}
#endif
