/// 1.53 (11.12): true for exactly what the library's own scanner accepts: the join link, the bare lbq4 text, and the older form's handoff QR (lbq1:, a checked lbq2: that parses)
/// while it lasts. An in-app reader hands every scanned text here first and, when true, to answer; it never matches the library's forms itself.
public func isLibraryQR(_ text: String) -> Bool { scannerAccepts(text) }

/// What the library's scanner hands on: lbq1:, a checked lbq2: that parses, or the local form's lbq4: that LocalQR.parse accepts (1.36). Outside the #if so it is tested on every platform.
func scannerAccepts(_ payload: String) -> Bool {
    payload.hasPrefix("lbq1:")
        || (payload.hasPrefix("lbq2:") && (try? LoginBillingClient.parseHandoffInput(payload)) != nil)
        || ((payload.hasPrefix(LocalQR.prefix) || payload.hasPrefix(LocalQR.joinPrefix)) && (try? LocalQR.parse(payload)) != nil)
}

// VisionKit's DataScannerViewController does not exist on Mac Catalyst. A Mac approves a handoff by the typed code (contract 1.17) and never answers a local-form QR (1.44 F8).
#if os(iOS) && !targetEnvironment(macCatalyst)
import SwiftUI
import VisionKit

/// Scans one QR code (lbq1:, lbq2: or the local form's lbq4:) and hands its payload string to onPayload (once). The product routes it (1.44 F8): lbq4: to LocalForm.answer, lbq1:/lbq2: to approve.
public struct QRScannerView: UIViewControllerRepresentable {
    public let onPayload: @MainActor (String) -> Void
    public init(onPayload: @escaping @MainActor (String) -> Void) { self.onPayload = onPayload }

    /// False on the simulator and on devices without a camera; show the handoff's short-code field then (a local-form QR has no typed form).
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
                if let payload = code.payloadStringValue, scannerAccepts(payload) {
                    done = true
                    scanner.stopScanning()
                    return onPayload(payload)
                }
            }
        }
    }
}
#endif
