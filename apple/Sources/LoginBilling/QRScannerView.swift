/// 1.53 (11.12): true for exactly what the library's own scanner accepts: the join link and the bare lbq4 text that LocalQR.parse takes, (1.57) a browser's lbw1 join link, (1.60) the join link of a code (lbc1) or a return (lbr1), and (1.64) the team's lbt1 join link, which the product hands to TeamClient.join, never to answer.
/// An in-app reader hands every scanned text here first and, when true, to answer; it never matches the library's forms itself.
public func isLibraryQR(_ text: String) -> Bool { scannerAccepts(text) }

/// What the library's scanner hands on: the local form's lbq4: that LocalQR.parse accepts (1.36), as the join link or bare, the browser's lbw1 join link (1.57), the 1.60 join links lbc1 and lbr1, the 1.64 team link lbt1 (join link or bare), and the section 12.2 invite text lbi1 (any URL with the #lbi1: fragment, or bare). Outside the #if so it is tested on every platform.
func scannerAccepts(_ payload: String) -> Bool {
    ((payload.hasPrefix(LocalQR.prefix) || payload.hasPrefix(LocalQR.joinPrefix) || payload.hasPrefix("lbt1:"))
        && ((try? LocalQR.parse(payload)) != nil || BrowserQR.accepts(payload) || LocalCode.accepts(payload) || LocalReturn.accepts(payload) || TeamLink.accepts(payload)))
        || (try? TeamInviteLink.parse(payload)) != nil // section 12.2: the team's invite URL (#lbi1:) or bare lbi1:, for TeamClient.join, which uses only its configured origin
}

// VisionKit's DataScannerViewController does not exist on Mac Catalyst. A Mac never answers a local-form QR (1.44 F8).
#if os(iOS) && !targetEnvironment(macCatalyst)
import SwiftUI
import VisionKit

/// Scans one QR code (the local form's join link or lbq4:) and hands its payload string to onPayload (once). The product routes it to LocalForm.answer (1.44 F8).
public struct QRScannerView: UIViewControllerRepresentable {
    public let onPayload: @MainActor (String) -> Void
    public init(onPayload: @escaping @MainActor (String) -> Void) { self.onPayload = onPayload }

    /// False on the simulator and on devices without a camera.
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
