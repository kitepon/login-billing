/// 1.64, section 12.2: the team's texts: the lbt1 join link or bare lbt1:, and the invite (any URL with the #lbi1: fragment, or bare lbi1:). Hand these to TeamClient.join, never to LocalForm.answer.
public func isTeamQR(_ text: String) -> Bool {
    ((text.hasPrefix(LocalQR.joinPrefix) || text.hasPrefix("lbt1:")) && TeamLink.accepts(text)) || (try? TeamInviteLink.parse(text)) != nil // join uses only its configured origin, never the invite URL's
}

/// 1.77 (12.3): the member's own device-add link (lbs1, any URL or bare). Hand it to TeamClient.recover, never to join. Not part of isTeamQR.
public func isSelfDeviceQR(_ text: String) -> Bool { (try? TeamSelfDeviceLink.parse(text)) != nil }

/// 1.53 (11.12): true for exactly what the library's own scanner accepts: the local form's join link and the bare lbq4 text that LocalQR.parse takes, (1.57) a browser's lbw1 join link, (1.60) the join link of a code (lbc1) or a return (lbr1), the team's texts (isTeamQR), and (1.77) the self-only device-add link (isSelfDeviceQR).
/// An in-app reader hands every scanned text here first; when true: isSelfDeviceQR -> TeamClient.recover, else isTeamQR -> TeamClient.join, else LocalForm.answer (an lbr1 return link to LocalForm.take). It never matches the library's forms itself.
public func isLibraryQR(_ text: String) -> Bool { scannerAccepts(text) }

/// What the library's scanner hands on (isLibraryQR). Outside the #if so it is tested on every platform.
func scannerAccepts(_ payload: String) -> Bool {
    isSelfDeviceQR(payload) || isTeamQR(payload) || ((payload.hasPrefix(LocalQR.prefix) || payload.hasPrefix(LocalQR.joinPrefix))
        && ((try? LocalQR.parse(payload)) != nil || BrowserQR.accepts(payload) || LocalCode.accepts(payload) || LocalReturn.accepts(payload)))
}

// VisionKit's DataScannerViewController does not exist on Mac Catalyst. A Mac never answers a local-form QR (1.44 F8).
#if os(iOS) && !targetEnvironment(macCatalyst)
import SwiftUI
import VisionKit

/// Scans one QR code of the library's (isLibraryQR) and hands its payload string to onPayload (once). The product routes it: isSelfDeviceQR -> TeamClient.recover, else isTeamQR -> TeamClient.join, else LocalForm.answer (1.44 F8).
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
