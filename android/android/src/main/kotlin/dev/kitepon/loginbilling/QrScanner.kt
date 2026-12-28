package dev.kitepon.loginbilling

import android.content.Context
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.isLibraryQR
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

object QrScanner {
    /**
     * Google's code scanner screen, QR only. Returns the raw payload of a code [isLibraryQR] takes (other codes are ignored: the screen opens again), or null when the user closed it.
     * Route it: if [dev.kitepon.loginbilling.core.isSelfDeviceQR], to TeamClient.recover; else if [dev.kitepon.loginbilling.core.isTeamQR], to TeamClient.join; else to the local form's answer.
     */
    suspend fun scan(context: Context): String? {
        while (true) {
            val raw = scanOnce(context) ?: return null
            if (accepts(raw)) return raw
        }
    }

    /** A local-form or team QR ([isLibraryQR]). */
    internal fun accepts(raw: String): Boolean = isLibraryQR(raw) // 1.53: one rule for the scanner and for a product's own reader

    private suspend fun scanOnce(context: Context): String? = suspendCancellableCoroutine { cont ->
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        GmsBarcodeScanning.getClient(context, options).startScan()
            .addOnSuccessListener { cont.resume(it.rawValue) }
            .addOnCanceledListener { cont.resume(null) }
            // The scanner's own error text is dropped; only the code is passed on.
            .addOnFailureListener { cont.resumeWithException(LoginBillingException("scan_failed")) }
    }
}
