package dev.kitepon.loginbilling

import android.content.Context
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.kitepon.loginbilling.core.Handoff
import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

object QrScanner {
    /** Google's code scanner screen, QR only. Returns the raw payload of a "lbq1:" or "lbq2:" code (other codes are ignored: the screen opens again), or null when the user closed it. */
    suspend fun scan(context: Context): String? {
        while (true) {
            val raw = scanOnce(context) ?: return null
            if (Handoff.isQr(raw)) return raw
        }
    }

    private suspend fun scanOnce(context: Context): String? = suspendCancellableCoroutine { cont ->
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        GmsBarcodeScanning.getClient(context, options).startScan()
            .addOnSuccessListener { cont.resume(it.rawValue) }
            .addOnCanceledListener { cont.resume(null) }
            // The scanner's own error text is dropped; only the code is passed on.
            .addOnFailureListener { cont.resumeWithException(LoginBillingException("scan_failed")) }
    }
}
