package dev.kitepon.loginbilling

import android.content.Context
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.kitepon.loginbilling.core.Handoff
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.JOIN_PREFIX
import dev.kitepon.loginbilling.core.parseQr
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

object QrScanner {
    /** Google's code scanner screen, QR only. Returns the raw payload of a "lbq1:" or "lbq2:" code, or of a local-form "lbq4:" code (1.36) (other codes are ignored: the screen opens again), or null when the user closed it. */
    suspend fun scan(context: Context): String? {
        while (true) {
            val raw = scanOnce(context) ?: return null
            if (accepts(raw)) return raw
        }
    }

    /** A handoff QR, or a local-form QR that [parseQr] accepts. */
    internal fun accepts(raw: String): Boolean =
        Handoff.isQr(raw) || ((raw.startsWith("lbq4:") || raw.startsWith(JOIN_PREFIX)) && runCatching { parseQr(raw) }.isSuccess)

    private suspend fun scanOnce(context: Context): String? = suspendCancellableCoroutine { cont ->
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        GmsBarcodeScanning.getClient(context, options).startScan()
            .addOnSuccessListener { cont.resume(it.rawValue) }
            .addOnCanceledListener { cont.resume(null) }
            // The scanner's own error text is dropped; only the code is passed on.
            .addOnFailureListener { cont.resumeWithException(LoginBillingException("scan_failed")) }
    }
}
