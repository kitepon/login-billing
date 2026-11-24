package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.makeQr
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class QrScannerTest {
    private fun b64u(n: Int) = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(n) { it.toByte() })
    private fun local(address: String) = makeQr(b64u(16), ByteArray(16) { 7 }, listOf(address), 47123, null)

    // t10n: the Owner's iPhone dropped Windows' local-form QR; the same scanner rule held here.
    @Test fun passesALocalFormQr() = assertTrue(QrScanner.accepts(local("192.168.1.20")))

    @Test fun stillIgnoresOtherCodes() {
        assertFalse(QrScanner.accepts("https://example.com/lbq4:"))
        assertFalse(QrScanner.accepts("lbq4:not-a-qr"))
        assertFalse(QrScanner.accepts(local("8.8.8.8"))) // a public address is not the local form's
    }

    @Test fun stillPassesAHandoffQr() = assertTrue(QrScanner.accepts("lbq1:" + b64u(16)))
}
