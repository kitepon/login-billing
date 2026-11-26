package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.makeQr
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class QrScannerTest {
    private fun b64u(n: Int) = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(n) { it.toByte() })
    private fun local(address: String) = makeQr(b64u(16), ByteArray(16) { 7 }, listOf(address), 47123, null)

    @Test fun passesTheBareLocalFormQr() = assertTrue(QrScanner.accepts(local("192.168.1.20")))

    @Test fun passesTheJoinLink() = assertTrue(QrScanner.accepts("https://login-billing.kitepon.dev/join/app.example#" + local("192.168.1.20")))

    private fun browser(prefix: String = "https://login-billing.kitepon.dev/join/app.example#") =
        prefix + "lbw1:" + b64u(16) + "." + Keyholes.newSoftwareKey().second + ".google.1795000600000." + b64u(64) + ".aaa.bbb.ccc" // 1.59: exp and the browser's consent signature before the token

    @Test fun passesABrowsersJoinLink() = assertTrue(QrScanner.accepts(browser()))

    @Test fun refusesABrowsersBareText() = assertFalse(QrScanner.accepts(browser(prefix = "")))

    @Test fun stillIgnoresOtherCodes() {
        assertFalse(QrScanner.accepts("https://example.com/lbq4:"))
        assertFalse(QrScanner.accepts("lbq4:not-a-qr"))
        assertFalse(QrScanner.accepts(local("8.8.8.8"))) // a public address is not the local form's
    }

    @Test fun refusesTheOlderFormsQrTexts() {
        assertFalse(QrScanner.accepts("lbq1:" + b64u(16)))
        assertFalse(QrScanner.accepts("lbq2:" + b64u(16) + ".0123456789ABCDEF"))
    }
}
