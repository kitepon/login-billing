package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.makeCode
import dev.kitepon.loginbilling.core.makeQr
import dev.kitepon.loginbilling.core.makeReturnLink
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

    // 1.64: the team's join link (lbt1) goes to the TeamClient; the scanner passes it as it passes the others, as a link only
    private val teamId = b64u(16)
    @Test fun passesATeamJoinLink() {
        assertTrue(QrScanner.accepts("https://login-billing.kitepon.dev/join/app.example#lbt1:$teamId.$teamId"))
        assertFalse(QrScanner.accepts("lbt1:$teamId.$teamId"))
        assertFalse(QrScanner.accepts("https://login-billing.kitepon.dev/join/app.example#lbt1:$teamId"))
    }

    // section 12.2: the Mac's team invite QR (the product's page URL + #lbi1:) is passed on, as is the bare lbi1: text; a cut one is not
    @Test fun passesTheTeamInviteUrl() {
        assertTrue(QrScanner.accepts("https://bank.kitepon.dev/app#lbi1:$teamId.$teamId"))
        assertTrue(QrScanner.accepts("lbi1:$teamId.$teamId"))
        assertFalse(QrScanner.accepts("https://bank.kitepon.dev/app#lbi1:$teamId"))
        assertFalse(QrScanner.accepts("https://bank.kitepon.dev/app"))
    }

    @Test fun passesABrowsersJoinLink() = assertTrue(QrScanner.accepts(browser()))

    // 1.60: the join code and the return link are the library's too (as links only)
    private fun code(parent: String? = "dev.example.parent") = makeCode(parent, b64u(16), ByteArray(16) { 7 }, listOf("192.168.1.20"), 47123, "aaa.bbb.ccc", null, null, "dev.example.app")!!
    @Test fun passesAJoinCodeAndAReturnLink() {
        assertTrue(QrScanner.accepts(code()))
        assertTrue(QrScanner.accepts(makeReturnLink("dev.example.app", b64u(16), ByteArray(16) { 7 }, "{}")))
    }

    @Test fun refusesTheBareCodeAndAPublicAddressCode() {
        assertFalse(QrScanner.accepts(code().substringAfter("#")))
        assertFalse(QrScanner.accepts(makeCode("dev.example.parent", b64u(16), ByteArray(16) { 7 }, listOf("8.8.8.8"), 47123, "aaa.bbb.ccc", null, null, null)!!))
    }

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
