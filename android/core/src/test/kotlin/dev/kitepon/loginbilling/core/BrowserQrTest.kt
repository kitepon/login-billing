package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Contract 1.57: the browser's QR (lbw1) over the shared vectors/browser/cases.json: exactly the cases with ok:true are taken, every other one is qr_invalid. */
class BrowserQrTest {
    private val cases: List<JsonObject> = run {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/browser/cases.json").exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir!!, "vectors/browser/cases.json").readText()).jsonObject["cases"]!!.jsonArray.map { it.jsonObject }
    }

    @Test fun everyCaseIsTakenOrRefusedAsTheVectorSays() {
        assertTrue(cases.any { it["ok"]!!.jsonPrimitive.content == "true" } && cases.any { it["ok"]!!.jsonPrimitive.content == "false" })
        for (c in cases) {
            val name = c["name"]!!.jsonPrimitive.content
            val qr = c["qr"]!!.jsonPrimitive.content
            if (c["ok"]!!.jsonPrimitive.content == "true") {
                val p = parseBrowserQr(qr)
                assertEquals(name, c["id"]!!.jsonPrimitive.content, p.id)
                assertEquals(name, c["key"]!!.jsonPrimitive.content, p.key)
                assertEquals(name, c["provider"]!!.jsonPrimitive.content, p.provider)
                assertEquals(name, c["token"]!!.jsonPrimitive.content, p.token)
                assertEquals(name, c["exp"]!!.jsonPrimitive.content.toLong(), p.consent.exp) // 1.59
                assertEquals(name, c["s"]!!.jsonPrimitive.content, p.consent.s)
                assertEquals(name, p.id, p.consent.id)
                assertTrue(name, isBrowserQR(qr)); assertTrue(name, isLibraryQR(qr))
            } else {
                assertEquals(name, "qr_invalid", try { parseBrowserQr(qr); "none" } catch (e: LoginBillingException) { e.code })
                assertFalse(name, isBrowserQR(qr)); assertFalse(name, isLibraryQR(qr))
            }
        }
    }

    @Test fun theLocalFormsTextsAreNotABrowsersAndKeepTheirRule() {
        val lbq4 = makeQr(Binding.b64u(randomBytes(16)), randomBytes(16), listOf("192.168.1.20"), 47123, null)
        assertFalse(isBrowserQR(lbq4)); assertFalse(isBrowserQR(joinLink("dev.example.app", lbq4)))
        assertTrue(isLibraryQR(lbq4)); assertTrue(isLibraryQR(joinLink("dev.example.app", lbq4)))
        assertFalse(isLibraryQR("lbq1:AAAAAAAAAAAAAAAAAAAAAA"))
    }

    @Test fun aBrowserQrIsNotALocalQr() {
        val qr = cases.first { it["ok"]!!.jsonPrimitive.content == "true" }["qr"]!!.jsonPrimitive.content
        assertEquals("qr_invalid", try { parseQr(qr); "none" } catch (e: LoginBillingException) { e.code })
    }
}
