package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Locale

/** 0.31.14: the 43 locales (vectors/locales.json), the words in each, and the return page's language. */
class LocalesTest {
    private fun dir(): File { var d: File? = File("").absoluteFile; while (d != null && !File(d, "vectors/locales.json").exists()) d = d.parentFile; return d!! }
    private fun vector(name: String) = Json.parseToJsonElement(File(dir(), "vectors/$name").readText()).jsonObject

    @Test fun everyCaseOfTheVectorsInAnyDefaultLocale() {
        val before = Locale.getDefault()
        try {
            for (default in listOf("en-US", "tr-TR")) {
                Locale.setDefault(Locale.forLanguageTag(default))
                for (c in vector("locales.json")["cases"]!!.jsonArray.map { it.jsonObject }) {
                    val value = c["in"]!!.let { if (it is JsonNull) null else it.jsonPrimitive.content }
                    assertEquals("$default: $value", c["want"]!!.jsonPrimitive.content, matchLocale(value))
                }
            }
        } finally { Locale.setDefault(before) }
    }

    @Test fun theWordsOfAll43LocalesAreTheVectors() {
        val locales = vector("locales.json")["locales"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(43, locales.size)
        for ((code, by) in vector("words.json")["codes"]!!.jsonObject) for (l in locales) {
            val text = LocalWords.text(code, l)!!
            assertEquals("$code $l", by.jsonObject[l]!!.jsonPrimitive.content, text)
            assertFalse("$code $l", text.contains("Wi-Fi", ignoreCase = true) || text.contains("WiFi", ignoreCase = true))
        }
        assertNull(LocalWords.text("request_gone", "de"))
    }

    @Test fun theReturnPageIsInTheBrowsersLanguage() {
        val page = LoopbackReturn.response(200, LoopbackReturn.Companion.Page.SIGNED_IN, "de-DE,de;q=0.9,en;q=0.5")
        assertTrue(page, "<html lang=\"de\" dir=\"ltr\">" in page && "name=\"viewport\"" in page && RETURN_WORDS.getValue("de")[1] in page)
        assertFalse(page, "http" in page.substringAfter("\r\n\r\n"))
    }
}
