package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest
import java.time.Instant

/** Contract 1.36 section 10: every case of vectors/local/cases.json, at the case file's own `now`. */
class LocalVectorsTest {
    private val cases: JsonObject = run {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/local/cases.json").exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir ?: throw AssertionError("vectors/local/cases.json not found"), "vectors/local/cases.json").readText()).jsonObject
    }

    private fun strings(e: JsonElement) = e.jsonArray.map { it.jsonPrimitive.content }

    // The error code, or what an accepted case answers; compared to `expect` as text so a wrong value names itself.
    private fun outcome(body: () -> String): String = try { body() } catch (e: LoginBillingException) { "error:" + e.code }

    private fun expected(expect: JsonObject, vararg keys: String): String =
        expect["error"]?.let { "error:" + it.jsonPrimitive.content }
            ?: keys.joinToString("|") { k -> expect[k]?.takeIf { it !is JsonNull }?.let { v -> if (v is JsonArray) v.joinToString(",") { it.jsonPrimitive.content } else v.jsonPrimitive.content } ?: "none" }

    /** Runs every case; the failures are named together so one run counts them all. */
    private fun check(group: JsonObject, run: (JsonObject) -> String, keys: List<String>, extra: List<JsonObject> = emptyList()) {
        val failures = (group["cases"]!!.jsonArray.map { it.jsonObject } + extra).mapNotNull { c ->
            val want = expected(c["expect"]!!.jsonObject, *keys.toTypedArray())
            val got = outcome { run(c) }
            if (got == want) null else c["name"]!!.jsonPrimitive.content + ": wanted " + want + ", got " + got
        }
        assertTrue("${failures.size} case(s) failed:\n" + failures.joinToString("\n"), failures.isEmpty())
    }

    @Test fun appleTransactions() {
        val a = cases["apple"]!!.jsonObject
        val cfg = a["config"]!!.jsonObject
        val now = Instant.ofEpochMilli(a["now"]!!.jsonPrimitive.long)
        fun rules(sandbox: Boolean) = AppleRules(strings(cfg["bundleIds"]!!), strings(cfg["products"]!!), sandbox, listOf(a["testRoot"]!!.jsonPrimitive.content))
        val sandboxOn = a["sandboxOn"]!!.jsonObject
        check(a, { c ->
            val p = verifyAppleTransaction(c["jws"]!!.jsonPrimitive.content, rules(c === sandboxOn), now)
            listOf(p.productId, p.until?.toEpochMilli()?.toString() ?: "none", p.original).joinToString("|")
        }, listOf("productId", "until", "original"), listOf(sandboxOn))
    }

    // 1.37 as ruled: the shipped Apple Root CA - G3 is the default; Apple's REAL chain (from Apple's own library tests) passes with no roots given.
    @Test fun theRealAppleChainPassesUnderTheDefaultRoots() {
        val r = cases["apple"]!!.jsonObject["realChain"]!!.jsonObject
        val x5c = r["x5c"]!!.jsonArray.map { java.util.Base64.getDecoder().decode(it.jsonPrimitive.content) }
        val at = Instant.ofEpochMilli(r["at"]!!.jsonPrimitive.long)
        assertEquals(3, verifyAppleChain(x5c, at = at).size)
        assertEquals(3, verifyAppleChain(x5c, AppleRules(listOf("x"), listOf("y")).roots, at).size)
        val before = Instant.ofEpochMilli(r["expect"]!!.jsonObject["beforeTheLeaf"]!!.jsonObject["at"]!!.jsonPrimitive.long)
        assertEquals("proof_invalid", assertThrows(LoginBillingException::class.java) { verifyAppleChain(x5c, at = before) }.code)
        val testRoot = cases["apple"]!!.jsonObject["testRoot"]!!.jsonPrimitive.content
        assertEquals("proof_invalid", assertThrows(LoginBillingException::class.java) { verifyAppleChain(x5c, listOf(testRoot), at) }.code)
    }

    @Test fun playPurchases() {
        val p = cases["play"]!!.jsonObject
        val cfg = p["config"]!!.jsonObject
        val rules = PlayRules(cfg["packageName"]!!.jsonPrimitive.content, strings(cfg["products"]!!), cfg["publicKey"]!!.jsonPrimitive.content)
        check(p, { c ->
            val r = verifyPlayPurchase(c["data"]!!.jsonPrimitive.content, c["sig"]!!.jsonPrimitive.content, rules)
            r.productId + "|" + r.token
        }, listOf("productId", "token"))
    }

    @Test fun identityTokens() {
        val t = cases["tokens"]!!.jsonObject
        val audiences = strings(t["config"]!!.jsonObject["audiences"]!!)
        val keys = parseJwks(t["jwks"]!!.toString())
        val now = Instant.ofEpochMilli(t["now"]!!.jsonPrimitive.long)
        val id = t["requestId"]!!.jsonPrimitive.content
        assertEquals(t["requestNonce"]!!.jsonPrimitive.content, localNonce("lbl2", id))
        assertEquals(t["replyNonce"]!!.jsonPrimitive.content, localNonce("lbp2", id))
        check(t, { c ->
            val prefix = if (c["use"]!!.jsonPrimitive.content == "request") "lbl2" else "lbp2"
            val r = verifyIdentityToken(c["token"]!!.jsonPrimitive.content, c["provider"]!!.jsonPrimitive.content, keys, audiences, localNonce(prefix, id), now)
            r.sub + "|" + r.iat.epochSecond
        }, listOf("sub", "iat"))
    }

    @Test fun sealedFrames() {
        val f = cases["frames"]!!.jsonObject
        val key = Binding.fromB64u(f["key"]!!.jsonPrimitive.content)!!
        val id = f["requestId"]!!.jsonPrimitive.content
        check(f, { c ->
            LocalFrames.read(java.io.ByteArrayInputStream(java.util.Base64.getDecoder().decode(c["frame"]!!.jsonPrimitive.content)), key, id, c["dir"]!!.jsonPrimitive.content)
        }, listOf("plain"))
    }

    @Test fun joinLinkIsTheVectors() {
        val link = cases["link"]!!.jsonObject
        assertEquals(link["prefix"]!!.jsonPrimitive.content, JOIN_PREFIX)
        assertEquals(link["appIdPattern"]!!.jsonPrimitive.content, "^" + JOIN_APP_ID.pattern + "$")
        val example = link["example"]!!.jsonObject
        val qr = example["qr"]!!.jsonPrimitive.content
        assertEquals(qr, joinLink(example["appId"]!!.jsonPrimitive.content, qr.substringAfter('#')))
        assertTrue(isLocalFormQR(qr))
    }

    @Test fun qrCodes() {
        // 1.53: isLibraryQR is true for exactly the cases the parse takes (link and bare text), false for a foreign text and for the older form's lbq1 and lbq2 texts
        for (c in cases["qr"]!!.jsonObject["cases"]!!.jsonArray.map { it.jsonObject }) {
            val ok = c["expect"]!!.jsonObject["ok"] != null
            assertEquals(c["name"]!!.jsonPrimitive.content, ok, isLibraryQR(c["qr"]!!.jsonPrimitive.content))
        }
        assertFalse(isLibraryQR("lbq1:AAAAAAAAAAAAAAAAAAAAAA")); assertFalse(isLibraryQR("lbq2:AAAAAAAAAAAAAAAAAAAAAA.0123456789ABCDEF"))
        assertFalse(isLibraryQR("https://example.com/")); assertFalse(isLibraryQR("WIFI:S:home;;"))
        val q = cases["qr"]!!.jsonObject
        check(q, { c ->
            val r = parseQr(c["qr"]!!.jsonPrimitive.content)
            listOf(r.id, r.addresses.joinToString(","), r.port.toString(), r.hash ?: "none").joinToString("|")
        }, listOf("id", "addresses", "port", "hash"))
    }

    @Test fun embeddedAppleRootIsTheRealOne() {
        val der = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(APPLE_ROOT_CA_G3_PEM.byteInputStream()).encoded
        assertEquals("63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179", MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02X".format(it) })
    }
}
