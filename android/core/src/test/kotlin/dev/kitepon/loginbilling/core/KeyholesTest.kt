package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec

/** Contract 1.47 (docs/keyholes.md): every case of vectors/keyholes/cases.json, then the encodings around it. */
class KeyholesTest {
    private val cases: JsonObject = run {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/keyholes/cases.json").exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir ?: throw AssertionError("vectors/keyholes/cases.json not found"), "vectors/keyholes/cases.json").readText()).jsonObject
    }
    private val appId = cases["appId"]!!.jsonPrimitive.content
    private fun str(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content

    private fun privOf(d: String): PrivateKey {
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, Keyholes.unb64u(d)!!), params))
    }

    /** The vector key named [name] as a device key (its d is for tests only). */
    private fun keyOf(name: String): DeviceKey {
        val k = cases["keys"]!!.jsonObject[name]!!.jsonObject
        return JcaDeviceKey(privOf(str(k, "d")), str(k, "pub"))
    }

    @Test fun everyRequestCaseRebuildsByteExactAndVerifies() {
        val requests = cases["requests"]!!.jsonArray.map { it.jsonObject }
        assertTrue(requests.isNotEmpty())
        for (c in requests) {
            val name = str(c, "name")
            val k = str(c, "k")
            val text = Keyholes.reqText(appId, k, str(c, "method"), str(c, "path"), str(c, "body").toByteArray(), str(c, "origin"), c["t"]!!.jsonPrimitive.long, str(c, "n"))
            assertEquals(name, str(c, "text"), text)
            assertTrue(name, Keyholes.verify(k, text, str(c, "s")))
            assertEquals(name, str(c, "header"), Keyholes.headerValue(k, c["t"]!!.jsonPrimitive.long, str(c, "n"), str(c, "s")))
            for ((what, v) in c["tampered"]!!.jsonObject) {
                val value = v.jsonPrimitive.content
                // "s" is a damaged signature; every other entry is a text that changed one thing (path, origin).
                assertFalse("$name: $what", if (what == "s") Keyholes.verify(k, text, value) else Keyholes.verify(k, value, str(c, "s")))
            }
            // Our own signature of the text, by the case's key where the file gives it.
            val own = cases["keys"]!!.jsonObject.values.map { it.jsonObject }.first { str(it, "pub") == k }
            val sig = JcaDeviceKey(privOf(str(own, "d")), k).sign(text)
            assertEquals(86, sig.length)
            assertEquals(64, Keyholes.unb64u(sig)!!.size)
            assertTrue(name, Keyholes.verify(k, text, sig))
        }
    }

    @Test fun everyAddCaseRebuildsByteExactAndVerifies() {
        val adds = cases["adds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(adds.isNotEmpty())
        for (c in adds) {
            val name = str(c, "name")
            val text = Keyholes.addText(appId, str(c, "key"), str(c, "role"), c["issued"]!!.jsonPrimitive.long, str(c, "signer"))
            assertEquals(name, str(c, "text"), text)
            val add = Add(str(c, "key"), str(c, "role"), c["issued"]!!.jsonPrimitive.long, str(c, "signer"), str(c, "s"))
            assertTrue(name, Keyholes.verifyAdd(appId, add))
            for ((what, v) in c["tampered"]!!.jsonObject) assertFalse("$name: $what", Keyholes.verifyAdd(appId, add.copy(s = v.jsonPrimitive.content)))
            // The signer signs it again with its own key: another signature (ECDSA is randomized) that verifies too.
            val signer = cases["keys"]!!.jsonObject.keys.first { str(cases["keys"]!!.jsonObject[it]!!.jsonObject, "pub") == add.signer }
            val again = Keyholes.signAdd(appId, keyOf(signer), add.key, add.role, add.issued)
            assertEquals(add.copy(s = again.s), again)
            assertTrue(name, Keyholes.verifyAdd(appId, again))
            assertEquals(86, again.s.length)
        }
    }

    @Test fun anAddChangedInAnyFieldDoesNotVerify() {
        val a = cases["adds"]!!.jsonArray[0].jsonObject.let { Add(str(it, "key"), str(it, "role"), it["issued"]!!.jsonPrimitive.long, str(it, "signer"), str(it, "s")) }
        assertTrue(Keyholes.verifyAdd(appId, a))
        assertFalse(Keyholes.verifyAdd(appId, a.copy(role = "parent")))
        assertFalse(Keyholes.verifyAdd(appId, a.copy(issued = a.issued + 1)))
        assertFalse(Keyholes.verifyAdd(appId, a.copy(key = str(cases["keys"]!!.jsonObject["stranger"]!!.jsonObject, "pub"))))
        assertFalse(Keyholes.verifyAdd("dev.example.other", a))
        assertFalse(Keyholes.verifyAdd(appId, a.copy(role = "root")))
    }

    @Test fun signAddRefusesABadRoleOrKey() {
        val parent = keyOf("parent")
        val child = str(cases["keys"]!!.jsonObject["child"]!!.jsonObject, "pub")
        assertEquals("bad_request", failureOf { Keyholes.signAdd(appId, parent, child, "admin", 1) })
        assertEquals("bad_request", failureOf { Keyholes.signAdd(appId, parent, "AAAA", "child", 1) })
    }

    @Test fun signaturesAreAlways64BytesAndVerify() {
        val (priv, pub) = Keyholes.newSoftwareKey()
        val key = JcaDeviceKey(priv, pub)
        assertEquals(87, pub.length)
        assertEquals(65, Keyholes.unb64u(pub)!!.size)
        repeat(300) {
            val sig = key.sign("text $it")
            assertEquals(64, Keyholes.unb64u(sig)!!.size)
            assertTrue(Keyholes.verify(pub, "text $it", sig))
            assertFalse(Keyholes.verify(pub, "text ${it + 1}", sig))
        }
    }

    @Test fun derAndRsConvertBothWaysForShortAndHighBitIntegers() {
        val rsList = listOf(
            ByteArray(64) { 1 },
            ByteArray(64) { 0xff.toByte() },
            ByteArray(32) + ByteArray(32) { 0x7f },              // r is zero-ish: all leading zeros
            ByteArray(31) + byteArrayOf(5) + ByteArray(31) { 0x80.toByte() } + byteArrayOf(9),
            byteArrayOf(0, 0, 0x80.toByte()) + ByteArray(29) { 3 } + ByteArray(32) { 0 }.also { it[31] = 1 },
        )
        for (rs in rsList) {
            val der = Keyholes.rsToDer(rs)
            assertEquals(0x30, der[0].toInt())
            assertEquals(der.size - 2, der[1].toInt())
            assertTrue(rs.contentEquals(Keyholes.derToRs(der)))
        }
    }

    @Test fun base64urlIsStrict() {
        assertEquals("AQID", Keyholes.b64u(byteArrayOf(1, 2, 3)))
        assertEquals("AQI", Keyholes.b64u(byteArrayOf(1, 2)))
        assertNull(Keyholes.unb64u("AQI="))   // padding
        assertNull(Keyholes.unb64u("AQJ"))    // trailing bits set
        assertNull(Keyholes.unb64u("AQ+/"))   // not the url alphabet
        assertFalse(Keyholes.verify("AAAA", "t", "AAAA"))
    }

    @Test fun originAndPathAreTheServersForm() {
        assertEquals("https://api.example.com", Keyholes.origin("HTTPS://API.Example.com:443/x?y=1"))
        assertEquals("https://api.example.com:8443", Keyholes.origin("https://api.example.com:8443"))
        assertEquals("http://localhost:8080", Keyholes.origin("http://localhost:8080/a"))
        assertEquals("http://h", Keyholes.origin("http://h:80/"))
        assertNull(Keyholes.origin("ftp://h/"))
        assertNull(Keyholes.origin("not a url"))
        assertEquals("/", Keyholes.pathOf("https://h"))
        assertEquals("/?a=1", Keyholes.pathOf("https://h?a=1"))
        assertEquals("/api/v1/items?x=1&y=%20z", Keyholes.pathOf("https://api.example.com/api/v1/items?x=1&y=%20z#frag"))
    }

    @Test fun theAppIdHasAtMost128CharactersAndNoNewLine() {
        Keyholes.checkAppId("a".repeat(128))
        assertEquals("bad_request", failureOf { Keyholes.checkAppId("a".repeat(129)) })
        assertEquals("bad_request", failureOf { Keyholes.checkAppId("a\nb") })
        assertEquals("bad_request", failureOf { Keyholes.checkAppId("") })
    }

    @Test fun theAccountIsTheHexHashOfProviderAndSubject() {
        assertEquals(Keyholes.account("google", "1"), Keyholes.account("google", "1"))
        assertNotEquals(Keyholes.account("google", "1"), Keyholes.account("apple", "1"))
        assertEquals(java.security.MessageDigest.getInstance("SHA-256").digest("google:1".toByteArray()).joinToString("") { "%02x".format(it) }, Keyholes.account("google", "1"))
    }

    private fun failureOf(block: () -> Unit): String = try { block(); "none" } catch (e: LoginBillingException) { e.code }
}
