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

    // ---- 1.48 ----

    @Test fun everyRefusedCaseIsRefusedByVerifyAndVerifyAdd() {
        val refused = cases["refused"]!!.jsonArray.map { it.jsonObject }
        assertEquals(6, refused.size)
        for (c in refused) {
            val name = str(c, "name")
            assertFalse(name, Keyholes.verify(str(c, "key"), str(c, "text"), str(c, "s")))
            if (str(c, "kind") == "add") {
                val l = str(c, "text").split("\n") // lbk1, add, appId, key, role, issued, signer
                assertFalse(name, Keyholes.verifyAdd(appId, Add(l[3], l[4], l[5].toLong(), l[6], str(c, "s"))))
            }
        }
    }

    @Test fun everyHelloHashCaseIsTheSameHash() {
        val list = cases["helloHash"]!!.jsonArray.map { it.jsonObject }
        assertEquals(3, list.size)
        for (c in list) assertEquals(str(c, "name"), str(c, "h"), Keyholes.helloHash(str(c, "t"), c["k"]?.jsonPrimitive?.content, c["r"]?.jsonPrimitive?.content))
    }

    @Test fun everyAddNonceCaseIsTheSameNonce() {
        val list = cases["addNonce"]!!.jsonArray.map { it.jsonObject }
        assertEquals(2, list.size)
        for (c in list) {
            assertEquals(str(c, "name"), str(c, "nonce"), Keyholes.addNonce(str(c, "id"), str(c, "signer")))
            assertEquals(str(c, "name"), str(c, "plain"), localNonce("lbp2", str(c, "id")))
        }
        assertNull(Keyholes.addNonce("AAECAwQFBgcICQoLDA0ODw", "AAAA")) // not a 65-byte point: the plain nonce is expected instead
    }

    private val n = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    // 1.48: every signature the part makes has s <= n/2 (a high s would be one signed text with two signatures).
    @Test fun everySignatureHasALowS() {
        val (priv, pub) = Keyholes.newSoftwareKey()
        val key = JcaDeviceKey(priv, pub)
        repeat(200) {
            val s = BigInteger(1, Keyholes.unb64u(key.sign("text $it"))!!.copyOfRange(32, 64))
            assertTrue("s of signature $it is above n/2", s <= n.shiftRight(1))
        }
    }

    private fun fixed32(v: BigInteger) = v.toByteArray().let { b -> ByteArray(32).also { out -> val src = b.dropWhile { it == 0.toByte() }.toByteArray(); System.arraycopy(src, 0, out, 32 - src.size, src.size) } }

    @Test fun theDerToRsConversionTurnsAHighSIntoNMinusS() {
        val r = ByteArray(32) { 7 }
        val rs = Keyholes.derToRs(Keyholes.rsToDer(r + fixed32(n.subtract(BigInteger.valueOf(5)))))
        assertEquals(BigInteger.valueOf(5), BigInteger(1, rs.copyOfRange(32, 64)))
        assertTrue(r.contentEquals(rs.copyOfRange(0, 32)))
    }

    // The twin (r, n - s) of a valid signature verifies under a lenient verifier; this part refuses it.
    @Test fun theHighSTwinOfAValidSignatureIsRefused() {
        val (priv, pub) = Keyholes.newSoftwareKey()
        val sig = Keyholes.unb64u(JcaDeviceKey(priv, pub).sign("text"))!!
        assertTrue(Keyholes.verify(pub, "text", Keyholes.b64u(sig)))
        val twin = fixed32(n.subtract(BigInteger(1, sig.copyOfRange(32, 64))))
        assertFalse(Keyholes.verify(pub, "text", Keyholes.b64u(sig.copyOfRange(0, 32) + twin)))
    }

    @Test fun theAppIdIsCountedInUtf16CodeUnits() {
        Keyholes.checkAppId("\uD83D\uDE00".repeat(64)) // 64 emoji = 128 code units
        assertEquals("bad_request", failureOf { Keyholes.checkAppId("\uD83D\uDE00".repeat(65)) })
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
            ByteArray(31) + byteArrayOf(5) + ByteArray(31) { 0x40 } + byteArrayOf(9), // (a high s is made low, tested apart)
            ByteArray(31) + byteArrayOf(0x90.toByte()) + ByteArray(32) { 0x20 },     // a high-bit r needs the DER sign byte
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
