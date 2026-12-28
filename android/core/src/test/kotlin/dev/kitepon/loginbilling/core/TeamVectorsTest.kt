package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/** vectors/team/cases.json (docs/team.md), found the way LocalVectorsTest finds its file. */
internal val teamCases: JsonObject = run {
    var dir: File? = File("").absoluteFile
    while (dir != null && !File(dir, "vectors/team/cases.json").exists()) dir = dir.parentFile
    Json.parseToJsonElement(File(dir ?: throw AssertionError("vectors/team/cases.json not found"), "vectors/team/cases.json").readText()).jsonObject
}

internal fun JsonElement.str() = jsonPrimitive.content
internal fun JsonObject.s(k: String) = this[k]!!.str()
internal fun JsonObject.l(k: String) = this[k]!!.jsonPrimitive.long
internal fun codeOf(block: () -> Unit): String = try { block(); "none" } catch (e: LoginBillingException) { e.code }
internal fun b64(s: String) = Keyholes.unb64u(s)!!
internal fun sha(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run { parts.forEach(::update); digest() }

/** Every case of vectors/team/cases.json, reproduced by the Kotlin part. */
class TeamVectorsTest {
    private val c = teamCases
    private val appId = c.s("appId")
    private val team = c.s("team")
    private fun obj(k: String) = c[k]!!.jsonObject

    @Test fun theTeamTokenOfEachStoreIsTheVectors() {
        val t = obj("teamToken")
        assertEquals(t.s("hash"), Keyholes.b64u(TeamCodec.slot(appId, t.s("team"))))
        assertEquals(t.s("playObfuscatedProfileId"), Keyholes.b64u(TeamCodec.slot(appId, t.s("team"))))
    }

    @Test fun namesNormaliseAndHash() {
        for (case in c["names"]!!.jsonArray.map { it.jsonObject }) {
            val input = case.s("input")
            if (case["norm"] is JsonNull) {
                assertEquals(input, "name_invalid", codeOf { TeamCodec.norm(input) })
            } else {
                assertEquals(input, case.s("norm"), TeamCodec.norm(input))
                assertEquals(input, case.s("nameHash"), TeamCodec.nameHash(appId, team, TeamCodec.norm(input)))
            }
        }
    }

    @Test fun passwordPathKeys() {
        val p = obj("password")
        val hash = TeamCodec.nameHash(appId, team, "alice")
        val (kenc, kauth) = TeamCodec.passwordKeys(p.s("password"), appId, team, hash, p.s("v"))
        assertEquals(p.s("Kenc"), Keyholes.b64u(kenc))
        assertEquals(p.s("Kauth"), Keyholes.b64u(kauth))
        assertEquals(p.s("check"), Keyholes.b64u(sha(kauth))) // what the server keeps
        assertEquals(p.s("salt"), "lbt1/pw|$appId|$team|$hash|${p.s("v")}")
        assertEquals(600000, c.l("iterations").toInt())
    }

    // The decomposed and the composed form of a password give one key (NFKC).
    @Test fun passwordIsNfkc() {
        val n = obj("nfkc")
        val salt = n.s("salt").split("|")
        val (kenc, _) = TeamCodec.passwordKeys(n.s("password"), appId, team, salt[3], salt[4])
        assertArrayEquals(sha("lbt1/enc|".toByteArray(), b64(n.s("M"))), kenc)
        assertEquals(n.s("nfkc"), java.text.Normalizer.normalize(n.s("password"), java.text.Normalizer.Form.NFKC))
        assertArrayEquals(kenc, TeamCodec.passwordKeys(n.s("nfkc"), appId, team, salt[3], salt[4]).first)
    }

    @Test fun providerPathKey() {
        val p = obj("provider")
        assertEquals(p.s("Kenc"), Keyholes.b64u(TeamCodec.providerKenc(appId, p.s("v"), p.s("provider"), p.s("sub"))))
        // the server's check is the server's; the vector pins its text here
        assertEquals(p.s("check"), Keyholes.b64u(sha("lbt1/id|$appId|${p.s("v")}|${p.s("provider")}:${p.s("sub")}".toByteArray())))
    }

    @Test fun theRBlobAndRsScalar() {
        val r = obj("R")
        val kenc = b64(r.s("rblobKey"))
        assertEquals(r.s("aad"), TeamCodec.rAad(appId, team, r.s("pub")))
        assertEquals(r.s("rblob"), Keyholes.b64u(TeamCodec.seal(kenc, b64(r.s("rblobNonce")), r.s("aad"), b64(r.s("d")))))
        assertEquals(60, b64(r.s("rblob")).size)
        assertArrayEquals(b64(r.s("d")), TeamCodec.open(kenc, b64(r.s("rblob")), r.s("aad")))
        assertNull(TeamCodec.open(kenc, b64(r.s("rblob")), r.s("aad") + "x"))
        // the scalar is R's: a key built from it signs for the vector's public key
        val key = TeamCodec.rKey(b64(r.s("d")), r.s("pub"))
        assertTrue(Keyholes.verify(r.s("pub"), "text", key.sign("text")))
    }

    @Test fun theAddSignedByR() {
        val a = obj("add")
        assertEquals(a.s("text"), Keyholes.addText(appId, a.s("key"), a.s("role"), a.l("issued"), a.s("signer")))
        val add = Add(a.s("key"), a.s("role"), a.l("issued"), a.s("signer"), a.s("s"))
        assertTrue(Keyholes.verifyAdd(appId, add))
        val made = Keyholes.signAdd(appId, TeamCodec.rKey(b64(obj("R").s("d")), obj("R").s("pub")), a.s("key"), "child", add.issued)
        assertTrue(Keyholes.verifyAdd(appId, made))
        assertEquals(a.s("signer"), made.signer)
    }

    @Test fun theUntilStatement() {
        val u = obj("until")
        val st = UntilStatement(u.l("until"), u.l("issued"), u.s("signer"), u.s("s"))
        assertEquals(u.s("text"), TeamCodec.untilText(appId, u.s("team"), st.until, st.issued, st.signer))
        assertTrue(Keyholes.verify(st.signer, u.s("text"), st.s))
        assertTrue(TeamCodec.verifyUntil(appId, u.s("team"), st, listOf("other", st.signer)))
        assertTrue(Keyholes.verify(st.signer, u.s("text"), TeamCodec.rKey(b64(u["device"]!!.jsonObject.s("d")), st.signer).sign(u.s("text"))))
    }

    @Test fun theDataRecordAndTheWindowBlob() {
        val d = obj("lbd1")
        val record = TeamCodec.sealRecord(appId, team, d.l("n").toInt(), b64(d.s("dk")), b64(d.s("nonce")), d.s("context"), d.s("plain").toByteArray())
        assertEquals(d.s("record"), Keyholes.b64u(record))
        assertEquals(1, TeamCodec.versionOf(record))
        assertEquals(d.s("plain"), String(TeamCodec.openRecord(appId, team, d.s("context"), b64(d.s("dk")), record)!!))
        assertNull(TeamCodec.openRecord(appId, team, "other", b64(d.s("dk")), record))
        val w = obj("window")
        assertEquals(w.s("blob"), Keyholes.b64u(TeamCodec.seal(b64(w.s("key")), b64(w.s("nonce")), w.s("aad"), b64(w.s("data")))))
        assertArrayEquals(b64(w.s("data")), TeamCodec.open(b64(w.s("key")), b64(w.s("blob")), w.s("aad")))
    }

    @Test fun linksAreTakenOrRefusedAsTheCasesSay() {
        for (case in c["links"]!!.jsonObject["lbt1"]!!.jsonArray.map { it.jsonObject }) {
            val text = case.s("text")
            val ok = case.s("ok") == "true"
            if (ok) {
                val l = parseTeamLink(text)
                assertEquals(text, case.s("team") to case.s("q"), l.team to l.q)
            } else assertEquals(text, "qr_invalid", codeOf { parseTeamLink(text) })
            // the scanners: link and bare form; a refused team link may still be a valid invite (section 12.2)
            assertEquals(text, ok || isInviteQR(text), isTeamQR(text))
            assertEquals(text, ok || isInviteQR(text), isLibraryQR(text))
            assertFalse(text, isLocalFormQR(text))
        }
        for (case in c["links"]!!.jsonObject["lbi1"]!!.jsonArray.map { it.jsonObject }) {
            val text = case.s("text")
            if (case.s("ok") == "true") {
                val l = parseInvite(text)
                assertEquals(text, case.s("team") to case.s("secret"), l.team to l.secret)
            } else assertEquals(text, "invite_invalid", codeOf { parseInvite(text) })
            assertEquals(text, case.s("ok") == "true", isTeamQR(text)) // section 12.2: the scanners take exactly what parseInvite takes
            assertFalse(text, isLocalFormQR(text))
        }
    }

    @Test fun selfDeviceLinksAreTakenOrRefusedAsTheCasesSayAndNeverGoToJoin() {
        for (case in c["links"]!!.jsonObject["lbs1"]!!.jsonArray.map { it.jsonObject }) {
            val text = case.s("text")
            val ok = case.s("ok") == "true"
            if (ok) parseSelfDeviceLink(text).let { assertEquals(text, case.s("team") to case.s("replacement"), it.team to it.replacement) }
            else assertEquals(text, "qr_invalid", codeOf { parseSelfDeviceLink(text) })
            assertEquals(text, ok, isSelfDeviceQR(text))
            if (ok) { assertTrue(text, isLibraryQR(text)); assertFalse(text, isTeamQR(text)) }
        }
    }

    @Test fun tokenNoncesOfEveryOp() {
        val rows = c["tokenNonces"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("create", "join", "recover", "cancel", "rekey"), rows.map { it.s("op") })
        for (n in rows) assertEquals(n.s("op"), n.s("nonce"), TeamCodec.tokenNonce(n.s("op"), n.s("q"), n.s("D")))
    }

    @Test fun theLabelIsLowerCaseHex() {
        val l = TeamCodec.label(appId, team, "ENTRY")
        assertEquals(64, l.length)
        assertTrue(l.all { it in "0123456789abcdef" })
        assertEquals(l, sha("lbt1:$appId:$team:ENTRY".toByteArray()).joinToString("") { "%02x".format(it) })
    }
}
