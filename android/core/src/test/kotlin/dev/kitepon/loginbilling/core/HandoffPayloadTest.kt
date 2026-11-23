package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Contract 1.17, "Handoff payloads": both phone-part roles against the wire, with the tags computed here independently of the library. */
class HandoffPayloadTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val now = Instant.parse("2026-11-20T00:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)
    private val started = """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"SECRET-TAKE","checkNumber":"42","expiresAt":"2026-11-20T00:05:00.000Z"}"""
    private val other = "BBBBBBBBBBBBBBBBBBBBBB"
    private val taken = mutableListOf<RecordedRequest>()

    // ---- test-side reference of the format (independent of Binding) ----
    private fun b64(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    private fun unb64(s: String) = Base64.getUrlDecoder().decode(s)
    private fun hmac(secret: ByteArray, input: ByteArray) = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }.doFinal(input)
    private fun starterIn(ps: ByteArray) = "lbh1".toByteArray() + byteArrayOf(1) + ps
    private fun approverIn(slot: String, ps: ByteArray, pa: ByteArray) =
        "lbh1".toByteArray() + byteArrayOf(2, slot.length.toByte()) + slot.toByteArray() + byteArrayOf((ps.size shr 8).toByte(), (ps.size and 255).toByte()) + ps + pa
    private fun starterTag(secret: ByteArray, ps: ByteArray) = b64(hmac(secret, starterIn(ps)))
    private fun approverTag(secret: ByteArray, slot: String, ps: ByteArray, pa: ByteArray) = b64(hmac(secret, approverIn(slot, ps, pa)))
    private fun bytes(s: String) = s.toByteArray()

    private fun take(): RecordedRequest = server.takeRequest().also(taken::add)
    private fun takeAll() { while (taken.size < server.requestCount) take() }
    private fun text(r: RecordedRequest) = r.requestLine + "\n" + r.headers.toString() + "\n" + (r.body?.utf8() ?: "")
    private fun assertNoSecret(secret: ByteArray) {
        takeAll()
        val words = listOf(Binding.crockford(secret), b64(secret), Binding.crockford(secret).chunked(4).joinToString("-"))
        for (r in taken) for (w in words) assertFalse("secret in a request: ${r.requestLine}", text(r).contains(w))
    }

    private fun secretOf(qr: String) = Binding.decodeCrockford(qr.takeLast(16))

    // ---- 1. shared vectors ----
    private fun vectorsFile(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/handoff-tags.json").exists()) dir = dir.parentFile
        return File(dir ?: throw AssertionError("vectors/handoff-tags.json not found"), "vectors/handoff-tags.json")
    }

    @Test fun theSharedVectorsAreReproducedByEveryPart() {
        val cases = Json.parseToJsonElement(vectorsFile().readText()).jsonObject["cases"]!!.jsonArray
        assertTrue(cases.size >= 3)
        for (c in cases) {
            val v = c.jsonObject.mapValues { it.value.jsonPrimitive.content }
            val name = v["name"]
            val secret = v["secretHex"]!!.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            assertEquals(name, v["secretCrockford"], Binding.crockford(secret))
            assertArrayEquals(name, secret, Binding.decodeCrockford(v["secretCrockford"]!!))
            assertEquals(name, v["typed"], Binding.typedForm(v["serverShortCode"]!!, secret))
            assertEquals(name, v["qrPayload"], "lbq2:" + v["slotId"] + "." + v["secretCrockford"])
            val ps = Binding.fromB64u(v["starterPayload"])!!
            val pa = Binding.fromB64u(v["approverPayload"])!!
            assertEquals(name, v["starterTag"], Binding.b64u(Binding.tag(secret, Binding.starterInput(ps))))
            assertEquals(name, v["approverTag"], Binding.b64u(Binding.tag(secret, Binding.approverInput(v["slotId"]!!, ps, pa))))
            assertEquals(name, v["starterTag"], starterTag(secret, ps))
            assertEquals(name, v["approverTag"], approverTag(secret, v["slotId"]!!, ps, pa))
            assertTrue(Binding.verify(secret, Binding.approverInput(v["slotId"]!!, ps, pa), v["approverTag"]))
            assertFalse("one direction's tag never passes for the other", Binding.verify(secret, Binding.approverInput(v["slotId"]!!, ps, pa), v["starterTag"]))
            assertEquals(name, SlotId(v["slotId"]!!, v["secretCrockford"]), Handoff.parse(v["qrPayload"]!!))
            assertEquals(name, ShortCode(v["serverShortCode"]!!.replace("-", ""), v["secretCrockford"]), Handoff.parse(v["typed"]!!))
            assertEquals(name, Handoff.parse(v["typed"]!!) as Any, Handoff.parse(v["typed"]!!.lowercase()) as Any)
            assertTrue(Handoff.isQr(v["qrPayload"]))
        }
    }

    @Test fun qrAndTypedFormsParseAndEverythingElseIsBadRequest() {
        val secret = "008J4CT4ANK7F24S"
        assertEquals(SlotId(SLOT, secret), Handoff.parse(" lbq2:$SLOT.$secret\n"))
        // F1 (contract 1.17): a checked payload is read only as the whole scanned text, never inside a link or other text.
        for (wrapped in listOf("https://app.example/login?c=lbq2:$SLOT.$secret&x=1", "https://app.example/#lbq2:$SLOT.$secret", "see lbq2:$SLOT.$secret", "lbq1:$SLOT lbq2:$SLOT.$secret")) {
            assertEquals(wrapped, "bad_request", failureOf { Handoff.parse(wrapped) }.code)
            assertFalse(wrapped, Handoff.isQr(wrapped))
        }
        assertTrue(Handoff.isQr("lbq2:$SLOT.$secret"))
        assertTrue("the plain payload may still be wrapped", Handoff.isQr("https://app.example/login?c=lbq1:$SLOT"))
        assertEquals("O reads as 0", ShortCode("ABCD2345", "008J4CT4ANK7F24S") as Any, Handoff.parse(" abcd-2345 oo8j-4ct4-ank7-f24s") as Any)
        assertEquals(SlotId(SLOT), Handoff.parse("lbq1:$SLOT"))
        for (bad in listOf("lbq2:$SLOT", "lbq2:$SLOT.${secret.dropLast(1)}", "lbq2:$SLOT.${secret}A", "lbq2:$SLOT.00000000000000U0", "ABCD-2345 008J-4CT4-ANK7", "ABCD-2345 008J-4CT4-ANK7-F24SX", "ABCD-2345 008J-4CT4-ANK7-F24U")) {
            assertEquals(bad, "bad_request", failureOf { Handoff.parse(bad) }.code)
        }
    }

    private fun failureOf(block: () -> Unit): LoginBillingException {
        try { block() } catch (e: LoginBillingException) { return e }
        throw AssertionError("expected LoginBillingException")
    }

    // ---- 2. the starting part ----
    private fun starter(nano: () -> Long = System::nanoTime, store: PassStore = passes) = OtherDevice(wire, store, pollMs = 1, clock = clock, nanoTime = nano)
    private fun ready(pass: String, payload: String? = null, tag: String? = null) =
        reply(200, buildString { append("""{"status":"ready","pass":"$pass""""); payload?.let { append(""","payload":"$it"""") }; tag?.let { append(""","tag":"$it"""") }; append("}") })

    @Test fun aCheckedStartSendsPayloadAndTagKeepsTheSecretAndReturnsTheApproversPayload() = runBlocking {
        val device = starter()
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        val ps = bytes("starter key")
        val s = device.startLogin("Linux PC", ps)!!
        assertTrue(s.qrPayload, Regex("lbq2:$SLOT\\.[0-9A-HJKMNP-TV-Z]{16}").matches(s.qrPayload))
        assertTrue(s.shortCode, Regex("ABCD-2345 ([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}").matches(s.shortCode))
        val secret = secretOf(s.qrPayload)
        assertEquals(s.shortCode.drop(10).replace("-", ""), s.qrPayload.takeLast(16))
        val start = take()
        assertEquals("/auth/v1/handoff/start", start.url.encodedPath)
        assertEquals(setOf("deviceLabel", "payload", "tag"), start.json().keys)
        assertEquals(b64(ps), start.json()["payload"]!!.jsonPrimitive.content)
        assertEquals(starterTag(secret, ps), start.json()["tag"]!!.jsonPrimitive.content)
        val pa = bytes("approver key")
        server.enqueue(ready("PASS-NEW", b64(pa), approverTag(secret, SLOT, ps, pa)))
        assertArrayEquals(pa, device.waitForPass())
        assertEquals("PASS-NEW", passes.kept())
        assertEquals("bad_request", failure { device.waitForPass() }.code) // the state is gone after the end
        assertNoSecret(secret)
    }

    @Test fun anEmptyPayloadIsStillCheckedAndTooBigIsRefusedBeforeAnyRequest() = runBlocking {
        val device = starter()
        server.enqueue(reply(200, started))
        val s = device.startLogin("PC", ByteArray(0))!!
        val secret = secretOf(s.qrPayload)
        val start = take()
        assertEquals("", start.json()["payload"]!!.jsonPrimitive.content)
        assertEquals(starterTag(secret, ByteArray(0)), start.json()["tag"]!!.jsonPrimitive.content)
        server.enqueue(ready("P", "", approverTag(secret, SLOT, ByteArray(0), ByteArray(0))))
        assertEquals(0, device.waitForPass()!!.size)
        assertEquals("bad_request", failure { starter().startLogin("PC", ByteArray(1025))!! }.code)
        assertEquals(2, server.requestCount)
        // A new run with a signed pass kept from before asks check once for its kind (contract 1.20); a handoff pass would refuse (1.11).
        server.enqueue(reply(200, """{"k":"k","kind":"signed","passId":"p","entitlements":[]}"""))
        server.enqueue(reply(200, started))
        starter().startLogin("PC", ByteArray(1024))!! // the largest payload goes
        Unit
    }

    @Test fun aStartWithoutPayloadStaysAsBeforeAndWaitAnswersNull() = runBlocking {
        val device = starter()
        server.enqueue(reply(200, started))
        server.enqueue(ready("PASS-NEW"))
        val s = device.startLogin("PC")!!
        assertEquals("lbq1:$SLOT", s.qrPayload)
        assertEquals("ABCD-2345", s.shortCode)
        assertEquals(setOf("deviceLabel"), take().json().keys)
        assertNull(device.waitForPass())
        assertEquals("PASS-NEW", passes.kept())
    }

    @Test fun aMissingOrWrongApproverTagKeepsNoPassSignsTheTakenOneOutAndDropsTheState() = runBlocking {
        val ps = bytes("starter key")
        val pa = bytes("approver key")
        val cases = listOf<(ByteArray) -> Pair<String?, String?>>(
            { secret -> b64(pa) to approverTag(secret, other, ps, pa) },       // tag made for another slot
            { secret -> b64(pa) to approverTag(secret, SLOT, ps, bytes("x")) }, // payload swapped
            { secret -> b64(pa) to starterTag(secret, pa) },                    // the other direction's tag
            { secret -> b64(pa) to approverTag(Binding.newSecret(), SLOT, ps, pa) }, // another secret
            { _ -> b64(pa) to null },                                           // tag missing
            { secret -> null to approverTag(secret, SLOT, ps, pa) },            // payload missing
            { _ -> null to null },                                              // both missing
            { secret -> "!!" to approverTag(secret, SLOT, ps, pa) },            // not base64url
            { _ -> b64(pa) to "AAAA" },                                         // short tag
        )
        for ((i, bad) in cases.withIndex()) {
            val store = MemoryPassStore()
            val device = starter(store = store)
            server.enqueue(reply(200, started))
            val s = device.startLogin("PC", ps)!!
            val secret = secretOf(s.qrPayload)
            val (payload, tag) = bad(secret)
            server.enqueue(ready("TAKEN-$i", payload, tag))
            // The sign-out fails in one case: the failure is ignored and the binding still fails.
            server.enqueue(if (i == 0) reply(500, """{"error":"internal"}""") else reply(200, "{}"))
            val e = failure { device.waitForPass() }
            assertEquals("case $i", "binding_failed", e.code)
            assertEquals("binding_failed", e.message)
            assertNull("case $i: no pass kept", store.kept())
            assertEquals("case $i", "bad_request", failure { device.waitForPass() }.code)
            take(); take()
            val signout = take()
            assertEquals("/auth/v1/signout", signout.url.encodedPath)
            assertEquals("Bearer TAKEN-$i", signout.headers["Authorization"])
            assertNoSecret(secret)
        }
        assertEquals(cases.size * 3, server.requestCount)
    }

    // ---- 3. the monotonic deadline ----
    @Test fun aCheckedWaitEndsFiveMinutesAfterTheStartAnswerOnTheMonotonicClockWhateverExpiresAtSays() = runBlocking {
        var t = 5_000L
        val device = starter({ t })
        server.enqueue(reply(200, started)) // expiresAt: the fixed clock never reaches it
        val s = device.startLogin("PC", bytes("k"))!!
        val secret = secretOf(s.qrPayload)
        t += 5L * 60 * 1_000_000_000 - 1
        server.enqueue(ready("LATE", b64(ByteArray(0)), approverTag(secret, SLOT, bytes("k"), ByteArray(0))))
        t += 1
        assertEquals("slot_gone", failure { device.waitForPass() }.code)
        assertNull(passes.kept())
        assertEquals(1, server.requestCount) // nothing was taken
        assertEquals("bad_request", failure { device.waitForPass() }.code)
    }

    @Test fun theDeadlineAlsoEndsAWaitThatIsAlreadyPolling() = runBlocking {
        var calls = 0L
        val device = starter({ calls++ * 2L * 60 * 1_000_000_000 }) // every look is 2 minutes later: the start answer, then 2 polls, then over
        server.enqueue(reply(200, started))
        repeat(5) { server.enqueue(reply(200, """{"status":"pending"}""")) }
        device.startLogin("PC", bytes("k"))!!
        assertEquals("slot_gone", failure { device.waitForPass() }.code)
        assertNull(passes.kept())
        assertEquals(1 + 2, server.requestCount)
    }

    // ---- 4. the approving part ----
    private val confirmBody = """{"issuedPassId":"PID-9"}"""
    private val secretBytes = ByteArray(10) { (it * 7 + 1).toByte() }
    private val secretText = Binding.crockford(secretBytes)
    private val device = StoreDevice(wire, passes, linked, clock, account, pollMs = 1)
    private fun storePass() { passes.set("PASS1"); account.set(Account("k", "m")) }
    private fun seen(slot: String, payload: String? = null, tag: String? = null) =
        reply(200, buildString { append("""{"slotId":"$slot","deviceLabel":"Linux PC","checkNumber":"42""""); payload?.let { append(""","payload":"$it"""") }; tag?.let { append(""","tag":"$it"""") }; append("}") })
    private val ps = bytes("starter key")
    private val pa = bytes("approver key")
    private fun genuine(slot: String = SLOT) = seen(slot, b64(ps), starterTag(secretBytes, ps))

    @Test fun aCheckedQrShowsTheStartersPayloadAndConfirmsWithTheApproversTag() = runBlocking {
        storePass()
        server.enqueue(genuine())
        server.enqueue(reply(200, confirmBody))
        var shown: ByteArray? = null
        val id = device.approve("lbq2:$SLOT.$secretText", pa) { label, number, starter -> shown = starter; assertEquals("Linux PC" to "42", label to number); true }
        assertEquals("PID-9", id)
        assertArrayEquals(ps, shown)
        val approve = take()
        assertEquals("/auth/v1/handoff/approve", approve.url.encodedPath)
        assertEquals(setOf("slotId"), approve.json().keys)
        val confirm = take()
        assertEquals("/auth/v1/handoff/confirm", confirm.url.encodedPath)
        assertEquals(setOf("slotId", "payload", "tag"), confirm.json().keys)
        assertEquals(SLOT, confirm.json()["slotId"]!!.jsonPrimitive.content)
        assertEquals(b64(pa), confirm.json()["payload"]!!.jsonPrimitive.content)
        assertEquals(approverTag(secretBytes, SLOT, ps, pa), confirm.json()["tag"]!!.jsonPrimitive.content)
        assertEquals(listOf(LinkedDevice("PID-9", "Linux PC", "2026-11-20T00:00:00Z")), linked.list())
        assertNoSecret(secretBytes)
    }

    @Test fun anApproverWithoutPayloadAnswersAnEmptyOneOnACheckedHandoff() = runBlocking {
        storePass()
        server.enqueue(genuine())
        server.enqueue(reply(200, confirmBody))
        device.approve("lbq2:$SLOT.$secretText", null) { _, _, _ -> true }
        take()
        val confirm = take()
        assertEquals("", confirm.json()["payload"]!!.jsonPrimitive.content)
        assertEquals(approverTag(secretBytes, SLOT, ps, ByteArray(0)), confirm.json()["tag"]!!.jsonPrimitive.content)
    }

    private suspend fun refused(input: String, payload: ByteArray?, answer: mockwebserver3.MockResponse) {
        storePass()
        val before = server.requestCount
        server.enqueue(answer)
        var called = false
        val e = failure { device.approve(input, payload) { _, _, _ -> called = true; true } }
        assertEquals("binding_failed", e.code)
        assertEquals("binding_failed", e.message)
        assertFalse("confirm callback never called", called)
        assertEquals("no confirm request", before + 1, server.requestCount)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun aQrWhoseApproveAnswerNamesAnotherSlotIsRefusedBeforeConfirm() = runBlocking {
        refused("lbq2:$SLOT.$secretText", pa, genuine(other))
    }

    @Test fun aMissingOrWrongStarterTagIsRefusedBeforeConfirm() = runBlocking {
        val wrongSecret = ByteArray(10) { 9 }
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT, b64(ps), starterTag(wrongSecret, ps)))
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT, b64(bytes("swapped")), starterTag(secretBytes, ps)))
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT, b64(ps), approverTag(secretBytes, SLOT, ps, ByteArray(0)))) // the other direction's tag
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT, b64(ps)))
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT, null, starterTag(secretBytes, ps)))
        refused("lbq2:$SLOT.$secretText", pa, seen(SLOT))
        refused("ABCD-2345 " + secretText.chunked(4).joinToString("-"), pa, seen(SLOT, b64(ps), "AAAA"))
    }

    @Test fun theTypedFormSendsOnlyTheShortCodeAndTagsOverTheSlotTheAnswerNamed() = runBlocking {
        storePass()
        server.enqueue(genuine())
        server.enqueue(reply(200, confirmBody))
        var shown: ByteArray? = null
        val typed = "abcd-2345 " + secretText.chunked(4).joinToString("-").lowercase()
        assertEquals("PID-9", device.approve(typed, pa) { _, _, starter -> shown = starter; true })
        assertArrayEquals(ps, shown)
        val approve = take()
        assertEquals(setOf("shortCode"), approve.json().keys)
        assertEquals("ABCD2345", approve.json()["shortCode"]!!.jsonPrimitive.content)
        assertEquals(approverTag(secretBytes, SLOT, ps, pa), take().json()["tag"]!!.jsonPrimitive.content)
        assertNoSecret(secretBytes)
    }

    @Test fun aDeclinedCheckedHandoffConfirmsNothing() = runBlocking {
        storePass()
        server.enqueue(genuine())
        assertNull(device.approve("lbq2:$SLOT.$secretText", pa) { _, _, _ -> false })
        assertEquals(1, server.requestCount)
    }

    @Test fun aPayloadExchangeThatCannotBeCheckedIsRefused() = runBlocking {
        refused("lbq1:$SLOT", null, seen(SLOT, b64(ps), starterTag(secretBytes, ps)))   // the answer carries a payload
        refused("lbq1:$SLOT", null, seen(SLOT, null, "AAAA"))                            // or only a tag
        refused("ABCD-2345", null, seen(SLOT, b64(ps), starterTag(secretBytes, ps)))
        // The product asked for a payload on a handoff that cannot be checked: refused before any request (no slot marked as seen).
        storePass()
        val before = server.requestCount
        for (input in listOf("lbq1:$SLOT", "ABCD-2345")) assertEquals("binding_failed", failure { device.approve(input, pa) { _, _, _ -> true } }.code)
        assertEquals(before, server.requestCount)
    }

    @Test fun anOversizedProductPayloadIsRefusedBeforeAnyRequest() = runBlocking {
        storePass()
        assertEquals("bad_request", failure { device.approve("lbq2:$SLOT.$secretText", ByteArray(1025)) { _, _, _ -> true } }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun theTwoArgumentApproveStillWorksForUncheckedHandoffs() = runBlocking {
        storePass()
        server.enqueue(seen(SLOT))
        server.enqueue(reply(200, confirmBody))
        var shown: Pair<String, String>? = null
        assertEquals("PID-9", device.approve("lbq1:$SLOT") { label, number -> shown = label to number; true })
        assertEquals("Linux PC" to "42", shown)
        take()
        assertEquals(setOf("slotId"), take().json().keys)
    }

    // ---- 5. a routed code ----
    @Test fun aRoutedCodeGivesTheApproverTheGenuinePayloadAndTheStarterRefusesTheOtherSlotsAnswer() = runBlocking {
        val starterDevice = starter()
        val starterStore = passes
        server.enqueue(reply(200, started))
        val s = starterDevice.startLogin("PC", ps)!!
        val secret = secretOf(s.qrPayload)
        take()
        // The server copies the genuine payload and tag into a slot of its own and routes the typed code there.
        storePass()
        val tagS = starterTag(secret, ps)
        server.enqueue(seen(other, b64(ps), tagS))
        server.enqueue(reply(200, confirmBody))
        passes.set("PHONE-PASS")
        var shown: ByteArray? = null
        val typed = "WXYZ-6789 " + s.shortCode.drop(10)
        val phone = StoreDevice(wire, MemoryPassStore().apply { set("PHONE-PASS") }, MemoryLinkedDevicesStore(), clock, MemoryAccountStore().apply { set(Account("k", "m")) }, pollMs = 1)
        assertEquals("PID-9", phone.approve(typed, pa) { _, _, starterPayload -> shown = starterPayload; true })
        assertArrayEquals("the genuine starter payload", ps, shown)
        take()
        val confirm = take()
        assertEquals(other, confirm.json()["slotId"]!!.jsonPrimitive.content)
        val routedTag = confirm.json()["tag"]!!.jsonPrimitive.content
        assertEquals(approverTag(secret, other, ps, pa), routedTag)
        // The server hands that answer to the starter: its tag names the other slot.
        server.enqueue(ready("TAKEN", b64(pa), routedTag))
        server.enqueue(reply(200, "{}"))
        assertEquals("binding_failed", failure { starterDevice.waitForPass() }.code)
        assertNull(starterStore.get().takeIf { it == "TAKEN" })
        take()
        assertEquals("Bearer TAKEN", take().headers["Authorization"])
    }

    // ---- 6. nothing prints the secret ----
    @Test fun noToStringAndNoExceptionShowsTheSecret() = runBlocking {
        val device = starter()
        server.enqueue(reply(200, started))
        val s = device.startLogin("PC", ps)!!
        val secretChars = s.qrPayload.takeLast(16)
        assertEquals("LoginStart(checkNumber=42, expiresAt=2026-11-20T00:05:00.000Z)", s.toString())
        for (shown in listOf(s.toString(), Handoff.parse(s.qrPayload).toString(), Handoff.parse(s.shortCode).toString(), "${Handoff.parse(s.shortCode)}")) {
            assertFalse(shown, shown.contains(secretChars))
        }
        server.enqueue(ready("T", b64(pa), "AAAA"))
        server.enqueue(reply(200, "{}"))
        val e = failure { device.waitForPass() }
        assertFalse(e.message!!.contains(secretChars))
        assertFalse(e.stackTraceToString().contains(secretChars))
        assertFalse(e.toString().contains(secretChars))
    }
}
