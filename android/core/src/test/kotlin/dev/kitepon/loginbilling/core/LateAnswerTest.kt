package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract 1.14, SEC-061: an answer is applied only while the pass its request carried is still the current pass. */
class LateAnswerTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, account = account)
    private val k = "11111111-1111-4111-8111-111111111111"

    /** The server answers [answer]; while it does, [meanwhile] runs as another sign-in or a sign-out on this phone would. */
    private fun answering(answer: MockResponse, meanwhile: () -> Unit) {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse { meanwhile(); return answer }
        }
    }

    /** While the server answers [path], the person signs in again on this phone (a real sign-in of [device], so a new sign-in starts). */
    private fun signInDuring(path: String, answer: () -> MockResponse) {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/signin" -> reply(200, """{"pass":"PASS-B","k":"22222222-2222-4222-8222-222222222222","purchaseMark":"m2"}""")
                path -> { runBlocking { device.signIn(idToken = "T", nonce = "N") }; answer() }
                else -> reply(404, "{}")
            }
        }
    }

    private fun signedInAs(pass: String) { account.set(Account(k, k)); passes.set(pass) }
    private fun otherSignIn() { passes.delete(); account.set(Account("22222222-2222-4222-8222-222222222222", "m2")); passes.set("PASS-B") }

    @Test fun aLateRenewalAfterSignOutIsNotWritten() = runBlocking {
        signedInAs("PASS-A")
        answering(reply(200, "{}", RENEWED_PASS_HEADER to "PASS-A2")) { passes.delete(); account.delete() }
        device.authorizedRequest(server.url("/api/me").toString())
        assertNull("the signed-out phone gets no pass back", passes.kept())
        assertEquals(PassKind.NONE, device.passKind)
    }

    @Test fun aLateRenewalAfterSignInIsNotWritten() = runBlocking {
        signedInAs("PASS-A")
        answering(reply(200, "{}", RENEWED_PASS_HEADER to "PASS-A2")) { otherSignIn() }
        device.authorizedRequest(server.url("/api/me").toString())
        assertEquals("PASS-B", passes.kept())
        signedInAs("PASS-A")
        answering(reply(401, """{"error":"pass_refused"}""")) { otherSignIn() }
        device.authorizedRequest(server.url("/api/me").toString())
        assertEquals("a late pass_* for the old pass does not remove the new one", "PASS-B", passes.kept())
    }

    @Test fun aLateReceiptAnswerChangesNothingAndSaysPassChanged() = runBlocking {
        signedInAs("PASS-A")
        signInDuring("/auth/v1/receipt") { reply(200, """{"pass":"PASS-A2","entitlements":[{"productId":"pro","kind":"subscription","store":"google"}],"receiptResults":[{"result":"other_account"}]}""") }
        val recorded = mutableListOf<ReceiptOutcome>()
        assertEquals("pass_changed", failure { device.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "T"))) { _, o -> recorded += o } }.code)
        assertEquals("PASS-B", passes.kept())
        assertEquals("the sign-in's entitlements, not the late answer's", emptyList<Entitlement>(), device.entitlements)
        assertEquals("the run's memory is not written (R1)", emptyList<ReceiptOutcome>(), recorded)
    }

    @Test fun aLateConfirmDoesNotRecordTheDeviceInTheNextAccountsList() = runBlocking {
        signedInAs("PASS-A")
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/handoff/approve" -> reply(200, """{"slotId":"$SLOT","deviceLabel":"PC","checkNumber":"42"}""")
                "/auth/v1/signin" -> reply(200, """{"pass":"PASS-B","k":"22222222-2222-4222-8222-222222222222","purchaseMark":"m2"}""")
                else -> { runBlocking { device.signIn(idToken = "T", nonce = "N") }; reply(200, """{"issuedPassId":"pid-1"}""") }
            }
        }
        assertEquals("pass_changed", failure { device.approve("lbq1:$SLOT") { _, _ -> true } }.code)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun aSignOutAnsweredAfterASignInLeavesTheNewSignIn() = runBlocking {
        signedInAs("PASS-A")
        signInDuring("/auth/v1/signout") { reply(200, """{"ok":true}""") }
        device.signOut()
        assertEquals("PASS-B", passes.kept())
        assertEquals("22222222-2222-4222-8222-222222222222", account.get()?.k)
    }

    @Test fun noteResponseWithoutTheSentHeaderWritesNothing() {
        signedInAs("PASS-A")
        val base = server.url("/x").toString()
        device.noteResponse(base, 200, { if (it == RENEWED_PASS_HEADER) "PASS-A2" else null })
        device.noteResponse(base, 401, { null }, "pass_refused")
        assertEquals("PASS-A", passes.kept())
        device.noteResponse(base, 200, { if (it == RENEWED_PASS_HEADER) "PASS-A2" else null }, sent = "Bearer PASS-A")
        assertEquals("PASS-A2", passes.kept())
    }

    @Test fun aSignInOverAKeptPassRemovesItFirstAndSendsItAsReplaces() = runBlocking {
        signedInAs("PASS-A")
        val order = mutableListOf<String>()
        val watched = object : AccountStore {
            override fun get() = account.get()
            override fun set(account: Account) { order += "account, pass=" + passes.kept(); this@LateAnswerTest.account.set(account) }
            override fun delete() = account.delete()
        }
        val d = StoreDevice(wire, passes, linked, account = watched)
        server.enqueue(reply(200, """{"pass":"PASS-B","k":"22222222-2222-4222-8222-222222222222","purchaseMark":"m2"}"""))
        d.signIn(idToken = "T", nonce = "N")
        assertEquals("PASS-A", server.takeRequest().json()["replaces"]!!.jsonPrimitive.content)
        assertEquals(listOf("account, pass=null"), order)
        assertEquals("PASS-B", passes.kept())
        val failing = object : AccountStore {
            override fun get() = account.get()
            override fun set(account: Account) = throw java.io.IOException("disk full")
            override fun delete() = account.delete()
        }
        server.enqueue(reply(200, """{"pass":"PASS-C","k":"$k","purchaseMark":"$k"}"""))
        try { StoreDevice(wire, passes, linked, account = failing).signIn(idToken = "T", nonce = "N2"); throw AssertionError() } catch (_: java.io.IOException) {}
        assertNull("an interrupted sign-in leaves no pass, never the kept one beside another account", passes.kept())
    }

    @Test fun nothingThatHoldsKPrintsIt() {
        val r = SignInResult(k, k, emptyList(), emptyList(), emptyList())
        for (text in listOf(r.toString(), Account(k, k).toString(), LinkedDevice("pid-secret", "PC", "t").toString())) {
            assertFalse(text, text.contains(k) || text.contains("pid-secret"))
        }
    }
}
