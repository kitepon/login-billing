package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Contract 1.16: a stop from a device that holds an account applies to that account only. */
class AccountMismatchTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, account = account)
    private val a = "11111111-1111-4111-8111-111111111111"
    private val mismatch = reply(409, """{"error":"account_mismatch"}""")

    private fun holding() { account.set(Account(a, a)); passes.set("PASS-A"); linked.add(LinkedDevice("p1", "PC", "t")) }

    @Test fun aStopAnsweredWithAnotherAccountChangesNothingOnTheDevice() = runBlocking {
        holding()
        server.enqueue(mismatch)
        assertEquals("account_mismatch", failure { device.signIn(idToken = "OTHER", nonce = "N", stopOthers = true) }.code)
        val b = server.takeRequest().json()
        assertEquals(a, b["heldK"]!!.jsonPrimitive.content)
        assertEquals("PASS-A", b["replaces"]!!.jsonPrimitive.content)
        assertEquals("PASS-A", passes.kept())
        assertEquals(Account(a, a), account.get())
        assertEquals(1, linked.list().size)
        assertEquals(PassKind.STORE, device.passKind)
    }

    @Test fun theSignInCountStaysSoACallOfTheHeldSignInStillApplies() = runBlocking {
        holding()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/signin" -> mismatch
                else -> {
                    runBlocking { failure { device.signIn(idToken = "OTHER", nonce = "N", stopOthers = true) } }
                    reply(200, """{"pass":"PASS-A2","entitlements":[],"receiptResults":[{"result":"attached"}]}""")
                }
            }
        }
        val r = device.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "T")))
        assertEquals(listOf(ReceiptOutcome.ATTACHED), r.receiptResults)
        assertEquals("PASS-A2", passes.kept())
    }

    @Test fun theHeldAccountIsSentAlsoWhenThePassIsGoneAndOnTheIdOnlyRoute() = runBlocking {
        account.set(Account(a, a)) // the pass expired or could not be read; the device still knows its account
        server.enqueue(mismatch)
        failure { device.signInWithAuthCode("CODE", stopOthers = true) }
        val b = server.takeRequest().json()
        assertEquals(a, b["heldK"]!!.jsonPrimitive.content)
        assertNull(b["replaces"])
        assertEquals(Account(a, a), account.get())
    }

    @Test fun noHeldAccountMeansNoNumberAndAPlainSignInSendsNone() = runBlocking {
        server.enqueue(reply(200, """{"pass":"PASS-B","k":"22222222-2222-4222-8222-222222222222","purchaseMark":"m2"}"""))
        device.signIn(idToken = "T", nonce = "N", stopOthers = true)
        assertNull("a new or signed-out phone: the lost-phone case", server.takeRequest().json()["heldK"])
        server.enqueue(reply(200, """{"pass":"PASS-A","k":"$a","purchaseMark":"$a"}"""))
        device.signIn(idToken = "T", nonce = "N2")
        assertNull("a plain sign-in stays an account switch", server.takeRequest().json()["heldK"])
        assertEquals(a, account.get()?.k)
    }
}
