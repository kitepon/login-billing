package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract 1.31: a sign-out the person asks for always leaves the device signed out, and says whether the operator was told. */
class SignOutAlwaysTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, account = account)

    private fun signedIn() {
        account.set(Account("k", "m", kind = "signed", origin = wire.origin))
        passes.set("o1 ${wire.origin} PASS1")
        linked.add(LinkedDevice("p1", "PC", "t"))
    }

    private fun assertSignedOut() {
        assertNull(passes.get())
        assertNull(account.get())
        assertNull(device.purchaseMark)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun withNoConnectionTheDeviceIsSignedOutAndNotDelivered() = runBlocking {
        signedIn()
        server.close()
        assertEquals(SignOutResult.NotDelivered, device.signOut())
        assertSignedOut()
    }

    @Test fun withA500OrA429TheDeviceIsSignedOutAndNotDelivered() = runBlocking {
        for (status in listOf(500, 429)) {
            signedIn()
            server.enqueue(reply(status, """{"error":"internal"}"""))
            assertEquals(SignOutResult.NotDelivered, device.signOut())
            assertSignedOut()
        }
    }

    @Test fun okAndPassRefusedAreDelivered() = runBlocking {
        signedIn()
        server.enqueue(reply(200, """{"ok":true}"""))
        assertEquals(SignOutResult.Delivered, device.signOut())
        assertSignedOut()
        signedIn()
        server.enqueue(reply(401, """{"error":"pass_refused"}"""))
        assertEquals(SignOutResult.Delivered, device.signOut())
        assertSignedOut()
    }

    @Test fun aSignInDuringAnUndeliveredSignOutIsLeftAsItIs() = runBlocking {
        signedIn()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/signin" -> reply(200, """{"pass":"PASS-B","k":"22222222-2222-4222-8222-222222222222","purchaseMark":"m2"}""")
                else -> { runBlocking { device.signIn(idToken = "T", nonce = "N") }; reply(503, """{"error":"internal"}""") }
            }
        }
        assertEquals(SignOutResult.NotDelivered, device.signOut())
        assertEquals("PASS-B", passes.kept())
        assertEquals("22222222-2222-4222-8222-222222222222", account.get()?.k)
    }

    @Test fun aRecordThatCannotBeRemovedStillFailsAndIsNotSignedOut() = runBlocking {
        val stuck = object : PassStore by passes {
            override fun delete() = throw LoginBillingException("pass_store_unavailable")
        }
        val device = StoreDevice(wire, stuck, linked, account = account)
        signedIn()
        server.enqueue(reply(200, """{"ok":true}"""))
        assertEquals("pass_store_unavailable", failure { device.signOut() }.code)
        assertEquals("PASS1", passes.kept())
    }

    @Test fun anUnreadableRecordIsRemovedWithoutAServerCall() = runBlocking {
        passes.set("o1 broken")
        assertEquals(SignOutResult.Delivered, device.signOut())
        assertNull(passes.get())
        assertEquals(0, server.requestCount)
    }

    @Test fun aHandoffDeviceIsSignedOutOfflineToo() = runBlocking {
        val other = OtherDevice(wire, passes)
        passes.set("o1 ${wire.origin} PASS-H")
        server.enqueue(reply(500, """{"error":"internal"}"""))
        assertEquals(SignOutResult.NotDelivered, other.signOut())
        assertNull(passes.get())
    }
}
