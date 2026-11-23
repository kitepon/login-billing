package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SignOutForgetsTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), account = account)
    private val k = "11111111-1111-4111-8111-111111111111"
    private val signInAnswer = """{"pass":"PASS-NEW","k":"$k","purchaseMark":"m"}"""

    // ---- 1.15 (h13): the purchase memory is forgotten only when the sign-out applied ----
    @Test fun theCallerForgetsItsMemoryOnlyWhenTheSignOutApplied() = runBlocking {
        account.set(Account(k, k))
        passes.set("o1 ${wire.origin} PASS-A")
        server.enqueue(reply(200, """{"ok":true}"""))
        var forgot = 0
        device.signOut { forgot++ }
        assertEquals(1, forgot)
        assertNull(passes.get())

        account.set(Account(k, k))
        passes.set("o1 ${wire.origin} PASS-A")
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/signin" -> reply(200, signInAnswer)
                else -> { runBlocking { device.signIn(idToken = "T", nonce = "N") }; reply(200, """{"ok":true}""") }
            }
        }
        device.signOut { forgot++ }
        assertEquals("the sign-in that arrived meanwhile keeps its memory", 1, forgot)
        assertEquals("PASS-NEW", passes.kept())
    }
}
