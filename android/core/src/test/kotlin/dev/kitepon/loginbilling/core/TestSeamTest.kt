package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test

/** Contract 1.25 in the JVM core: the test sign-in seam asks the server's nonce, takes the given token for it, then signs in normally. */
class TestSeamTest : ServerTest() {
    private val k = "11111111-1111-4111-8111-111111111111"

    @Test fun theTestEntrySignsInWithTheGivenTokenToAStorePass() = runBlocking {
        val passes = MemoryPassStore()
        val account = MemoryAccountStore()
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), account = account)
        server.enqueue(reply(200, """{"nonce":"SERVER-NONCE","expiresAt":"2026-11-22T00:05:00Z"}"""))
        server.enqueue(reply(200, """{"pass":"PASS-DEV","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        val asked = mutableListOf<String>()
        device.signInForTesting("google", { nonce -> asked += nonce; "DEV-ID-TOKEN" }, deviceLabel = "Emulator")
        assertEquals(listOf("SERVER-NONCE"), asked)
        assertEquals("/auth/v1/signin/nonce", server.takeRequest().url.encodedPath)
        val signin = server.takeRequest().json()
        assertEquals("DEV-ID-TOKEN", signin["idToken"]!!.jsonPrimitive.content)
        assertEquals("SERVER-NONCE", signin["nonce"]!!.jsonPrimitive.content)
        assertEquals("google", signin["provider"]!!.jsonPrimitive.content)
        assertEquals("PASS-DEV", passes.get())
        assertEquals(k, account.get()!!.k)
        assertEquals(PassKind.STORE, device.passKind)
    }
}
