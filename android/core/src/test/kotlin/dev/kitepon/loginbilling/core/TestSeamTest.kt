package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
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
        assertEquals("PASS-DEV", passes.kept())
        assertEquals(k, account.get()!!.k)
        assertEquals(PassKind.STORE, device.passKind)
    }

    // 1.25 as amended (t7h): a fake-store token sent through the normal receipt path; the answer's pass (with the contract) is kept.
    @Test fun aTestReceiptAfterTheTestSignInKeepsThePassWithTheContract() = runBlocking {
        val passes = MemoryPassStore()
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), account = MemoryAccountStore())
        server.enqueue(reply(200, """{"nonce":"SERVER-NONCE","expiresAt":"2026-11-22T00:05:00Z"}"""))
        server.enqueue(reply(200, """{"pass":"PASS-DEV","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        device.signInForTesting("google", { "DEV-ID-TOKEN" })
        server.takeRequest(); server.takeRequest()
        server.enqueue(reply(200, """{"pass":"PASS-WITH-CONTRACT","entitlements":[{"productId":"monthly","kind":"subscription","store":"google","expiresAt":"2026-12-22T00:00:00Z"}],"credited":[],"receiptResults":[{"result":"attached"}]}"""))
        val r = device.attachReceipts(listOf(Receipt("google", productId = "monthly", purchaseToken = "DEV-TOKEN")))
        val sent = server.takeRequest()
        assertEquals("/auth/v1/receipt", sent.url.encodedPath)
        assertEquals("Bearer PASS-DEV", sent.headers["Authorization"])
        assertEquals("DEV-TOKEN", sent.json()["receipts"]!!.jsonArray[0].jsonObject["purchaseToken"]!!.jsonPrimitive.content)
        assertEquals(listOf(ReceiptOutcome.ATTACHED), r.receiptResults)
        assertEquals("PASS-WITH-CONTRACT", passes.kept())
        assertEquals(listOf("monthly"), device.entitlements.map { it.productId })
    }

    @Test fun aSignedPassStillRefusesATestReceiptBeforeAnyRequest() = runBlocking {
        val passes = MemoryPassStore().apply { set("PASS-SIGNED") }
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), account = MemoryAccountStore().apply { set(Account(k, k, "signed")) })
        assertEquals("not_store_device", failure { device.attachReceipts(listOf(Receipt("google", productId = "monthly", purchaseToken = "DEV-TOKEN"))) }.code)
        assertEquals(0, server.requestCount)
    }

    // 1.25 as amended (t8i): with stopOthers the test entry is the stop-all-others sign-in: stopOthers, the held K and the kept pass as replaces.
    @Test fun theTestEntryWithStopOthersSendsWhatTheRealStopAllOthersSends() = runBlocking {
        val passes = MemoryPassStore().apply { set("PASS-OLD") }
        val account = MemoryAccountStore().apply { set(Account(k, k)) }
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore().apply { add(LinkedDevice("pid-1", "PC", "2026-11-22T00:00:00Z")) }, account = account)
        server.enqueue(reply(200, """{"nonce":"SERVER-NONCE","expiresAt":"2026-11-22T00:05:00Z"}"""))
        server.enqueue(reply(200, """{"pass":"PASS-ONLY","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        device.signInForTesting("google", { "DEV-ID-TOKEN" }, stopOthers = true)
        server.takeRequest()
        val signin = server.takeRequest().json()
        assertEquals("true", signin["stopOthers"].toString())
        assertEquals(k, signin["heldK"]!!.jsonPrimitive.content)
        assertEquals("PASS-OLD", signin["replaces"]!!.jsonPrimitive.content)
        assertEquals("PASS-ONLY", passes.kept())
        assertEquals("the stop clears the list as the real one does", emptyList<LinkedDevice>(), device.linkedDevices())
    }

    @Test fun withoutStopOthersTheTestEntrySendsNoStop() = runBlocking {
        val device = StoreDevice(wire, MemoryPassStore(), MemoryLinkedDevicesStore(), account = MemoryAccountStore())
        server.enqueue(reply(200, """{"nonce":"SERVER-NONCE","expiresAt":"2026-11-22T00:05:00Z"}"""))
        server.enqueue(reply(200, """{"pass":"PASS-DEV","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        device.signInForTesting("google", { "DEV-ID-TOKEN" })
        server.takeRequest()
        assertEquals(null, server.takeRequest().json()["stopOthers"])
    }
}
