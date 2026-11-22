package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Collections

/** Contract 1.15: an answer of the current sign-in is applied in full; two answers of one sign-in never lose an attached contract. */
class SameSignInTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val account = MemoryAccountStore().apply { set(Account("k", "m")) }
    private val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), account = account)
    private val pro = Receipt("google", productId = "pro", purchaseToken = "T1")
    private fun attached(pass: String) = reply(200, """{"pass":"$pass","entitlements":[{"productId":"pro","kind":"subscription","store":"google"}],"receiptResults":[{"result":"attached"}]}""")

    @Test fun aPurchaseAnsweredAfterAConcurrentRenewalOfTheSameSignInIsAttachedAndRecorded() = runBlocking {
        passes.set("P1")
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                passes.set("P1-renewed") // the daily renewal of this sign-in, answered to another call meanwhile
                return attached("P2")
            }
        }
        val recorded = mutableListOf<ReceiptOutcome>()
        val r = device.attachReceipts(listOf(pro)) { _, o -> recorded += o }
        assertEquals(listOf(ReceiptOutcome.ATTACHED), r.receiptResults)
        assertEquals(listOf(ReceiptOutcome.ATTACHED), recorded)
        assertEquals("the receipt answer's pass holds the attached contract", "P2", passes.kept())
        assertEquals(listOf("pro"), device.entitlements.map { it.productId })
    }

    @Test fun aPurchaseAndAConcurrentRefreshOfTheSameSignInGoOneCallAtATimeAndBothAttach() = runBlocking {
        passes.set("P1")
        val seen = Collections.synchronizedList(mutableListOf<String>())
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                seen += request.headers["Authorization"]!!
                Thread.sleep(50) // long enough for the other call to be waiting
                return attached("P" + (seen.size + 1))
            }
        }
        val purchase = async(Dispatchers.IO) { device.attachReceipts(listOf(pro)) }
        val refresh = async(Dispatchers.IO) { device.attachReceipts(listOf(Receipt("google", productId = "unlock", purchaseToken = "T2"))) }
        assertEquals(listOf(ReceiptOutcome.ATTACHED), purchase.await().receiptResults)
        assertEquals(listOf(ReceiptOutcome.ATTACHED), refresh.await().receiptResults)
        assertEquals("the second call carries the pass the first answer gave", listOf("Bearer P1", "Bearer P2"), seen.toList())
        assertEquals("P3", passes.kept())
    }

    @Test fun aPlainRenewalIsKeptOnlyWhileThePassItWasSentWithIsCurrent() = runBlocking {
        passes.set("P1")
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                passes.set("P2") // a receipt answer of this sign-in landed first
                return reply(200, "{}", RENEWED_PASS_HEADER to "P1-renewed")
            }
        }
        device.authorizedRequest(server.url("/api/me").toString())
        assertEquals("a renewal never replaces the pass that holds a newer attached contract", "P2", passes.kept())
    }
}
