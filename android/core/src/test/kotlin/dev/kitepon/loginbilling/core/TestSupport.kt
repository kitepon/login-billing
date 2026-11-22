package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.junit.After
import org.junit.Assert.fail

fun reply(code: Int, body: String, vararg headers: Pair<String, String>): MockResponse =
    MockResponse.Builder().code(code).body(body).apply { headers.forEach { addHeader(it.first, it.second) } }.build()

fun RecordedRequest.json(): JsonObject = Json.parseToJsonElement(body!!.utf8()).jsonObject

/** Runs a call that must fail with a wire exception and hands the exception back. */
suspend fun failure(block: suspend () -> Unit): LoginBillingException {
    try { block() } catch (e: LoginBillingException) { return e }
    fail("expected LoginBillingException")
    throw AssertionError()
}

abstract class ServerTest {
    val server = MockWebServer().apply { start() }
    val wire = WireClient(server.url("/auth/v1").toString().trimEnd('/'), timeoutMs = 5_000)
    @After fun stop() { server.close() }
}

const val SLOT = "AAAAAAAAAAAAAAAAAAAAAA"

/** Contract 1.29: what the pass store holds, without the origin the part keeps beside it ("o1 <origin> <pass>"; older records have none). */
fun PassStore.kept(): String? = get()?.let { if (it.startsWith("o1 ")) it.substringAfter(' ').substringAfter(' ') else it }
