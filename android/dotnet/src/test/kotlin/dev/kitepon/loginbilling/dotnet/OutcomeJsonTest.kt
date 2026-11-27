package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.Add
import dev.kitepon.loginbilling.core.LocalOutcome
import dev.kitepon.loginbilling.core.LocalPaid
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

// 1.63: what crosses to C# is { joined, add?, paid?, refused? }; a refused proof is a field, never an error.
class OutcomeJsonTest {
    private val add = Add("key", "child", 1L, "signer", "s")

    @Test fun joinedAndRefusedCrossAsFields() {
        val o: JsonObject = LocalOutcome(add, null, "not_this_app").json()
        assertTrue(o["joined"]!!.jsonPrimitive.booleanOrNull!!)
        assertEquals("not_this_app", o["refused"]!!.jsonPrimitive.content)
        assertEquals("signer", o["add"]!!.jsonObject["signer"]!!.jsonPrimitive.content)
        assertFalse("paid" in o)
    }

    @Test fun paidAndAnEmptyOutcomeCross() {
        val paid = LocalOutcome(add, LocalPaid("monthly", Instant.parse("2027-01-01T00:00:00Z"), "google"), null).json()
        assertTrue(paid["joined"]!!.jsonPrimitive.booleanOrNull!!)
        assertEquals("monthly", paid["paid"]!!.jsonObject["productId"]!!.jsonPrimitive.content)
        assertFalse("refused" in paid)
        val none = LocalOutcome(null, null, null).json()
        assertFalse(none["joined"]!!.jsonPrimitive.booleanOrNull!!)
        assertEquals(setOf("joined"), none.keys)
        assertNull(none["add"])
    }
}
