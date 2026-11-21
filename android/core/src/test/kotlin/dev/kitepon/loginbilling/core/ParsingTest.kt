package dev.kitepon.loginbilling.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParsingTest {
    private val slot = "AbC-_9xyzAbC-_9xyzAbC-"

    @Test fun receiptWordsIncludingEndedAndAnUnknownOneThatReadsAsNotYetConfirmed() {
        assertEquals(ReceiptOutcome.ENDED, ReceiptOutcome.fromWire("ended"))
        assertEquals(ReceiptOutcome.OTHER_ACCOUNT, ReceiptOutcome.fromWire("other_account"))
        assertEquals(ReceiptOutcome.STORE_UNREACHABLE, ReceiptOutcome.fromWire("some_later_word"))
    }

    @Test fun qrPayload() = assertEquals(SlotId(slot), Handoff.parse("lbq1:$slot"))

    @Test fun qrPayloadInsideAProductLink() = assertEquals(SlotId(slot), Handoff.parse("https://app.example/login?c=lbq1:$slot"))

    @Test fun shortCodeIsUppercasedAndStripped() {
        assertEquals("ABCD2345", Handoff.normalizeShortCode(" abcd-2345 "))
        assertEquals(ShortCode("ABCD2345"), Handoff.parse("abcd 2345"))
        assertEquals(ShortCode("ABCD2345"), Handoff.parse("ABCD-2345"))
    }

    @Test fun lookAlikesAreReadAsCrockfordDoes() {
        assertEquals(ShortCode("11100000"), Handoff.parse("iL1o-0O00"))
        assertEquals(ShortCode("1A0B1C0D"), Handoff.parse("LaOb-iCoD"))
    }

    @Test fun onlyOurQrCodesAreQr() {
        assertTrue(Handoff.isQr("lbq1:$slot"))
        assertTrue(Handoff.isQr("https://app.example/login?c=lbq1:$slot"))
        for (other in listOf(null, "", "https://example.com", "WIFI:S:x;;", "lbq2:$slot", "lbq1:short")) assertFalse(other.toString(), Handoff.isQr(other))
    }

    @Test fun everythingElseIsBadRequest() {
        for (input in listOf("", "ABCD-234U", "UUUUUUUU", "lbq1:short", "lbq1:" + slot + "X", "ABCD-234", "ABCD-23456", "ABCD-23!5", "lbq2:$slot")) {
            try {
                Handoff.parse(input)
                throw AssertionError("accepted: $input")
            } catch (e: LoginBillingException) {
                assertEquals("bad_request", e.code)
            }
        }
    }
}
