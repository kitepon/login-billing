package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.WireClient
import org.junit.Assert.assertEquals
import org.junit.Test

/** The C# constructors read a core exception here: the same code and status; any other failure is "internal" with no text. */
class DotnetErrorsTest {
    @Test fun aCoreExceptionKeepsItsCodeAndStatus() {
        assertEquals("bad_request", DotnetErrors.code(LoginBillingException("bad_request")))
        assertEquals(403, DotnetErrors.status(LoginBillingException("origin_refused", 403)))
    }

    @Test fun anyOtherFailureIsInternalAndCarriesNoText() {
        val e = IllegalStateException("secret@example.com")
        assertEquals("internal", DotnetErrors.code(e))
        assertEquals(0, DotnetErrors.status(e))
    }

    // The constructor error the Keyholes constructor hits: a public http base with a session transport.
    @Test fun aPublicHttpBaseWithATransportIsBadRequestOnTheWire() {
        val e = runCatching { WireClient("http://app.example/api", object : HttpsTransport { override fun send(url: String, method: String, body: ByteArray?, keyHeader: String, reply: HttpsReply) {} }.asWire()) }.exceptionOrNull()!!
        assertEquals("bad_request", DotnetErrors.code(e))
    }
}
