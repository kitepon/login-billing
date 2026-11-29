package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.KEYHOLE_HEADER
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.WireClient
import dev.kitepon.loginbilling.core.WireTransport
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** The signed request from the JVM keyhole client, to be sent by the .NET HTTPS session. */
interface HttpsTransport {
    fun send(url: String, method: String, body: ByteArray?, keyHeader: String, reply: HttpsReply)
}

interface HttpsReply {
    fun complete(status: Int, body: String)
    fun fail(code: String, status: Int)
}

internal fun HttpsTransport.asWire() = WireTransport { url, method, body, headers ->
    val key = headers[KEYHOLE_HEADER] ?: throw LoginBillingException("bad_request")
    suspendCancellableCoroutine { continuation ->
        send(url, method, body, key, object : HttpsReply {
            override fun complete(status: Int, body: String) = continuation.resume(WireClient.HttpResult(status, body))
            override fun fail(code: String, status: Int) = continuation.resumeWithException(LoginBillingException(code, status))
        })
    }
}
