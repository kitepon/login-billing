package dev.kitepon.loginbilling

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.Scope
import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Google id-only sign-in (switch, off by default): AuthorizationClient with scope "openid" only and offline access for the
 * dedicated web client, so the server gets a code whose id token should carry the subject without e-mail or name.
 * Previously granted scopes are opted out. Whether Google honours this is checked with real tokens in the first product.
 */
object GoogleAuthCode {
    sealed interface Step {
        /** Already granted: send this code with [AndroidLoginBilling.signInIdOnly]. */
        class Code(val serverAuthCode: String) : Step
        /** Google must show its sheet: launch it (e.g. ActivityResultContracts.StartIntentSenderForResult), then call [codeFrom]. */
        class Resolution(val pendingIntent: PendingIntent) : Step
    }

    fun request(webClientId: String): AuthorizationRequest = AuthorizationRequest.builder()
        .setRequestedScopes(listOf(Scope("openid")))
        .requestOfflineAccess(webClientId)
        .setOptOutIncludingGrantedScopes(true)
        .build()

    suspend fun authorize(activity: Activity, webClientId: String): Step = suspendCancellableCoroutine { cont ->
        Identity.getAuthorizationClient(activity).authorize(request(webClientId))
            .addOnSuccessListener { r -> cont.resume(stepOf(r)) }
            .addOnFailureListener { cont.resumeWithException(LoginBillingException("signin_failed")) }
    }

    /** The result Intent of the launched sheet. */
    fun codeFrom(activity: Activity, data: Intent?): String = try {
        Identity.getAuthorizationClient(activity).getAuthorizationResultFromIntent(data).serverAuthCode ?: throw LoginBillingException("signin_failed")
    } catch (_: ApiException) {
        throw LoginBillingException("signin_cancelled")
    }

    private fun stepOf(r: AuthorizationResult): Step {
        val pending = r.pendingIntent
        if (r.hasResolution() && pending != null) return Step.Resolution(pending)
        return Step.Code(r.serverAuthCode ?: throw LoginBillingException("signin_failed"))
    }
}
