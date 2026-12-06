package dev.kitepon.loginbilling

import android.app.Activity
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.android.libraries.identity.googleid.GoogleIdTokenParsingException
import dev.kitepon.loginbilling.core.LoginBillingException

object GoogleSignIn {
    /**
     * Asks Credential Manager for a Google id token and returns that string only.
     * The credential object also holds e-mail and name; it is never kept or passed on.
     * Failures carry a code only: signin_cancelled or signin_failed.
     * [silent] (1.36, the phone's token in a reply): only an account this app already used, picked at once when there is one.
     */
    suspend fun idToken(activity: Activity, serverClientId: String, nonce: String, silent: Boolean = false): String {
        val option = googleIdOption(serverClientId, nonce, silent)
        val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
        val credential = try {
            CredentialManager.create(activity).getCredential(activity, request).credential
        } catch (_: GetCredentialCancellationException) {
            throw LoginBillingException("signin_cancelled")
        } catch (e: GetCredentialException) {
            throw LoginBillingException("signin_failed", 0, providerReason(e))
        }
        if (credential !is CustomCredential || credential.type != GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) throw LoginBillingException("signin_failed")
        try {
            return GoogleIdTokenCredential.createFrom(credential.data).idToken
        } catch (_: GoogleIdTokenParsingException) {
            throw LoginBillingException("signin_failed")
        }
    }
}

/**
 * 1.36 / 1.48 K1: the phone's token for a reply. Tries the silent sign-in; any failure but signin_cancelled (Credential Manager on Android 16 can refuse the silent form)
 * falls back to the interactive chooser, as Apple's identity sheet is. A cancelled silent sign-in is not asked again. [fetch] is `GoogleSignIn.idToken` with the silent flag.
 */
internal suspend fun replyToken(fetch: suspend (silent: Boolean) -> String): String =
    try { fetch(true) } catch (e: LoginBillingException) { if (e.code == "signin_cancelled") throw e else fetch(false) }

/** The nonce goes to Google exactly as given (the token's nonce claim is then that same text); no scope is asked beyond openid, which Credential Manager's id token carries. */
internal fun googleIdOption(serverClientId: String, nonce: String, silent: Boolean): GetGoogleIdOption =
    GetGoogleIdOption.Builder()
        .setServerClientId(serverClientId)
        .setNonce(nonce)
        .setFilterByAuthorizedAccounts(silent)
        .setAutoSelectEnabled(silent)
        .build()

/**
 * The provider's numeric reason behind a Credential Manager failure: the status of a Play services ApiException in the cause chain, or the
 * bracketed number Google puts at the start of the message ("[28444] ..."). A number only: no text of the message is kept.
 */
internal fun providerReason(e: Throwable): Int? {
    var c: Throwable? = e
    while (c != null) {
        if (c is com.google.android.gms.common.api.ApiException) return c.statusCode
        c = c.cause
    }
    return Regex("\\[(\\d{1,9})]").find(e.message ?: return null)?.groupValues?.get(1)?.toIntOrNull()
}
