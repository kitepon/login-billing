package dev.kitepon.loginbilling

import android.app.Activity
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import dev.kitepon.loginbilling.core.AppleWeb
import dev.kitepon.loginbilling.core.TeamProof
import dev.kitepon.loginbilling.core.appleWebTokens

/**
 * 0.27.2 (12.3): ready proofs for the team calls, so a product never writes a sign-in whose nonce differs from what the server checks. Each gives the nonce it is asked for to the provider exactly as it is
 * (the token's nonce claim is then that same text, which the server's check compares), with no scope beyond openid (Google) or none (Apple).
 *
 * Google through Credential Manager: [serverClientId] is the product's WEB client id (the Google token's audience); it goes into the server's `audiences.google`.
 */
fun TeamProof.Companion.google(activity: Activity, serverClientId: String): TeamProof =
    TeamProof.Provider("google") { nonce -> GoogleSignIn.idToken(activity, serverClientId, nonce) }

/**
 * Apple through its web sign-in (contract 1.46): [web] is the product's Services ID and the https return address registered on it (the library's return page); the Services ID goes into the server's `audiences.apple`.
 * The browser opens in a Custom Tab; the return reaches this device over its loopback address.
 */
fun TeamProof.Companion.apple(activity: Activity, web: AppleWeb): TeamProof {
    val source = appleWebTokens(web, openBrowser = { url -> CustomTabsIntent.Builder().build().launchUrl(activity, Uri.parse(url)) })
    return TeamProof.Provider("apple") { nonce -> source.token(nonce) }
}
