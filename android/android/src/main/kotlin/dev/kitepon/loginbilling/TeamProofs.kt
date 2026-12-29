package dev.kitepon.loginbilling

import android.app.Activity
import dev.kitepon.loginbilling.core.AppleTokenSource
import dev.kitepon.loginbilling.core.AppleWeb
import dev.kitepon.loginbilling.core.TeamProof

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
 * 1.78: it opens in Chrome's Auth Tab, as AndroidLocal does (closing the page is signin_cancelled at once); only without an Auth Tab in a Custom Tab, with the return over the loopback address.
 */
fun TeamProof.Companion.apple(activity: Activity, web: AppleWeb): TeamProof = appleProof(androidAppleTokens(web, { activity }))

internal fun appleProof(source: AppleTokenSource): TeamProof.Provider = TeamProof.Provider("apple") { nonce -> source.token(nonce) }
