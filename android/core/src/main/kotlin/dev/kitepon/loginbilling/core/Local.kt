package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Date

/*
 * The local form's store and identity checks (contract 1.36 section 10; docs/local-form.md): pure functions, no network.
 * A token, a proof and a subject never reach a message, toString or log.
 */

/** What a checked store proof answers: Apple fills until and original, Google fills token. The token stays out of toString. */
class StoreProof(val productId: String, val until: Instant? = null, val original: String? = null, val token: String? = null) {
    override fun toString() = "StoreProof($productId)"
}

/** [roots] are PEM trust anchors; tests pass the vector's test root, nothing else should change them. */
class AppleRules(val bundleIds: List<String>, val products: List<String>, val sandbox: Boolean = false, val roots: List<String> = listOf(APPLE_ROOT_CA_G3_PEM))

/** [publicKey] is the Base64 X.509 key of Play Console. */
class PlayRules(val packageName: String, val products: List<String>, val publicKey: String)

/** One RSA key of a provider's published keys. */
class Jwk(val kid: String, val n: String, val e: String)

class IdentityClaims(val sub: String, val iat: Instant) {
    override fun toString() = "IdentityClaims"
}

/** Apple Root CA - G3 (SHA-256 63343ABF...3E9179); the transaction chain must end in it. */
const val APPLE_ROOT_CA_G3_PEM = """-----BEGIN CERTIFICATE-----
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u
IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN
MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS
b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49
AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf
TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517
IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA
MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4
at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM
6BgD56KyKA==
-----END CERTIFICATE-----
"""

private const val APPLE_LEAF_OID = "1.2.840.113635.100.6.11.1"
private const val APPLE_INTERMEDIATE_OID = "1.2.840.113635.100.6.2.1"
private val localJson = Json { ignoreUnknownKeys = true }

/** Any parse or crypto failure while reading a proof is the proof's, never a crash. */
private inline fun <T> orInvalid(code: String, body: () -> T): T =
    try { body() } catch (e: LoginBillingException) { throw e } catch (_: Exception) { throw LoginBillingException(code) }

private fun JsonObject.str(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
private fun JsonObject.num(key: String) = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

/** base64url(SHA-256 of "prefix|id"): the nonce of the wanting device's own token (lbl2) or of the phone's token in a reply (lbp2); 1.36. */
fun localNonce(prefix: String, id: String): String =
    Binding.b64u(MessageDigest.getInstance("SHA-256").digest("$prefix|$id".toByteArray(Charsets.UTF_8)))

/** The `keys` of a provider's JWKS document (RSA ones only; anything else is skipped). */
fun parseJwks(text: String): List<Jwk> = orInvalid("request_invalid") {
    localJson.parseToJsonElement(text).jsonObject["keys"]!!.jsonArray.mapNotNull { k ->
        val o = k.jsonObject
        if (o.str("kty") == "RSA") Jwk(o.str("kid") ?: return@mapNotNull null, o.str("n")!!, o.str("e")!!) else null
    }
}

// Raw r||s (JWS) to the DER SEQUENCE Java's SHA256withECDSA takes; P1363 algorithm names are missing on Android.
private fun derOfRawEc(raw: ByteArray): ByteArray {
    if (raw.size != 64) throw LoginBillingException("proof_invalid")
    fun int(b: ByteArray): ByteArray = BigInteger(1, b).toByteArray().let { byteArrayOf(2, it.size.toByte()) + it }
    val body = int(raw.copyOfRange(0, 32)) + int(raw.copyOfRange(32, 64))
    return byteArrayOf(0x30, body.size.toByte()) + body // at most 70 bytes: one length byte
}

private fun b64uBytes(s: String) = Base64.getUrlDecoder().decode(s)

/**
 * Apple's signed transaction (StoreKit jwsRepresentation): ES256 under the leaf of an x5c chain leaf, intermediate, root that
 * ends in a configured root, checked at the transaction's signedDate (no revocation check: a certificate Apple revokes later is not noticed).
 */
fun verifyAppleTransaction(jws: String, rules: AppleRules, now: Instant): StoreProof {
    val payload = orInvalid("proof_invalid") {
        val parts = jws.split('.')
        if (parts.size != 3) throw LoginBillingException("proof_invalid")
        val header = localJson.parseToJsonElement(String(b64uBytes(parts[0]), Charsets.UTF_8)).jsonObject
        if (header.str("alg") != "ES256") throw LoginBillingException("proof_invalid")
        val chain = header["x5c"]!!.jsonArray.map { Base64.getDecoder().decode(it.jsonPrimitive.content) }
        if (chain.size != 3) throw LoginBillingException("proof_invalid")
        val body = localJson.parseToJsonElement(String(b64uBytes(parts[1]), Charsets.UTF_8)).jsonObject
        val certs = verifyAppleChain(chain, rules.roots, Instant.ofEpochMilli(body.num("signedDate") ?: throw LoginBillingException("proof_invalid")))
        val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(certs[0].publicKey); update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)) }
        if (!verifier.verify(derOfRawEc(b64uBytes(parts[2])))) throw LoginBillingException("proof_invalid")
        body
    }
    if (payload.str("bundleId") !in rules.bundleIds) throw LoginBillingException("not_this_app")
    val productId = payload.str("productId")
    if (productId == null || productId !in rules.products) throw LoginBillingException("product_unknown")
    if (payload["revocationDate"].let { it != null && it !is JsonNull }) throw LoginBillingException("revoked")
    val until = payload.num("expiresDate")?.let { Instant.ofEpochMilli(it) }
    if (until != null && !until.isAfter(now)) throw LoginBillingException("ended")
    when (payload.str("environment")) {
        "Production" -> {}
        "Sandbox" -> if (!rules.sandbox) throw LoginBillingException("sandbox_refused")
        else -> throw LoginBillingException("proof_invalid")
    }
    return StoreProof(productId, until, payload.str("originalTransactionId") ?: throw LoginBillingException("proof_invalid"))
}

/**
 * The x5c chain (leaf, intermediate, root; DER) at [at]: its root is one of [roots] (by default the shipped Apple Root CA - G3), the path checks
 * under that anchor with no revocation call, and the leaf and intermediate carry Apple's OIDs. Answers the parsed certificates; else proof_invalid.
 */
internal fun verifyAppleChain(chain: List<ByteArray>, roots: List<String> = listOf(APPLE_ROOT_CA_G3_PEM), at: Instant): List<X509Certificate> {
    if (chain.size != 3) throw LoginBillingException("proof_invalid")
    return orInvalid("proof_invalid") {
        val factory = CertificateFactory.getInstance("X.509")
        val certs = chain.map { factory.generateCertificate(it.inputStream()) as X509Certificate }
        // 1.38: the chain's own root must be a configured one, and it alone anchors the path: no other configured root vouches for it.
        val anchors = roots.map { factory.generateCertificate(it.byteInputStream()) as X509Certificate }.filter { it.encoded.contentEquals(chain[2]) }
        if (anchors.isEmpty()) throw LoginBillingException("proof_invalid")
        if (certs[0].getExtensionValue(APPLE_LEAF_OID) == null || certs[1].getExtensionValue(APPLE_INTERMEDIATE_OID) == null) throw LoginBillingException("proof_invalid")
        val params = PKIXParameters(anchors.map { TrustAnchor(it, null) }.toSet()).apply { isRevocationEnabled = false; date = Date.from(at) }
        CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(certs.take(2)), params)
        certs
    }
}

/** Play's `Purchase.getOriginalJson()` and `getSignature()`: SHA1withRSA over the JSON's UTF-8 bytes under the app's key. */
fun verifyPlayPurchase(data: String, signature: String, rules: PlayRules): StoreProof {
    val purchase = orInvalid("proof_invalid") {
        val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(rules.publicKey)))
        val verifier = Signature.getInstance("SHA1withRSA").apply { initVerify(key); update(data.toByteArray(Charsets.UTF_8)) }
        if (!verifier.verify(Base64.getDecoder().decode(signature))) throw LoginBillingException("proof_invalid")
        localJson.parseToJsonElement(data).jsonObject
    }
    if (purchase.str("packageName") != rules.packageName) throw LoginBillingException("not_this_app")
    val productId = purchase.str("productId") ?: (purchase["productIds"] as? JsonArray)?.firstOrNull()?.let { (it as? JsonPrimitive)?.contentOrNull }
    if (productId == null || productId !in rules.products) throw LoginBillingException("product_unknown")
    if ((purchase["purchaseState"] as? JsonPrimitive)?.intOrNull != 0) throw LoginBillingException("not_paid")
    return StoreProof(productId, token = purchase.str("purchaseToken") ?: throw LoginBillingException("proof_invalid"))
}

/**
 * An identity token (the hello's `t` on the phone; a reply's `pt` or `at` on the wanting device): RS256 only, key by kid, issuer per provider,
 * audience among [audiences], not expired, nonce = [expectedNonce]. The subject is compared by the caller (other_account).
 */
fun verifyIdentityToken(token: String, provider: String, jwks: List<Jwk>, audiences: List<String>, expectedNonce: String, now: Instant): IdentityClaims {
    val claims = orInvalid("request_invalid") {
        val parts = token.split('.')
        if (parts.size != 3) throw LoginBillingException("request_invalid")
        val header = localJson.parseToJsonElement(String(b64uBytes(parts[0]), Charsets.UTF_8)).jsonObject
        if (header.str("alg") != "RS256") throw LoginBillingException("request_invalid")
        val jwk = jwks.firstOrNull { it.kid == header.str("kid") } ?: throw LoginBillingException("request_invalid")
        val key = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, b64uBytes(jwk.n)), BigInteger(1, b64uBytes(jwk.e))))
        val verifier = Signature.getInstance("SHA256withRSA").apply { initVerify(key); update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)) }
        if (!verifier.verify(b64uBytes(parts[2]))) throw LoginBillingException("request_invalid")
        localJson.parseToJsonElement(String(b64uBytes(parts[1]), Charsets.UTF_8)).jsonObject
    }
    val issuers = when (provider) {
        "apple" -> listOf("https://appleid.apple.com")
        "google" -> listOf("https://accounts.google.com", "accounts.google.com")
        else -> emptyList()
    }
    if (claims.str("iss") !in issuers) throw LoginBillingException("request_invalid")
    val aud = claims["aud"].let { if (it is JsonArray) it.mapNotNull { a -> (a as? JsonPrimitive)?.contentOrNull } else listOfNotNull((it as? JsonPrimitive)?.contentOrNull) }
    if (aud.none { it in audiences }) throw LoginBillingException("request_invalid")
    val sub = claims.str("sub")
    val iat = claims.num("iat")
    val exp = claims.num("exp")
    if (sub.isNullOrEmpty() || iat == null || exp == null) throw LoginBillingException("request_invalid") // 1.48: an empty subject is no account
    if (now.epochSecond >= exp) throw LoginBillingException("request_expired")
    val nonce = claims.str("nonce")
    if (nonce == null || !MessageDigest.isEqual(nonce.toByteArray(Charsets.UTF_8), expectedNonce.toByteArray(Charsets.UTF_8))) throw LoginBillingException("other_request")
    return IdentityClaims(sub, Instant.ofEpochSecond(iat))
}
