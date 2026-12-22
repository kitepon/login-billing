using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>What a product configures for Apple proofs (contract 1.36). <paramref name="Roots"/>: null is the shipped Apple Root CA - G3; tests pass their own.</summary>
public sealed record AppleRules(IReadOnlyList<string> BundleIds, IReadOnlyList<string> Products, bool Sandbox = false, X509Certificate2Collection? Roots = null);

/// <summary>What a product configures for Play proofs (contract 1.36). <paramref name="PublicKey"/>: the app's Base64 key of the Play Console.</summary>
public sealed record PlayRules(string PackageName, IReadOnlyList<string> Products, string PublicKey);

/// <summary>An Apple signed transaction that holds: the product, when it ends (null: no end) and the original transaction id.</summary>
public sealed record AppleTransaction(string ProductId, DateTimeOffset? Until, string Original);

/// <summary>A Play purchase that holds: the product and its purchaseToken.</summary>
public sealed record PlayPurchase(string ProductId, string Token)
{
    // The token is never printed.
    public override string ToString() => "PlayPurchase(" + ProductId + ")";
}

/// <summary>A checked identity token: the subject and the issued-at time (seconds).</summary>
public sealed record IdentityClaims(string Sub, long Iat)
{
    // The subject is never printed.
    public override string ToString() => "IdentityClaims";
}

/// <summary>
/// The local form's checks (contract 1.36, docs/local-form.md): pure, no network. Every refusal is a <see cref="LoginBillingException"/> with the doc's code;
/// no token, proof or subject goes into an error.
/// </summary>
public static class LocalProofs
{
    // Apple Root CA - G3, https://www.apple.com/certificateauthority/AppleRootCA-G3.cer (SHA-256 63343ABF...3E9179).
    internal const string AppleRootG3Pem = """
        -----BEGIN CERTIFICATE-----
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
        """;

    private const string AppleLeafOid = "1.2.840.113635.100.6.11.1";
    private const string AppleIntermediateOid = "1.2.840.113635.100.6.2.1";

    /// <summary>The nonce of an identity token (1.36): base64url(SHA-256("prefix|id")), bound to the request id only; prefix lbl2 for the wanting device's own token, lbp2 for the phone's token in a reply (pt, at).</summary>
    public static string Nonce(string prefix, string id) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(prefix + "|" + id)));

    /// <summary>Checks an Apple signed transaction (StoreKit jwsRepresentation) at <paramref name="now"/>. Codes: proof_invalid, not_this_app, product_unknown, revoked, ended, sandbox_refused.</summary>
    public static AppleTransaction VerifyAppleTransaction(string jws, AppleRules rules, DateTimeOffset now)
    {
        try { return Apple(jws, rules, now); }
        catch (Exception e) when (IsBadInput(e)) { throw new LoginBillingException("proof_invalid"); }
    }

    /// <summary>Checks a Play purchase (getOriginalJson, getSignature). Codes: proof_invalid, not_this_app, product_unknown, not_paid.</summary>
    public static PlayPurchase VerifyPlayPurchase(string data, string signature, PlayRules rules)
    {
        try { return Play(data, signature, rules); }
        catch (Exception e) when (IsBadInput(e)) { throw new LoginBillingException("proof_invalid"); }
    }

    /// <summary>
    /// Checks an identity token (RS256, the key by kid from <paramref name="jwks"/>, issuer per provider "apple" or "google", audience among
    /// <paramref name="audiences"/>, not expired, nonce = <paramref name="expectedNonce"/>). Codes: request_invalid, request_expired, other_request.
    /// </summary>
    public static IdentityClaims VerifyIdentityToken(string token, string provider, JsonNode jwks, IReadOnlyList<string> audiences, string expectedNonce, DateTimeOffset now)
    {
        try { return Identity(token, provider, jwks, audiences, expectedNonce, now); }
        catch (Exception e) when (IsBadInput(e)) { throw new LoginBillingException("request_invalid"); }
    }

    // The unverified issuer selects a verifier, which checks it after verifying the signature.
    internal static string IdentityProvider(string token)
    {
        try
        {
            return Split(token, "request_invalid").Payload["iss"]?.GetValue<string>() switch
            {
                "https://appleid.apple.com" => "apple",
                "https://accounts.google.com" or "accounts.google.com" => "google",
                _ => throw Invalid("request_invalid")
            };
        }
        catch (Exception e) when (IsBadInput(e)) { throw Invalid("request_invalid"); }
    }

    // Malformed input surfaces as one of these from base64, JSON, the node accessors and the crypto classes; 1.38: NullReferenceException is a claim or part that is missing or null.
    internal static bool IsBadInput(Exception e) => e is FormatException or JsonException or InvalidOperationException or InvalidCastException or ArgumentException or CryptographicException or NullReferenceException or PlatformNotSupportedException; // Windows CNG refuses an off-curve point with the last one

    private static AppleTransaction Apple(string jws, AppleRules rules, DateTimeOffset now)
    {
        var (head, payload, signed, sig) = Split(jws);
        if (head["alg"]?.GetValue<string>() != "ES256" || head["x5c"] is not JsonArray { Count: 3 } x5c) throw Invalid();
        var leaf = VerifyAppleChain(x5c.Select(c => Convert.FromBase64String(c!.GetValue<string>())).ToArray(), rules.Roots, DateTimeOffset.FromUnixTimeMilliseconds(payload["signedDate"]!.GetValue<long>()));
        using var key = leaf.GetECDsaPublicKey() ?? throw Invalid();
        if (!key.VerifyData(Encoding.ASCII.GetBytes(signed), sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw Invalid();

        if (!rules.BundleIds.Contains(payload["bundleId"]!.GetValue<string>())) throw new LoginBillingException("not_this_app");
        var product = payload["productId"]!.GetValue<string>();
        if (!rules.Products.Contains(product)) throw new LoginBillingException("product_unknown");
        if (payload["revocationDate"] is not null) throw new LoginBillingException("revoked");
        DateTimeOffset? until = payload["expiresDate"] is { } e ? DateTimeOffset.FromUnixTimeMilliseconds(e.GetValue<long>()) : null;
        if (until <= now) throw new LoginBillingException("ended");
        var env = payload["environment"]!.GetValue<string>();
        if (env == "Sandbox" ? !rules.Sandbox : env != "Production") throw new LoginBillingException(env == "Sandbox" ? "sandbox_refused" : "proof_invalid");
        return new AppleTransaction(product, until, payload["originalTransactionId"]!.GetValue<string>());
    }

    /// <summary>
    /// 1.38: the chain alone. <paramref name="x5c"/> (leaf, intermediate, root; DER) must build to <paramref name="roots"/> (null: the shipped Apple Root CA - G3) at <paramref name="at"/>
    /// through exactly these certificates, and carry Apple's leaf and intermediate marks. Returns the leaf; proof_invalid otherwise.
    /// </summary>
    internal static X509Certificate2 VerifyAppleChain(IReadOnlyList<byte[]> x5c, X509Certificate2Collection? roots, DateTimeOffset at)
    {
        if (x5c.Count != 3) throw Invalid();
        var certs = x5c.Select(d => X509CertificateLoader.LoadCertificate(d)).ToArray();
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(roots ?? Root());
        policy.ExtraStore.Add(certs[1]);
        policy.VerificationTime = at.UtcDateTime;
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        // Exactly the certificates the proof carries: a different intermediate or root found by the platform is a refusal.
        if (!chain.Build(certs[0]) || chain.ChainElements.Count != 3 || !certs.Select((c, i) => c.RawData.AsSpan().SequenceEqual(chain.ChainElements[i].Certificate.RawData)).All(x => x)) throw Invalid();
        if (certs[0].Extensions[AppleLeafOid] is null || certs[1].Extensions[AppleIntermediateOid] is null) throw Invalid();
        return certs[0];
    }

    private static PlayPurchase Play(string data, string signature, PlayRules rules)
    {
        var sig = Convert.FromBase64String(signature);
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(rules.PublicKey), out _);
        // SHA-1 is the algorithm Google's sample and Play Console key use; it only verifies here, nothing is signed.
        if (!rsa.VerifyData(Encoding.UTF8.GetBytes(data), sig, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)) throw Invalid();
        var p = JsonNode.Parse(data)!;
        if (p["packageName"]?.GetValue<string>() != rules.PackageName) throw new LoginBillingException("not_this_app");
        var product = p["productId"]?.GetValue<string>() ?? p["productIds"]?[0]?.GetValue<string>();
        if (product is null || !rules.Products.Contains(product)) throw new LoginBillingException("product_unknown");
        if (p["purchaseState"]?.GetValue<int>() != 0) throw new LoginBillingException("not_paid");
        return new PlayPurchase(product, p["purchaseToken"]!.GetValue<string>());
    }

    private static IdentityClaims Identity(string token, string provider, JsonNode jwks, IReadOnlyList<string> audiences, string expectedNonce, DateTimeOffset now)
    {
        var (head, claims, signed, sig) = Split(token, "request_invalid");
        var kid = head["kid"]?.GetValue<string>();
        var jwk = jwks["keys"]!.AsArray().FirstOrDefault(k => k?["kid"]?.GetValue<string>() == kid && k?["kty"]?.GetValue<string>() == "RSA");
        if (head["alg"]?.GetValue<string>() != "RS256" || kid is null || jwk is null) throw Invalid("request_invalid");
        using var rsa = RSA.Create(new RSAParameters { Modulus = Base64Url.DecodeFromChars(jwk["n"]!.GetValue<string>()), Exponent = Base64Url.DecodeFromChars(jwk["e"]!.GetValue<string>()) });
        if (!rsa.VerifyData(Encoding.ASCII.GetBytes(signed), sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) throw Invalid("request_invalid");
        var issuers = provider switch { "apple" => new[] { "https://appleid.apple.com" }, "google" => new[] { "https://accounts.google.com", "accounts.google.com" }, _ => [] };
        if (!issuers.Contains(claims["iss"]!.GetValue<string>())) throw Invalid("request_invalid");
        // aud is one string or a list; either way one of the product's client ids must be in it.
        var aud = claims["aud"] is JsonArray a ? a.Select(x => x!.GetValue<string>()) : [claims["aud"]!.GetValue<string>()];
        if (!aud.Any(audiences.Contains)) throw Invalid("request_invalid");
        var sub = claims["sub"]!.GetValue<string>();
        var iat = claims["iat"]!.GetValue<long>();
        if (sub.Length == 0) throw Invalid("request_invalid");
        if (claims["exp"]!.GetValue<long>() <= now.ToUnixTimeSeconds()) throw new LoginBillingException("request_expired");
        if (claims["nonce"]?.GetValue<string>() != expectedNonce) throw new LoginBillingException("other_request");
        return new IdentityClaims(sub, iat);
    }

    // header, payload, the signed text "header.payload" and the signature of a compact JWS/JWT; three parts, base64url.
    private static (JsonNode Head, JsonNode Payload, string Signed, byte[] Sig) Split(string compact, string code = "proof_invalid")
    {
        var parts = compact.Split('.');
        if (parts.Length != 3) throw Invalid(code);
        return (JsonNode.Parse(Base64Url.DecodeFromChars(parts[0]))!, JsonNode.Parse(Base64Url.DecodeFromChars(parts[1]))!, parts[0] + "." + parts[1], Base64Url.DecodeFromChars(parts[2]));
    }

    private static LoginBillingException Invalid(string code = "proof_invalid") => new(code);

    private static X509Certificate2Collection Root() => [X509Certificate2.CreateFromPem(AppleRootG3Pem)];
}
