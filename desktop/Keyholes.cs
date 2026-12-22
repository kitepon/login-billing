using System.Buffers.Text;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// The add statement (contract 1.47, docs/keyholes.md): a parent's signature that lets <paramref name="Key"/> into the parent's entry with <paramref name="Role"/>.
/// All fields are public: the keys and the signature are public values.
/// </summary>
public sealed record Add(string Key, string Role, long Issued, string Signer, string S)
{
    public JsonObject ToJson() => new() { ["key"] = Key, ["role"] = Role, ["issued"] = Issued, ["signer"] = Signer, ["s"] = S };

    /// <summary>The reply's "add" of section 10; a malformed one is bad_response.</summary>
    public static Add FromJson(JsonNode? n)
    {
        try { return new Add(n!["key"]!.GetValue<string>(), n["role"]!.GetValue<string>(), n["issued"]!.GetValue<long>(), n["signer"]!.GetValue<string>(), n["s"]!.GetValue<string>()); }
        catch (Exception) { throw new LoginBillingException("bad_response"); }
    }
}

/// <summary>The texts and signatures of contract 1.47 (docs/keyholes.md). Nothing here is ever logged; the key, a signature and a nonce stay out of every message.</summary>
public static class Keyholes
{
    public const string HeaderName = "Login-Billing-Key";

    /// <summary>scheme://host[:port], lower case, no default port, no trailing slash.</summary>
    public static string Origin(Uri url) => url.Scheme.ToLowerInvariant() + "://" + url.Authority.ToLowerInvariant();

    /// <summary>The signed text of a request (type req).</summary>
    public static string RequestText(string appId, string pub, string method, string pathAndQuery, ReadOnlySpan<byte> body, string origin, long t, string nonce) =>
        string.Join('\n', "lbk1", "req", AppId(appId), pub, method.ToUpperInvariant(), pathAndQuery, Base64Url.EncodeToString(SHA256.HashData(body)), origin, t.ToString(System.Globalization.CultureInfo.InvariantCulture), nonce);

    /// <summary>The signed text of an add statement (type add).</summary>
    public static string AddText(string appId, string key, string role, long issued, string signer) =>
        string.Join('\n', "lbk1", "add", AppId(appId), key, Role(role), issued.ToString(System.Globalization.CultureInfo.InvariantCulture), signer);

    public static string HeaderValue(string pub, long t, string nonce, string s) => $"v1 k={pub} t={t} n={nonce} s={s}";

    public static string NewNonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    /// <summary>The 65-byte uncompressed point (0x04, X, Y), b64u.</summary>
    public static string PublicKey(ECDsa key)
    {
        var q = key.ExportParameters(false).Q;
        return Base64Url.EncodeToString([0x04, .. q.X!, .. q.Y!]);
    }

    // The order of P-256 and half of it (1.48 K3: one signed text has one signature form, the one with s <= n/2).
    private static readonly BigInteger N = BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    private static readonly BigInteger HalfN = N >> 1;

    private static BigInteger S(ReadOnlySpan<byte> rs) => new(rs[32..], isUnsigned: true, isBigEndian: true);

    /// <summary>1.48: the bytes of a base64url text taken only in its canonical form (encoding them again gives the same text, so no padding and no spare bits); null for anything else.</summary>
    internal static byte[]? Canonical(string text)
    {
        try
        {
            var bytes = Base64Url.DecodeFromChars(text);
            return Base64Url.EncodeToString(bytes) == text ? bytes : null;
        }
        catch (FormatException) { return null; }
    }

    /// <summary>1.48: whether <paramref name="pub"/> is a canonical 65-byte uncompressed point (0x04, X, Y).</summary>
    internal static bool IsPoint(string pub) => Canonical(pub) is { Length: 65 } p && p[0] == 4;

    /// <summary>
    /// ECDSA P-256 with SHA-256 over the UTF-8 text, as 64-byte r then s (not DER), b64u. 1.48: low s only; this is the one place a platform signature
    /// (the file's ECDsa and the CNG key alike) becomes r then s, so s above n/2 is replaced by n - s here.
    /// </summary>
    public static string Sign(ECDsa key, string text)
    {
        var sig = key.SignData(Encoding.UTF8.GetBytes(text), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var s = S(sig);
        if (s > HalfN)
        {
            var low = (N - s).ToByteArray(isUnsigned: true, isBigEndian: true);
            Array.Clear(sig, 32, 32);
            low.CopyTo(sig, 64 - low.Length);
        }
        return Base64Url.EncodeToString(sig);
    }

    /// <summary>1.48 K2: the QR's h over what the hello carries: the token alone, or token | k | r when it carries a key and a role.</summary>
    public static string HelloHash(string token, string? k, string? r) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(k is null ? token : token + "|" + k + "|" + r)));

    /// <summary>1.48 K1: the nonce of the phone's pt when its reply carries an add: lbp2 | request id | b64u(SHA-256 of the signer's 65 point bytes). A signer that is not a canonical point has none (a fault).</summary>
    public static string AddNonce(string id, string signer) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes("lbp2|" + id + "|" + Base64Url.EncodeToString(SHA256.HashData(IsPoint(signer) ? Canonical(signer)! : throw new LoginBillingException("bad_request"))))));

    /// <summary>False for a bad signature and for a key or signature that is not well formed; it never throws. 1.48: both must be canonical base64url, and s must be at most n/2.</summary>
    public static bool Verify(string pub, string text, string s)
    {
        try
        {
            var p = Canonical(pub);
            var sig = Canonical(s);
            if (p is null || sig is null || p.Length != 65 || p[0] != 4 || sig.Length != 64 || S(sig) > HalfN) return false;
            using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = p[1..33], Y = p[33..] } });
            return key.VerifyData(Encoding.UTF8.GetBytes(text), sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException or PlatformNotSupportedException) { return false; } // Windows CNG: an off-curve point
    }

    /// <summary>A parent's add statement for <paramref name="key"/> (the new device's pub) at <paramref name="issued"/> (the parent's clock, ms); <paramref name="signer"/> signs.</summary>
    public static Add SignAdd(ECDsa signer, string appId, string key, string role, long issued)
    {
        var pub = PublicKey(signer);
        return new Add(key, role, issued, pub, Sign(signer, AddText(appId, key, role, issued, pub)));
    }

    public static Add SignAdd(DeviceKeys keys, string appId, string key, string role, long issued) =>
        keys.With((signer, pub) => new Add(key, role, issued, pub, Sign(signer, AddText(appId, key, role, issued, pub)))) ?? throw new LoginBillingException("no_key");

    /// <summary>Whether the add's signature is its signer's own over the text rebuilt from its fields. Who the signer is (a parent in an entry) and the times are the server's to judge.</summary>
    public static bool VerifyAdd(string appId, Add add) =>
        add.Role is "parent" or "child" && Verify(add.Signer, AddText(appId, add.Key, add.Role, add.Issued, add.Signer), add.S);

    private static string AppId(string appId) =>
        appId.Length is 0 or > 128 || appId.Contains('\n') ? throw new LoginBillingException("bad_request") : appId;

    private static string Role(string role) => role is "parent" or "child" ? role : throw new LoginBillingException("bad_request");
}
