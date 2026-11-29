using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>What a phone reads from a QR (docs/local-form.md "The exchange" step 2).</summary>
internal sealed record QrData(string Id, byte[] Key, IReadOnlyList<IPAddress> Addresses, int Port, string? Hash);

/// <summary>1.60: what a join code carries: the QR's fields (no hash), the hello's token, device key and role, and the wanting app's own app id (null: no return link).</summary>
internal sealed record CodeData(QrData Qr, string Token, string? DeviceKey, string? Role, string? WantingAppId)
{
    internal string IdentityNonce => DeviceKey is { } key && Role is { } role
        ? LocalWire.CodeIdentityNonce(Qr.Id, key, role) : LocalProofs.Nonce("lbl2", Qr.Id);
}

/// <summary>1.60: what a return link carries: the request id and the sealed reply (nonce, ciphertext, tag).</summary>
internal sealed record ReturnData(string Id, byte[] Sealed);

/// <summary>
/// The local form's byte rules (contract 1.36, docs/local-form.md): sealed frames, the QR and the private-address rule. Pure; no secret goes into an error.
/// </summary>
internal static class LocalWire
{
    internal const int MaxFrame = 16 * 1024;
    private const int NonceLen = 12, TagLen = 16;
    private const string QrPrefix = "lbq4:", CodePrefix = "lbc1:", ReturnPrefix = "lbr1:";

    /// <summary>A frame: 4-byte big-endian length, then 12-byte nonce, ciphertext, 16-byte tag (AES-128-GCM, AAD "lbl2|id|dir").</summary>
    internal static byte[] Seal(byte[] key, string id, string dir, string plain)
    {
        var text = Encoding.UTF8.GetBytes(plain);
        var length = NonceLen + text.Length + TagLen;
        if (length > MaxFrame) throw new LoginBillingException("frame_too_long");
        var frame = new byte[4 + length];
        BinaryPrimitives.WriteInt32BigEndian(frame, length);
        var nonce = frame.AsSpan(4, NonceLen);
        RandomNumberGenerator.Fill(nonce);
        using var gcm = new AesGcm(key, TagLen);
        gcm.Encrypt(nonce, text, frame.AsSpan(4 + NonceLen, text.Length), frame.AsSpan(4 + NonceLen + text.Length, TagLen), Aad(id, dir));
        return frame;
    }

    /// <summary>The body's length from the 4-byte header; over 16 KiB is refused here, before any body is read.</summary>
    private static int BodyLength(ReadOnlySpan<byte> header)
    {
        var n = BinaryPrimitives.ReadUInt32BigEndian(header);
        return n > MaxFrame ? throw new LoginBillingException("frame_too_long") : (int)n;
    }

    /// <summary>Opens a whole frame (header and body). Codes: frame_too_long, sealed_invalid.</summary>
    internal static string OpenFrame(byte[] key, string id, string dir, byte[] frame)
    {
        if (frame.Length < 4) throw new LoginBillingException("sealed_invalid");
        var n = BodyLength(frame);
        return frame.Length == 4 + n ? Open(key, id, dir, frame.AsSpan(4)) : throw new LoginBillingException("sealed_invalid");
    }

    /// <summary>Reads one frame from a stream and opens it; the body of a too long frame is never read.</summary>
    internal static async Task<string> ReadFrameAsync(Stream s, byte[] key, string id, string dir, CancellationToken ct)
    {
        var header = new byte[4];
        await s.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        var body = new byte[BodyLength(header)];
        await s.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return Open(key, id, dir, body);
    }

    internal static string Open(byte[] key, string id, string dir, ReadOnlySpan<byte> body)
    {
        if (body.Length < NonceLen + TagLen) throw new LoginBillingException("sealed_invalid");
        var text = new byte[body.Length - NonceLen - TagLen];
        try
        {
            using var gcm = new AesGcm(key, TagLen);
            gcm.Decrypt(body[..NonceLen], body[NonceLen..^TagLen], body[^TagLen..], text, Aad(id, dir));
            return Encoding.UTF8.GetString(text);
        }
        catch (CryptographicException) { throw new LoginBillingException("sealed_invalid"); }
        finally { CryptographicOperations.ZeroMemory(text); }
    }

    private static byte[] Aad(string id, string dir) => Encoding.UTF8.GetBytes("lbl2|" + id + "|" + dir);

    /// <summary>The QR text: "lbq4:" and base64url of the JSON {v, id, k, a, p, h?}.</summary>
    /// <summary>1.49 (11.12): the QR is the library's link, so the phone's own camera opens the product's app; the lbq4 text is in the fragment and never reaches a server.</summary>
    internal const string JoinPrefix = "https://login-billing.kitepon.dev/join/";
    private static readonly System.Text.RegularExpressions.Regex ConsentExp = new("^[1-9][0-9]{0,14}\\z");
    private static readonly System.Text.RegularExpressions.Regex JoinAppId = new("^[A-Za-z0-9._-]{1,128}\\z");

    internal static bool AppIdFits(string appId) => JoinAppId.IsMatch(appId);

    /// <summary>The join link when the app id fits a path segment, else the bare lbq4 text.</summary>
    internal static string JoinLink(string? appId, string lbq4) => appId is not null && JoinAppId.IsMatch(appId) ? JoinPrefix + appId + "#" + lbq4 : lbq4;

    internal static string MakeQr(string id, byte[] key, IEnumerable<IPAddress> addresses, int port, string? hash)
    {
        var o = new JsonObject { ["v"] = 1, ["id"] = id, ["k"] = Base64Url.EncodeToString(key), ["a"] = new JsonArray(addresses.Select(a => (JsonNode)a.ToString()).ToArray()), ["p"] = port };
        if (hash is not null) o["h"] = hash;
        return QrPrefix + Base64Url.EncodeToString(Encoding.UTF8.GetBytes(o.ToJsonString()));
    }

    /// <summary>What the phone checks: id and key 16 bytes, 1 to 4 canonical private addresses, a port 1..65535. Anything else is qr_invalid.</summary>
    internal static QrData ParseQr(string qr)
    {
        try
        {
            if (qr.StartsWith(JoinPrefix, StringComparison.Ordinal)) // 1.49: the join link's fragment is the lbq4 text; the bare text is still taken
            {
                var rest = qr[JoinPrefix.Length..];
                var cut = rest.IndexOf('#');
                if (cut < 0 || !JoinAppId.IsMatch(rest[..cut])) throw new FormatException();
                qr = rest[(cut + 1)..];
            }
            if (!qr.StartsWith(QrPrefix, StringComparison.Ordinal)) throw new FormatException();
            return FromJson(JsonNode.Parse(Base64Url.DecodeFromChars(qr.AsSpan(QrPrefix.Length)))!.AsObject(), true);
        }
        catch (Exception e) when (LocalProofs.IsBadInput(e) || e is NullReferenceException) { throw new LoginBillingException("qr_invalid"); }
    }

    /// <summary>The fields the lbq4 text and the 1.60 code share (v, id, k, a, p), and the QR's hash when <paramref name="withHash"/>; anything else throws a FormatException (or another bad-input exception).</summary>
    private static QrData FromJson(JsonObject o, bool withHash)
    {
        var id = o["id"]!.GetValue<string>();
        var key = Base64Url.DecodeFromChars(o["k"]!.GetValue<string>());
        var port = o["p"]!.GetValue<int>();
        var list = o["a"]!.AsArray().Select(a => a!.GetValue<string>()).ToList();
        var hash = withHash ? o["h"]?.GetValue<string>() : null;
        // The canonical text rules out short forms and zone ids; a host name never parses as an address.
        var addresses = list.Select(a => IPAddress.TryParse(a, out var ip) && ip.ToString().Equals(a, StringComparison.OrdinalIgnoreCase) && IsPrivate(ip) ? ip : throw new FormatException()).ToList();
        if (o["v"]!.GetValue<int>() != 1 || Base64Url.DecodeFromChars(id).Length != 16 || key.Length != 16 || port is < 1 or > 65535 || addresses.Count is < 1 or > 4
            || (hash is not null && Base64Url.DecodeFromChars(hash).Length != 32)) throw new FormatException();
        return new QrData(id, key, addresses, port, hash);
    }

    /// <summary>1.60: the join link of <paramref name="parentAppId"/> with the code (the QR's fields plus the hello); null when it does not fit an app id (a code needs the link).</summary>
    internal static string CodeIdentityNonce(string id, string deviceKey, string role) =>
        LocalProofs.Nonce("lbl2-code", id + "|" + deviceKey + "|" + role);

    internal static string? MakeCode(string? parentAppId, string id, byte[] key, IEnumerable<IPAddress> addresses, int port, string token, string? deviceKey, string? role, string? wantingAppId)
    {
        if (parentAppId is null || !JoinAppId.IsMatch(parentAppId)) return null;
        var o = new JsonObject { ["v"] = 1, ["id"] = id, ["k"] = Base64Url.EncodeToString(key), ["a"] = new JsonArray(addresses.Select(a => (JsonNode)a.ToString()).ToArray()), ["p"] = port, ["t"] = token };
        if (deviceKey is not null && role is not null) { o["dk"] = deviceKey; o["r"] = role; }
        if (wantingAppId is not null && JoinAppId.IsMatch(wantingAppId)) o["w"] = wantingAppId;
        return JoinPrefix + parentAppId + "#" + CodePrefix + Base64Url.EncodeToString(Encoding.UTF8.GetBytes(o.ToJsonString()));
    }

    /// <summary>The text after <paramref name="prefix"/> in a join link whose fragment starts with it; anything else is a FormatException. 1.60: no bare form.</summary>
    private static string JoinFragment(string text, string prefix)
    {
        if (!text.StartsWith(JoinPrefix, StringComparison.Ordinal)) throw new FormatException();
        var rest = text[JoinPrefix.Length..];
        var cut = rest.IndexOf('#');
        if (cut < 0 || !JoinAppId.IsMatch(rest[..cut]) || !rest[(cut + 1)..].StartsWith(prefix, StringComparison.Ordinal)) throw new FormatException();
        return rest[(cut + 1 + prefix.Length)..];
    }

    /// <summary>1.60: the phone's reading of a join code (the join link whose fragment is lbc1:): the QR's rules for id, k, a and p; t three non-empty parts; dk and r together (a canonical on-curve point, parent or child) or not at all; w an app id. Anything else is qr_invalid.</summary>
    internal static CodeData ParseCode(string text)
    {
        try
        {
            var o = JsonNode.Parse(Base64Url.DecodeFromChars(JoinFragment(text, CodePrefix)))!.AsObject();
            var qr = FromJson(o, false);
            var token = o["t"]!.GetValue<string>();
            var dk = o["dk"]?.GetValue<string>(); var role = o["r"]?.GetValue<string>(); var w = o["w"]?.GetValue<string>();
            if (!IsJwtShape(token) || (dk is null) != (role is null) || (w is not null && !JoinAppId.IsMatch(w))) throw new FormatException();
            if (dk is not null && (!Keyholes.IsPoint(dk) || role is not ("parent" or "child"))) throw new FormatException();
            if (dk is not null) RequireOnCurve(Keyholes.Canonical(dk)!);
            return new CodeData(qr, token, dk, role, w);
        }
        catch (Exception e) when (LocalProofs.IsBadInput(e) || e is NullReferenceException) { throw new LoginBillingException("qr_invalid"); }
    }

    /// <summary>1.60: the wanting device's reading of a return link (the join link whose fragment is lbr1:&lt;id&gt;.&lt;sealed&gt;): id 16 bytes, the sealed part canonical base64url of 28 bytes to 16 KiB. Anything else is qr_invalid.</summary>
    internal static ReturnData ParseReturn(string text)
    {
        try
        {
            var parts = JoinFragment(text, ReturnPrefix).Split('.');
            if (parts.Length != 2 || Keyholes.Canonical(parts[0]) is not { Length: 16 } || Keyholes.Canonical(parts[1]) is not { Length: >= NonceLen + TagLen and <= MaxFrame } sealedBody) throw new FormatException();
            return new ReturnData(parts[0], sealedBody);
        }
        catch (Exception e) when (LocalProofs.IsBadInput(e) || e is NullReferenceException) { throw new LoginBillingException("qr_invalid"); }
    }

    private static bool IsJwtShape(string token) => token.Split('.') is { Length: 3 } jwt && jwt.All(p => p.Length > 0);

    /// <summary>Throws when the 65-byte point is not on the P-256 curve.</summary>
    private static void RequireOnCurve(byte[] p)
    {
        using var onCurve = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = p[1..33], Y = p[33..] } });
    }

    /// <summary>1.57: what a browser's QR carries: its request id, its key (the 65-byte P-256 point, b64u), the identity provider, its consent (1.59: exp in ms and the 64-byte signature, b64u) and the identity token.</summary>
    internal sealed record BrowserQr(string Id, string Key, string Provider, string Exp, string S, string Token);

    /// <summary>
    /// 1.57: the browser's join link https://login-billing.kitepon.dev/join/&lt;appId&gt;#lbw1:&lt;id&gt;.&lt;key&gt;.&lt;provider&gt;.&lt;exp&gt;.&lt;s&gt;.&lt;token&gt; (no bare form): id 16 bytes and key an on-curve 65-byte point, both canonical base64url;
    /// provider google or apple; exp 1 to 15 digits with no leading zero; s canonical base64url of 64 bytes; token three non-empty parts. Anything else is qr_invalid. A desktop has no phone role and never answers it; this only tells the library's QR from a foreign one.
    /// </summary>
    internal static BrowserQr ParseBrowserQr(string qr)
    {
        try
        {
            if (!qr.StartsWith(JoinPrefix, StringComparison.Ordinal)) throw new FormatException();
            var rest = qr[JoinPrefix.Length..];
            var cut = rest.IndexOf('#');
            if (cut < 0 || !JoinAppId.IsMatch(rest[..cut]) || !rest[(cut + 1)..].StartsWith("lbw1:", StringComparison.Ordinal)) throw new FormatException();
            var parts = rest[(cut + 6)..].Split('.', 6);
            if (parts.Length != 6 || Keyholes.Canonical(parts[0]) is not { Length: 16 } || !Keyholes.IsPoint(parts[1]) || parts[2] is not ("google" or "apple")
                || !ConsentExp.IsMatch(parts[3]) || Keyholes.Canonical(parts[4]) is not { Length: 64 }
                || !IsJwtShape(parts[5])) throw new FormatException();
            RequireOnCurve(Keyholes.Canonical(parts[1])!);
            return new BrowserQr(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
        }
        catch (Exception e) when (LocalProofs.IsBadInput(e) || e is NullReferenceException) { throw new LoginBillingException("qr_invalid"); }
    }

    /// <summary>The one private-address rule: IPv4 10/8, 172.16/12, 192.168/16 and IPv6 fc00::/7; never a global, shared (100.64/10), link-local or loopback address.</summary>
    internal static bool IsPrivate(IPAddress a) => a.AddressFamily switch
    {
        AddressFamily.InterNetwork => a.GetAddressBytes() is [10, ..] or [172, >= 16 and <= 31, ..] or [192, 168, ..],
        AddressFamily.InterNetworkV6 => (a.GetAddressBytes()[0] & 0xFE) == 0xFC,
        _ => false,
    };

    /// <summary>The private addresses among <paramref name="all"/>: IPv4 first, at most 4 (the QR's limit).</summary>
    internal static IReadOnlyList<IPAddress> Private(IEnumerable<IPAddress> all) =>
        all.Where(IsPrivate).Distinct().OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToList(); // 0.22.1: every one; the request takes four and logs the count it leaves out

    /// <summary>1.51: interfaces whose names mark them virtual or bridged (containers, VMs, VPNs): their addresses go last.</summary>
    internal static readonly string[] VirtualInterfaces = ["docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "bridge", "tun", "tap", "utun"];

    /// <summary>
    /// 1.51 (0.22.2): the order the QR takes its (at most four) addresses in, by reachability, not by list order: the address the default route leaves from first,
    /// then the other interfaces, virtual and bridge interfaces last; IPv4 before IPv6 within each.
    /// </summary>
    internal static IReadOnlyList<IPAddress> ByReach(IEnumerable<(IPAddress Address, string Interface)> found, IReadOnlySet<IPAddress> route) =>
        found
            .OrderBy(f => route.Contains(f.Address) ? 0 : 1)
            .ThenBy(f => VirtualInterfaces.Any(v => f.Interface.StartsWith(v, StringComparison.Ordinal)) ? 1 : 0)
            .ThenBy(f => f.Address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .Select(f => f.Address).Distinct().ToList();

    /// <summary>The address the default route leaves from: a UDP socket "connected" to a public address (nothing is sent) and its local address read; none when it cannot be told.</summary>
    internal static IReadOnlySet<IPAddress> RouteAddresses()
    {
        var found = new HashSet<IPAddress>();
        foreach (var target in new[] { "8.8.8.8", "2001:4860:4860::8888" })
        {
            try
            {
                using var s = new Socket(IPAddress.Parse(target).AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                s.Connect(IPAddress.Parse(target), 9);
                if (s.LocalEndPoint is IPEndPoint e && !e.Address.Equals(IPAddress.Any) && !e.Address.Equals(IPAddress.IPv6Any)) found.Add(e.Address);
            }
            catch (SocketException) { } // no route of that family
        }
        return found;
    }

    /// <summary>This machine's private addresses: interfaces that are up and not loopback, by reachability (1.51); the request takes four and logs the count it leaves out.</summary>
    internal static IReadOnlyList<IPAddress> PrivateAddresses() => ByReach(NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses.Where(u => IsPrivate(u.Address)).Select(u => (u.Address, n.Name))), RouteAddresses());
}
