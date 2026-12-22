using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>Whether the server was told of a sign-out; the device is signed out either way. Delivered: the server removed the keyhole or no longer had it, or no key was kept. NotDelivered: no connection, a timeout or any other answer.</summary>
public enum SignOutResult { Delivered, NotDelivered }

/// <summary>What the server answers to keys/me and keys/accept: the entry and the role of this device's keyhole.</summary>
public sealed record KeyholeEntry(string Entry, string Role);


/// <summary>
/// The client of contract 1.47 (docs/keyholes.md): every call is a signed request under the product's prefix, and <see cref="Header"/> signs the
/// product's own requests. Redirects are never followed; the key, a signature and a nonce are never logged.
/// </summary>
public sealed class KeyholeClient
{
    private readonly string appId;
    private readonly DeviceKeys keys;
    private readonly Wire wire;
    private readonly string baseUrl;
    private readonly string origin;
    private long offsetMs;

    /// <param name="origin">The product's base address (https, or http on loopback and private-LAN hosts, 1.76): the origin is signed, the path before keys/... is the product's prefix.</param>
    public KeyholeClient(Uri origin, string appId, DeviceKeys keys, HttpMessageHandler? transport = null)
    {
        if (appId.Length is 0 or > 128 || appId.Contains('\n')) throw new LoginBillingException("bad_request");
        this.appId = appId;
        this.keys = keys;
        baseUrl = origin.AbsoluteUri.TrimEnd('/');
        wire = new Wire(baseUrl, transport);
        this.origin = Keyholes.Origin(origin);
    }

    /// <summary>
    /// The value of Login-Billing-Key for the product's own HTTP stack. Null for a url of another origin (nothing is ever signed for it) and
    /// when this device has no key.
    /// </summary>
    public string? Header(string method, Uri url, ReadOnlySpan<byte> body) => Header(method, url, body, null, null);

    private string? Header(string method, Uri url, ReadOnlySpan<byte> body, string? expectedKey, string? account)
    {
        if (!url.IsAbsoluteUri || !wire.IsBase(url)) return null;
        var path = url.PathAndQuery;
        var t = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + Interlocked.Read(ref offsetMs);
        var nonce = Keyholes.NewNonce();
        var hash = body.ToArray(); // the signer runs under the key's lock and cannot capture a span
        return keys.With((signer, pub) =>
            expectedKey is not null && expectedKey != pub ? null
                : Keyholes.HeaderValue(pub, t, nonce, Keyholes.Sign(signer, Keyholes.RequestText(appId, pub, method, path, hash, origin, t, nonce))), account);
    }

    /// <summary>1.48 11.10: when the product's own call (signed with <see cref="Header"/>) is refused with 401 time_off, give the answer's "now" (the server's ms, from the JSON body { "error": "time_off", "now": ... }); every later header is signed with that clock. Then sign the call again with a new header, once.</summary>
    public void UseServerTime(long nowMs) => Interlocked.Exchange(ref offsetMs, nowMs - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    /// <summary>The entry and current server-side role of this device's registered key.</summary>
    public async Task<KeyholeEntry> MeAsync(CancellationToken ct = default) =>
        Entry(await Call("me", [], ct).ConfigureAwait(false));

    /// <summary>keys/accept: the add that a parent signed for this device's key (the reply's "add" of section 10).</summary>
    public async Task<KeyholeEntry> SendAddAsync(Add add, CancellationToken ct = default) =>
        Entry(await Call("accept", new JsonObject { ["add"] = add.ToJson() }, ct).ConfigureAwait(false));

    /// <summary>keys/others: removes every other keyhole of this device's entry (a parent only); how many were removed.</summary>
    public async Task<int> SignOutOthersAsync(CancellationToken ct = default)
    {
        var answer = await Call("others", [], ct).ConfigureAwait(false);
        return answer["removed"]?.GetValue<int>() ?? throw new LoginBillingException("bad_response");
    }

    /// <summary>
    /// keys/leave, then the key is deleted whatever the answer (also when the server cannot be reached or the call is cancelled). Delivered: the
    /// server removed the keyhole or no longer had it (not_signed_in); NotDelivered otherwise. Only a key that cannot be deleted throws.
    /// Inside an account switch (<see cref="DeviceKeys.ForAccountAsync"/>) the request is signed, the key deleted and the request sent once in the
    /// background (10 s at most, no time_off retry): Delivered is then answered before the server has.
    /// </summary>
    public async Task<SignOutResult> LeaveAsync(CancellationToken ct = default)
    {
        var result = SignOutResult.NotDelivered;
        var url = new Uri(baseUrl + "/keys/leave");
        string? later = null;
        try
        {
            if (keys.Pub is not null && DeviceKeys.InSwitch.Value)
            {
                try
                {
                    later = Header("POST", url, "{}"u8); // signed now, while the old key is there
                    if (later is not null) result = SignOutResult.Delivered;
                }
                catch (LoginBillingException) { }
            }
            else if (keys.Pub is not null)
            {
                try { await Call("leave", [], ct).ConfigureAwait(false); result = SignOutResult.Delivered; }
                catch (LoginBillingException e) { if (e.Code == "not_signed_in") result = SignOutResult.Delivered; }
            }
        }
        finally { keys.DeleteKey(); }
        if (later is not null) SendLater(url, later);
        return result;
    }

    private void SendLater(Uri url, string header) => _ = Task.Run(async () =>
    {
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await wire.Send(url.AbsoluteUri, HttpMethod.Post, "{}", "application/json", limit.Token, header).ConfigureAwait(false);
        }
        catch (Exception) { } // the keyhole stays until a parent signs this device out
    });

    private static KeyholeEntry Entry(JsonNode answer) =>
        answer["entry"]?.GetValue<string>() is { } e && answer["role"]?.GetValue<string>() is { } r ? new KeyholeEntry(e, r) : throw new LoginBillingException("bad_response");

    // One signed POST; on time_off the offset is set from the server's now and the call goes once more with a new nonce and time.
    private async Task<JsonNode> Call(string route, JsonObject body, CancellationToken ct)
    {
        var json = body.ToJsonString();
        var bytes = Encoding.UTF8.GetBytes(json);
        var url = new Uri(baseUrl + "/keys/" + route);
        for (var attempt = 0; ; attempt++)
        {
            var header = Header("POST", url, bytes) ?? throw new LoginBillingException("not_signed_in");
            var sentAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var (status, text) = await wire.Send(url.AbsoluteUri, HttpMethod.Post, json, "application/json", ct, header).ConfigureAwait(false);
            if (status is >= 200 and < 300)
            {
                try { return JsonNode.Parse(text) ?? throw new LoginBillingException("bad_response", status); }
                catch (System.Text.Json.JsonException) { throw new LoginBillingException("bad_response", status); }
            }
            var code = Wire.ErrorCode(text) ?? "internal";
            if (code == "time_off" && attempt == 0 && Now(text) is { } now)
            {
                Interlocked.Exchange(ref offsetMs, now - sentAt);
                continue;
            }
            throw new LoginBillingException(code, status);
        }
    }

    private static long? Now(string body)
    {
        try { return JsonNode.Parse(body)?["now"]?.GetValue<long>(); }
        catch (Exception) { return null; }
    }
}
