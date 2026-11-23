using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
#if LB_DESKTOP
namespace Kitepon.LoginBilling.Desktop;
#else
namespace Kitepon.LoginBilling;
#endif

/// <summary>The product's store for the one home record (opaque JSON: base, token, session id, ticketFor, last proof). The token is in it: keep it like a pass.</summary>
public interface IHomeStore
{
    string? Read();
    void Write(string record);
    void Delete();
}

/// <summary>What a home server answered for this app's session (selfhosted-form.md section 3). No token is in it.</summary>
public sealed record HomeSession(string SessionId, string State, IReadOnlyList<Entitlement> Entitlements)
{
    public override string ToString() => "HomeSession(" + State + ")";
}

/// <summary>
/// The home calls of a client part (contract 1.21 section 9; docs/function-diagram.md "Home calls of the client parts"): this app's one session at one
/// user's own home server. One file shared by the desktop part and the .NET Android part; <paramref name="proveStart"/> is the facade's ProveStartAsync
/// (audience, nonce, ticketFor). <paramref name="transport"/> is the product's own HTTP handler (default: no redirects followed); an answer whose final address is not the
/// home server's own origin is refused (bad_response), so a handler that follows redirects cannot plant a token. Only a definite 401 on a call that carried the token deletes the record. The token never goes into an error, a log or a description.
/// </summary>
public sealed class HomeConnection(
    IHomeStore store,
    Func<string, string, string?, CancellationToken, Task<string>> proveStart,
    TimeSpan? reproveEvery = null,
    Func<DateTimeOffset>? now = null,
    HttpMessageHandler? transport = null)
{
    private const int MaxBody = 64 * 1024;
    private readonly TimeSpan every = reproveEvery ?? TimeSpan.FromDays(7);
    private readonly Func<DateTimeOffset> clock = now ?? (() => DateTimeOffset.UtcNow);
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly HttpClient http = new(transport ?? new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };

    private sealed record Record(string Base, string Token, string SessionId, string TicketFor, long ProvedAt)
    {
        public override string ToString() => "HomeRecord";
    }

    /// <summary>scheme://host[:port] of <paramref name="url"/>: lowercase host, default port dropped, no path (contract 1.20); null when it is not http(s) with a host.</summary>
    public static string? AudienceOf(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.Host.Length == 0) return null;
        return u.Scheme + "://" + u.Host.ToLowerInvariant() + (u.IsDefaultPort ? "" : ":" + u.Port);
    }

    /// <summary>Signs this app in at the home server mounted at <paramref name="baseUrl"/> with its own pass (<paramref name="kind"/>: the product's app kind; <paramref name="setupCode"/> only at the first binding).</summary>
    public async Task<HomeSession> ConnectHomeAsync(string baseUrl, string kind, string? setupCode = null, string? ticketFor = null, CancellationToken ct = default)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var baseUri = baseUrl.TrimEnd('/');
            // The audience is the address this app itself connects to, never one a server answered.
            var audience = AudienceOf(baseUri) ?? throw new LoginBillingException("bad_request", 0);
            CheckTicket(ticketFor);
            if (Load() is { } old) { try { await EndAsync(old, ct).ConfigureAwait(false); } catch (Exception) when (!ct.IsCancellationRequested) { } }
            var tv = ticketFor ?? System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
            var nonce = Str(await CallAsync(baseUri, null, HttpMethod.Post, "login/nonce", new JsonObject(), ct).ConfigureAwait(false), "nonce");
            var code = await proveStart(audience, nonce, tv, ct).ConfigureAwait(false);
            var body = new JsonObject { ["code"] = code, ["audience"] = audience, ["nonce"] = nonce, ["kind"] = kind, ["ticketFor"] = tv };
            if (setupCode is not null) body["setupCode"] = setupCode;
            var p = await CallAsync(baseUri, null, HttpMethod.Post, "login/prove", body, ct).ConfigureAwait(false);
            Keep(new Record(baseUri, Str(p, "token"), Str(p, "sessionId"), tv, clock().ToUnixTimeMilliseconds()));
            return Session(p);
        }
        finally { gate.Release(); }
    }

    /// <summary>"Bearer &lt;token&gt;" for a URL of the home server's own origin, else null: the token goes nowhere else.</summary>
    public string? HomeHeader(string url) =>
        Load() is { } r && AudienceOf(url) is { } at && at == AudienceOf(r.Base) ? "Bearer " + r.Token : null;

    /// <summary>Proves again when the reprove interval has passed since the last proof, or <paramref name="ticketFor"/> changed; null when nothing was due or there is no session.</summary>
    public async Task<HomeSession?> ReproveIfDueAsync(string? ticketFor = null, CancellationToken ct = default)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Load() is not { } r) return null;
            CheckTicket(ticketFor);
            var tv = ticketFor ?? r.TicketFor;
            if (tv == r.TicketFor && clock().ToUnixTimeMilliseconds() - r.ProvedAt < (long)every.TotalMilliseconds) return null;
            var audience = AudienceOf(r.Base) ?? throw new LoginBillingException("bad_request", 0);
            var nonce = Str(await CallAsync(r.Base, null, HttpMethod.Post, "login/nonce", new JsonObject(), ct).ConfigureAwait(false), "nonce");
            var code = await proveStart(audience, nonce, tv, ct).ConfigureAwait(false);
            var body = new JsonObject { ["code"] = code, ["audience"] = audience, ["nonce"] = nonce, ["ticketFor"] = tv };
            var p = await CallAsync(r.Base, r, HttpMethod.Post, "session/prove", body, ct).ConfigureAwait(false);
            Keep(r with { TicketFor = tv, ProvedAt = clock().ToUnixTimeMilliseconds() });
            return Session(p);
        }
        finally { gate.Release(); }
    }

    /// <summary>Ends this app's session at the home server (the sign-out); the record stays when the server could not say so, for a retry.</summary>
    public async Task EndHomeSessionAsync(CancellationToken ct = default)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try { if (Load() is { } r) await EndAsync(r, ct).ConfigureAwait(false); }
        finally { gate.Release(); }
    }

    private async Task EndAsync(Record r, CancellationToken ct)
    {
        try { await CallAsync(r.Base, r, HttpMethod.Delete, "sessions/" + Uri.EscapeDataString(r.SessionId), null, ct).ConfigureAwait(false); }
        catch (LoginBillingException e) when (e.Status == 404) { }
        store.Delete();
    }

    private static void CheckTicket(string? ticketFor)
    {
        if (ticketFor is not null && (ticketFor.Length == 0 || Encoding.UTF8.GetByteCount(ticketFor) > 64)) throw new LoginBillingException("bad_request", 0);
    }

    // A record that does not read is no record (a new connect replaces it); the store itself throwing is the product's to see.
    private Record? Load()
    {
        if (store.Read() is not { } text) return null;
        try
        {
            var o = JsonNode.Parse(text) as JsonObject;
            return new Record(Str(o, "base"), Str(o, "token"), Str(o, "sessionId"), Str(o, "ticketFor"), o!["provedAt"]!.GetValue<long>());
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or NullReferenceException) { return null; }
    }

    private void Keep(Record r) => store.Write(new JsonObject { ["base"] = r.Base, ["token"] = r.Token, ["sessionId"] = r.SessionId, ["ticketFor"] = r.TicketFor, ["provedAt"] = r.ProvedAt }.ToJsonString());

    private static string Str(JsonNode? o, string key) =>
        o?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : throw new LoginBillingException("internal", 0);

    private static HomeSession Session(JsonNode p) =>
        new(Str(p, "sessionId"), p["state"] is JsonValue s && s.TryGetValue<string>(out var st) ? st : "none",
            p["entitlements"] is JsonArray a
                ? a.Select(e => new Entitlement(Str(e, "productId"), Str(e, "kind"), Str(e, "store"), e?["expiresAt"] is JsonValue x && x.TryGetValue<string>(out var xs) ? xs : null)).ToList()
                : []);

    /// <summary>One home wire call under <paramref name="baseUri"/>; with <paramref name="r"/> its token goes as the Bearer, and a definite 401 deletes the record.</summary>
    private async Task<JsonNode> CallAsync(string baseUri, Record? r, HttpMethod method, string path, JsonObject? body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, baseUri + "/" + path);
        if (r is not null) request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + r.Token);
        if (body is not null) request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        HttpResponseMessage response;
        // The exception text can carry the URL; only the code leaves.
        try { response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { throw new LoginBillingException("unreachable", 0); }
        using (response)
        {
            var status = (int)response.StatusCode;
            // 1.34: a product's transport that followed a redirect must not plant another origin's token.
            if (status is >= 300 and < 400 || !PassHandler.SameOrigin(request.RequestUri!, response.RequestMessage?.RequestUri)) throw new LoginBillingException("bad_response", status);
            string text;
            try
            {
                await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                var buffer = new MemoryStream();
                var chunk = new byte[8192];
                int n;
                while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + n > MaxBody) throw new LoginBillingException("response_too_large", status);
                    buffer.Write(chunk, 0, n);
                }
                text = Encoding.UTF8.GetString(buffer.ToArray());
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e) when (e is not LoginBillingException) { throw new LoginBillingException("unreachable", status); }
            JsonNode? json = null;
            try { json = JsonNode.Parse(text); } catch (JsonException) { }
            if (status == 401 && r is not null) store.Delete();
            if (status < 200 || status >= 300) throw new LoginBillingException(json?["error"] is JsonValue v && v.TryGetValue<string>(out var word) ? word : "internal", status);
            return json ?? throw new LoginBillingException("internal", status);
        }
    }
}
