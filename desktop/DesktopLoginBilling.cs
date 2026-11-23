using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Kitepon.LoginBilling.Desktop;

public enum PassKind { None, Store, Handoff, Signed }

public sealed record Entitlement(string ProductId, string Kind, string Store, string? ExpiresAt);

/// <summary>What the product shows to be logged in by the person's phone: the QR (QrPayload), the typed code and the check number.</summary>
public sealed record LoginStart(string QrPayload, string ShortCode, string CheckNumber, DateTimeOffset ExpiresAt);

/// <summary>The public face of the kept pass (contract 1.18). K and PassId are the account number and the login id: never log them.</summary>
public sealed record PassCheck(string K, PassKind Kind, string PassId, IReadOnlyList<Entitlement> Entitlements)
{
    public override string ToString() => "PassCheck(" + Kind + ")";
}

/// <summary>
/// The desktop part (docs/function-diagram.md "desktop .NET", contract 1.20): a signed device on Windows or Linux. It signs in by the web way,
/// keeps the pass with its kind, receives the contract from the person's phone, proves its account to a user's own server and signs out.
/// One rule for every answer (contract 1.15): the unit is the sign-in; an answer of an earlier sign-in changes nothing (pass_changed); a plain
/// renewal is kept only while the pass it was sent with is still current; a pass_* answer drops that pass.
/// </summary>
public sealed class DesktopLoginBilling
{
    private static readonly HashSet<string> Dead = ["pass_invalid", "pass_expired", "pass_refused"];
    private static readonly Regex WebReason = new("^(provider_denied|internal|exchange_failed:[a-z_]{1,40}|token_invalid:(signature|issuer|audience|expiry|nonce))\\z");
    private static readonly TimeSpan WebLogin = TimeSpan.FromMinutes(10);

    private readonly Wire wire;
    private readonly IPassStore store;
    private readonly object gate = new();
    private long signIn;
    private IReadOnlyList<Entitlement>? entitlements;
    private (string SlotId, string TakeSecret, DateTimeOffset ExpiresAt, bool Signed)? slot;
    internal TimeSpan Poll { get; set; } = TimeSpan.FromSeconds(2);
    internal TimeSpan ReturnTimeout { get; set; } = WebLogin;

    /// <param name="baseUrl">Where the operator mounts the wire (https; http only for localhost).</param>
    /// <param name="store">Usually <see cref="FilePassStore.ForApp"/>.</param>
    /// <param name="transport">The product's own HTTP handler, or null for the default (no redirects followed). An answer whose final address is not the base origin is refused (bad_response, 1.34), so a handler that follows redirects cannot plant a pass.</param>
    public DesktopLoginBilling(string baseUrl, IPassStore store, HttpMessageHandler? transport = null)
    {
        wire = new Wire(baseUrl, transport);
        this.store = new OriginStore(store, wire.Origin);
        StoreClaims.Take(store, wire.Origin, this);
    }

    private StoredPass? Kept() { lock (gate) return store.Read(); }

    /// <summary>Contract 1.22: for a sign-in or sign-out the person asked for, an unreadable record is not a reason to refuse; it is replaced or removed.</summary>
    private StoredPass? KeptOrUnreadable(out bool unreadable)
    {
        unreadable = false;
        try { return Kept(); }
        catch (LoginBillingException e) when (e.Code == "pass_store_unavailable") { unreadable = true; return null; }
    }

    /// <summary>Contract 1.22: the provider address is opened only when it is https, without user info, on the default port and on the provider's own host.</summary>
    internal static Uri ProviderAddress(string provider, string? address)
    {
        var host = provider switch { "google" => "accounts.google.com", "apple" => "appleid.apple.com", _ => null };
        if (host is null || !Uri.TryCreate(address, UriKind.Absolute, out var u) || u.Scheme != "https" || u.UserInfo.Length > 0 || !u.IsDefaultPort || u.Host != host)
            throw new LoginBillingException("signin_failed");
        return u;
    }

    public bool SignedIn => Kept() is not null;

    public PassKind PassKind => Kept()?.Kind switch { null => PassKind.None, "signed" => PassKind.Signed, "store" => PassKind.Store, _ => PassKind.Handoff };

    /// <summary>The entitlements the server last answered with in this run (null when none came yet).</summary>
    public IReadOnlyList<Entitlement>? Entitlements { get { lock (gate) return entitlements; } }

    private void DropIfCurrent(string sent)
    {
        lock (gate)
        {
            if (store.Read()?.Pass != sent) return;
            store.Delete();
            entitlements = null;
            signIn++;
        }
    }

    /// <summary>A call with the kept pass; <paramref name="apply"/> runs under the lock only while the sign-in it was made under is current.</summary>
    private async Task<JsonNode> Authed(string path, JsonObject body, CancellationToken ct, Action<JsonNode, StoredPass>? apply = null)
    {
        string sent;
        long at;
        lock (gate) { sent = store.Read()?.Pass ?? throw new LoginBillingException("pass_invalid", 401); at = signIn; }
        JsonNode answer;
        string? renewed;
        try { (answer, renewed) = await wire.Post(path, body, sent, ct).ConfigureAwait(false); }
        catch (LoginBillingException e) when (Dead.Contains(e.Code)) { DropIfCurrent(sent); throw; }
        lock (gate)
        {
            if (signIn != at) throw new LoginBillingException("pass_changed");
            var current = store.Read();
            if (current is null) throw new LoginBillingException("pass_changed");
            if (current.Pass == sent && renewed is not null) { current = current with { Pass = renewed }; store.Write(current); }
            apply?.Invoke(answer, current);
        }
        return answer;
    }

    private static IReadOnlyList<Entitlement> ParseEntitlements(JsonNode? list) =>
        list is JsonArray a ? a.Select(e => new Entitlement(e!["productId"]!.GetValue<string>(), e["kind"]!.GetValue<string>(), e["store"]!.GetValue<string>(), e["expiresAt"]?.GetValue<string>())).ToList() : [];

    private static string B64u(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Opens the provider page in the system browser, never in an embedded view.</summary>
    public static Task OpenSystemBrowser(Uri url)
    {
        Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Contract 1.20: signs this device in with "google" or "apple" in the system browser; the result returns to this machine only (127.0.0.1).
    /// The person's cancel is signin_cancelled; any other failure signin_failed with <see cref="LoginBillingException.Detail"/>; no return
    /// before the login's end is return_not_received (then sign in with this machine's own browser). With <paramref name="stopOthers"/> every
    /// other login of the account stops in the same step. Answers the entitlements; the pass is kept with kind "signed".
    /// </summary>
    public async Task<IReadOnlyList<Entitlement>> SignInWebAsync(string provider = "google", Func<Uri, Task>? openBrowser = null, bool stopOthers = false, CancellationToken ct = default)
    {
        var raw = RandomNumberGenerator.GetBytes(32);
        var secret = B64u(raw);
        CryptographicOperations.ZeroMemory(raw);
        // An unreadable record counts as no kept pass for a plain sign-in (it is written over); a stopOthers sign-in needs the kept account first.
        var kept = KeptOrUnreadable(out var unreadable);
        if (stopOthers && unreadable) throw new LoginBillingException("pass_store_unavailable");
        using var ret = new LoopbackReturn();
        var start = new JsonObject { ["provider"] = provider, ["return"] = ret.Address, ["secretHash"] = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret))) };
        if (stopOthers)
        {
            start["stopOthers"] = true;
            if (kept?.K is { } k) start["heldK"] = k;
        }
        var (started, _) = await wire.Post("websignin/start", start, null, ct).ConfigureAwait(false);
        var providerUrl = ProviderAddress(provider, started["providerUrl"]?.GetValue<string>());
        var waiting = ret.AwaitAsync(ReturnTimeout, ct);
        await (openBrowser ?? OpenSystemBrowser)(providerUrl).ConfigureAwait(false);
        var back = await waiting.ConfigureAwait(false) ?? throw new LoginBillingException("return_not_received");
        if (back.TryGetValue("error", out var error))
        {
            var code = error is "signin_cancelled" or "return_not_received" ? error : "signin_failed";
            throw new LoginBillingException(code, 0, back.TryGetValue("reason", out var r) && WebReason.IsMatch(r) ? r : null);
        }
        if (!back.TryGetValue("result", out var result)) throw new LoginBillingException("signin_failed");
        var take = new JsonObject { ["loginId"] = started["loginId"]!.GetValue<string>(), ["secret"] = secret, ["resultCode"] = result };
        if (kept is not null) take["replaces"] = kept.Pass;
        var (taken, _) = await wire.Post("websignin/take", take, null, ct).ConfigureAwait(false);
        var ents = ParseEntitlements(taken["entitlements"]);
        lock (gate)
        {
            // SEC-061 order: the kept pass goes first, then the new one with its kind and account.
            store.Delete();
            store.Write(new StoredPass(taken["pass"]!.GetValue<string>(), "signed", taken["k"]!.GetValue<string>()));
            entitlements = ents;
            signIn++;
        }
        return ents;
    }

    /// <summary>Contract 1.20 (POST check): the kept pass as the server sees it now; the entitlements are kept for this run.</summary>
    public async Task<PassCheck> CheckAsync(CancellationToken ct = default)
    {
        PassCheck? c = null;
        await Authed("check", [], ct, (a, current) =>
        {
            var kind = a["kind"]!.GetValue<string>();
            c = new PassCheck(a["k"]!.GetValue<string>(), kind switch { "signed" => PassKind.Signed, "store" => PassKind.Store, _ => PassKind.Handoff }, a["passId"]!.GetValue<string>(), ParseEntitlements(a["entitlements"]));
            entitlements = c.Entitlements;
            if (current.Kind != kind || current.K != c.K) store.Write(current with { Kind = kind, K = c.K });
        }).ConfigureAwait(false);
        return c!;
    }

    /// <summary>
    /// Being logged in by the person's phone (QR or typed code). A signed pass receives the phone's contract into itself and answers null when it
    /// already has access (nothing to receive). Without a pass: the old flow (while the operator keeps it on). A store or handoff pass: signed_in.
    /// </summary>
    public async Task<LoginStart?> StartLoginAsync(string deviceLabel, CancellationToken ct = default)
    {
        var kept = Kept();
        var signed = kept?.Kind == "signed";
        if (kept is not null && !signed) throw new LoginBillingException("signed_in");
        // The server's answer now, never the run's cache: the contract may have changed on another device.
        if (signed && (await CheckAsync(ct).ConfigureAwait(false)).Entitlements.Count > 0) return null;
        var body = new JsonObject { ["deviceLabel"] = deviceLabel };
        var a = signed ? await Authed("handoff/start", body, ct).ConfigureAwait(false) : (await wire.Post("handoff/start", body, null, ct).ConfigureAwait(false)).Body;
        var expires = DateTimeOffset.Parse(a["expiresAt"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
        lock (gate) slot = (a["slotId"]!.GetValue<string>(), a["takeSecret"]!.GetValue<string>(), expires, signed);
        return new LoginStart(a["qrPayload"]!.GetValue<string>(), a["shortCode"]!.GetValue<string>(), a["checkNumber"]!.GetValue<string>(), expires);
    }

    /// <summary>
    /// Polls until the phone confirmed (unreachable, 5xx and 429 keep polling) or the 5 minutes end (slot_gone). A signed pass is replaced by
    /// its re-issued self (same login, with the phone's contracts) only while it is still the kept one; an old-flow pass is kept as a handoff pass.
    /// </summary>
    public async Task WaitForPassAsync(CancellationToken ct = default)
    {
        var s = slot ?? throw new LoginBillingException("bad_request");
        var body = new JsonObject { ["slotId"] = s.SlotId, ["takeSecret"] = s.TakeSecret, ["carrier"] = "bearer" };
        try
        {
            while (true)
            {
                if (DateTimeOffset.UtcNow > s.ExpiresAt) throw new LoginBillingException("slot_gone");
                JsonNode? t = null;
                try
                {
                    t = s.Signed
                        ? await Authed("handoff/take", (JsonObject)body.DeepClone(), ct, (a, current) =>
                        {
                            if (a["status"]?.GetValue<string>() == "ready") { store.Write(current with { Pass = a["pass"]!.GetValue<string>() }); entitlements = null; }
                        }).ConfigureAwait(false)
                        : (await wire.Post("handoff/take", (JsonObject)body.DeepClone(), null, ct).ConfigureAwait(false)).Body;
                }
                catch (LoginBillingException e) when (e.Code == "unreachable" || e.Code == "rate_limited" || e.Status >= 500) { }
                if (t?["status"]?.GetValue<string>() == "ready")
                {
                    if (s.Signed) return;
                    lock (gate)
                    {
                        // A sign-in while the QR was open keeps its pass; the taken one is dropped (contract 1.11).
                        if (store.Read() is not null) throw new LoginBillingException("signed_in");
                        store.Write(new StoredPass(t["pass"]!.GetValue<string>(), "handoff", null));
                        signIn++;
                    }
                    return;
                }
                await Task.Delay(Poll, ct).ConfigureAwait(false);
            }
        }
        finally { lock (gate) if (slot?.SlotId == s.SlotId) slot = null; }
    }

    /// <summary>Contract 1.20: a one-use code for the user's own server at <paramref name="audience"/> (scheme://host[:port]). A handoff pass is refused first.</summary>
    public async Task<string> ProveStartAsync(string audience, string nonce, string? ticketFor = null, CancellationToken ct = default)
    {
        if (PassKind == PassKind.Handoff) throw new LoginBillingException("not_store_device");
        var body = new JsonObject { ["audience"] = audience, ["nonce"] = nonce };
        if (ticketFor is not null) body["ticketFor"] = ticketFor;
        return (await Authed("prove/start", body, ct).ConfigureAwait(false))["code"]!.GetValue<string>();
    }

    /// <summary>The home calls for the user's own server (selfhosted-form.md section 6): this device's pass proves to it; <paramref name="store"/> is the product's.</summary>
    public HomeConnection HomeConnection(IHomeStore store, TimeSpan? reproveEvery = null) => new(store, ProveStartAsync, reproveEvery);

    /// <summary>A request to the product's own routes (base origin only) with the pass; a renewed pass is kept, a dead one dropped. Any status comes back.</summary>
    public async Task<(int Status, string Body)> AuthorizedRequestAsync(string url, string method = "GET", string? body = null, string contentType = "application/json", CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !wire.IsBase(u)) throw new LoginBillingException("bad_request");
        var sent = Kept()?.Pass ?? throw new LoginBillingException("pass_invalid", 401);
        var (status, text, renewed) = await wire.Send(url, new HttpMethod(method), body, contentType, sent, ct).ConfigureAwait(false);
        NoteResponse(url, status, renewed, status == 401 ? Wire.ErrorCode(text) : null, "Bearer " + sent);
        return (status, text);
    }

    /// <summary>For the product's own HTTP stack (contract 1.8): the Authorization value, only for a URL of the base origin.</summary>
    public string? PassHeader(string url) => Uri.TryCreate(url, UriKind.Absolute, out var u) && wire.IsBase(u) && Kept() is { } p ? "Bearer " + p.Pass : null;

    /// <summary>After the product's own call: keeps a renewed pass, drops a dead one; only for the base origin and while <paramref name="sent"/> is current.</summary>
    public void NoteResponse(string url, int status, string? renewedPass, string? errorCode, string? sent)
    {
        if (sent is null || !Uri.TryCreate(url, UriKind.Absolute, out var u) || !wire.IsBase(u)) return;
        var pass = sent.StartsWith("Bearer ", StringComparison.Ordinal) ? sent[7..] : sent;
        if (errorCode is not null && Dead.Contains(errorCode)) { DropIfCurrent(pass); return; }
        if (status is >= 200 and < 400 && !string.IsNullOrEmpty(renewedPass))
            lock (gate) { if (store.Read() is { } cur && cur.Pass == pass) store.Write(cur with { Pass = renewedPass }); }
    }

    /// <summary>For the product's own HttpClient: sets the pass on requests to the base origin, notes the answer; never follows a redirect.</summary>
    public DelegatingHandler CreateHttpHandler(HttpMessageHandler? inner = null) =>
        new PassHandler(PassHeader, NoteResponse, inner ?? new SocketsHttpHandler { AllowAutoRedirect = false });

    /// <summary>Contract 1.31: asks the operator once, then removes the pass whatever the answer (also when <paramref name="ct"/> cancels the call); the result says whether the operator was told. An unreadable record is removed without a server call (1.22). Only a record that cannot be removed throws (pass_store_unavailable).</summary>
    public async Task<SignOutResult> SignOutAsync(CancellationToken ct = default)
    {
        string? sent;
        long at;
        lock (gate) { sent = KeptOrUnreadable(out _)?.Pass; at = signIn; }
        var result = SignOutResult.Delivered;
        try
        {
            if (sent is not null)
            {
                try { await wire.Post("signout", [], sent, ct).ConfigureAwait(false); }
                catch (LoginBillingException e) { if (!e.Code.StartsWith("pass_", StringComparison.Ordinal)) result = SignOutResult.NotDelivered; }
            }
        }
        finally
        {
            lock (gate)
            {
                // 1.15: a sign-in that came in meanwhile is left as it is.
                if (signIn == at)
                {
                    store.Delete();
                    entitlements = null;
                    signIn++;
                }
            }
        }
        return result;
    }
}

/// <summary>Contract 1.31: whether the operator was told of a sign-out; the device is signed out either way. Delivered: ok or pass_* (already dead), or no pass was kept. NotDelivered: no connection, a timeout or any other answer; the pass dies unused within 14 days.</summary>
public enum SignOutResult { Delivered, NotDelivered }
