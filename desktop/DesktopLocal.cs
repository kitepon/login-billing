using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// What a product configures for the local form (contract 1.36). <paramref name="Audiences"/>: the product's client ids (Google's and Apple's) that a
/// phone's token may be made for. <paramref name="GoogleClientId"/>: the product's Google client of type "Desktop app".
/// <paramref name="Apple"/>, <paramref name="Play"/>: what a store proof must match (a store the product does not configure is not accepted).
/// <paramref name="GoogleDays"/>: how long a Play proof counts from the time Google signed the phone's token (31 when none).
/// <paramref name="GoogleClientSecret"/> (1.37): that Desktop client's secret, sent in the token request when given, PKCE kept; Google answers a Desktop client
/// without it "client_secret is missing." Product configuration like the ids (Google treats an installed app's secret as non-confidential); never logged.
/// <paramref name="FreeAccounts"/> (1.43): lowercase hex SHA-256 of provider + ":" + subject; a signed-in account listed here counts as paid with no purchase and no reply (store "free", no end).
/// <paramref name="AppleServicesId"/>, <paramref name="AppleReturnUrl"/> (1.46): the product's Apple Services ID (it must be among <paramref name="Audiences"/>) and the https address of the library's static return page registered on it;
/// with them this device signs in with Apple itself (Apple's web sign-in); without them "apple" is not offered here (NotSupportedException). A part built with an Apple Services ID that is not among the audiences, or with a return address that is not https, throws an ArgumentException.
/// <paramref name="AppId"/> (1.49): the product's app id for the QR's join link (https://login-billing.kitepon.dev/join/&lt;AppId&gt;); null takes the keyholes' app id; neither gives the bare lbq4 text.
/// </summary>
public sealed record LocalConfig(IReadOnlyList<string> Audiences, string GoogleClientId, AppleRules? Apple = null, PlayRules? Play = null, int GoogleDays = 31, string? GoogleClientSecret = null, IReadOnlyList<string>? FreeAccounts = null,
    string? AppleServicesId = null, string? AppleReturnUrl = null, string? AppId = null)
{
    // The secret is product configuration, not a person's, but it still never goes into a log or a ToString.
    public override string ToString() => "LocalConfig(" + GoogleClientId + ")";
}

/// <summary>
/// 1.47 (docs/keyholes.md section 10): what makes a request carry this device's keyhole. <paramref name="AppId"/>: the product's app id (the add's signed text); <paramref name="Keys"/>: the device's key.
/// 1.49: no role here: the hello asks for child, or parent with MakeRequestAsync(handOver: true); the server knows an entry's one parent.
/// 1.48 (11.2): <paramref name="Leave"/> is the product's <see cref="KeyholeClient.LeaveAsync"/>; each sign-in this part makes runs <see cref="DeviceKeys.ForAccountAsync"/> with it, so another account leaves with the old key first (none given: the old key is deleted with no server call).
/// </summary>
public sealed record LocalKeyholes(string AppId, DeviceKeys Keys, Func<Task>? Leave = null);


/// <summary>What a reply proved: the product, when it ends (null: no end, a one-time purchase) and the store ("apple" or "google").</summary>
public sealed record LocalPaid(string ProductId, DateTimeOffset? Until, string Store);

/// <summary>
/// 1.63: what a taken reply came to, whatever its proof: <paramref name="Add"/> the parent's add taken for this device's key (the same value as <see cref="LocalRequest.Add"/>; <see cref="Joined"/> is its presence), <paramref name="Paid"/> the counted purchase
/// (null for a "none" reply or a refused proof), <paramref name="Refused"/> the store proof's own code when this device's rules refused it (else null).
/// </summary>
public sealed record LocalOutcome(Add? Add, LocalPaid? Paid, string? Refused) { public bool Joined => Add is not null; }

/// <summary>1.48 11.10: the kept sign-in: its provider ("google" or "apple") and the account's hash (lowercase hex SHA-256 of "provider:subject", as FreeAccounts), never the subject.</summary>
public sealed record LocalSignIn(string Provider, string Account);

/// <summary>
/// The phone's reply (docs/local-form.md step 5). <paramref name="Store"/>: "apple", "google" or "none". An iPhone sends Jws, an Android phone Data and Sig;
/// Pt is the phone's fresh identity token of the same provider as the hello's (1.46: every request carries one; a reply without it is proof_invalid).
/// </summary>
public sealed record LocalReply(string Id, string Store, string? Jws = null, string? Data = null, string? Sig = null, string? Pt = null, Add? Add = null)
{
    // No proof, token or add is ever printed.
    public override string ToString() => "LocalReply(" + Store + ")";

    /// <summary>The reply from its JSON text; anything that is not a version 1 reply throws a FormatException.</summary>
    internal static LocalReply Parse(string json)
    {
        var o = JsonNode.Parse(json)!.AsObject();
        if (o["v"]!.GetValue<int>() != 1) throw new FormatException();
        string? S(string k) => o[k]?.GetValue<string>();
        Add? add = null;
        if (o["add"] is { } a) { try { add = Add.FromJson(a); } catch (LoginBillingException) { } } // 1.47: a malformed add is no add; the reply stands
        return new LocalReply(S("id") ?? throw new FormatException(), S("s") ?? throw new FormatException(), S("jws"), S("data"), S("sig"), S("pt"), add);
    }
}

/// <summary>Where the local form keeps its record (provider, subject and the accepted reply).</summary>
public static class LocalStore
{
    /// <summary>The usual place, beside the app's store file: %LOCALAPPDATA%\app\login-billing\local, or $XDG_DATA_HOME (~/.local/share)/app/login-billing/local. Sealed with DPAPI on Windows, a 0600 file elsewhere.</summary>
    public static IPassStore ForApp(string app) => new FilePassStore(Path.Combine(Path.GetDirectoryName(FilePassStore.ForApp(app).FullPath)!, "local"));
}

/// <summary>
/// The local form on a desktop (Windows, Linux; contract 1.36, docs/local-form.md): this device is the WANTING device. It shows a QR, the person's
/// phone (signed in with Apple or Google, holding the purchase) reads it, connects straight to this device over the same network (the same LAN) and sends one sealed reply;
/// this device checks the reply itself. No server of any kind takes part, and nothing leaves this machine but Google's own sign-in and its public keys.
/// Kept on this device (a protected file): provider and subject, and the accepted reply. No token, proof or subject goes into an error or a log.
/// <example>
/// <code>
/// var local = new DesktopLocal(new LocalConfig(["web-client-id.apps.googleusercontent.com", "ios-bundle-id"], "desktop-client-id.apps.googleusercontent.com",
///     Apple: new AppleRules(["dev.example.app"], ["monthly"]), Play: new PlayRules("dev.example.app", ["monthly"], playPublicKey)), LocalStore.ForApp("YourApp"));
/// if (local.PaidUntil() is null)
/// {
///     using var request = await local.MakeRequestAsync("google");   // the browser opens for Google; then show request.Qr as a QR code
///     var paid = await request.AwaitPaidAsync();                    // the phone answers; paid.ProductId, paid.Until
/// }
/// </code>
/// </example>
/// A failed try (the phone answers another account, a product the configuration does not name ...) ends that request with its code; make a new one. Not tested on Windows:
/// the firewall's first prompt is the person's step, and a network marked Public keeps the phone out (unreachable_same_wifi on the phone).
/// </summary>
public sealed class DesktopLocal
{
    private const string GoogleKeysUrl = "https://www.googleapis.com/oauth2/v3/certs";
    private const string AppleKeysUrl = "https://appleid.apple.com/auth/keys";
    private const string GoogleAuthUrl = "https://accounts.google.com/o/oauth2/v2/auth";
    private const string GoogleTokenUrl = "https://oauth2.googleapis.com/token";
    private const int MaxBody = 64 * 1024;
    private static readonly TimeSpan KeysTtl = TimeSpan.FromHours(1);
    private static readonly Regex OAuthError = new("^[a-z_]{1,40}\\z");
    private static readonly Regex AppleError = new("^[a-z_]{1,64}\\z");
    private const string AppleAuthUrl = "https://appleid.apple.com/auth/authorize";

    private readonly LocalConfig config;
    private readonly IPassStore store;
    private readonly HttpClient http;
    private readonly object gate = new();
    private readonly Dictionary<string, LocalRequest> open = [];
    private int generation; // raised under gate by SettleOpen
    private readonly Dictionary<string, (JsonNode Keys, DateTimeOffset At)> keys = [];
    private readonly HashSet<string> free; // 1.43: config.FreeAccounts, lowercased
    internal Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

    /// <summary>1.46: the app's own log on this device. Each Apple return gets one line: the time, which fields arrived, Apple's error code; never the token, the code or a subject. Nothing is sent anywhere.</summary>
    public Action<string>? Log { get; init; }

    private LocalKeyholes? keyholeSetup;

    /// <summary>1.47: with it each request's hello carries k and r (1.48: the key of that sign-in's account, made when there is none, see <see cref="LocalKeyholes"/>), and a parent phone's add in the reply is exposed as <see cref="LocalRequest.Add"/> (1.48 K1: behind the phone's pt made with the add's nonce).</summary>
    public LocalKeyholes? KeyholeSetup
    {
        get => keyholeSetup;
        init => keyholeSetup = value;
    }
    internal Func<IReadOnlyList<IPAddress>> Addresses { get; set; } = LocalWire.PrivateAddresses;
    internal TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(10);
    internal TimeSpan ReturnTimeout { get; set; } = TimeSpan.FromMinutes(10);
    internal TimeSpan OpenTimeout { get; set; } = TimeSpan.FromSeconds(5);
    internal Func<TcpListener, CancellationToken, ValueTask<TcpClient>> AcceptConnection { get; set; } = (l, c) => l.AcceptTcpClientAsync(c);

    /// <param name="config">What the product configures.</param>
    /// <param name="store">Usually <see cref="LocalStore.ForApp"/>.</param>
    /// <param name="transport">The product's own HTTP handler for Google's token endpoint and public keys, or null for the default (no redirects followed).</param>
    public DesktopLocal(LocalConfig config, IPassStore store, HttpMessageHandler? transport = null)
    {
        if (config.GoogleDays < 1) throw new ArgumentOutOfRangeException(nameof(config));
        if (config.AppleServicesId is { } services && (!config.Audiences.Contains(services) || !Uri.TryCreate(config.AppleReturnUrl, UriKind.Absolute, out var back) || back.Scheme != Uri.UriSchemeHttps))
            throw new ArgumentException("AppleServicesId must be among the audiences and AppleReturnUrl an https address", nameof(config)); // 1.46
        this.config = config;
        this.store = store;
        free = (config.FreeAccounts ?? []).Select(h => h.ToLowerInvariant()).ToHashSet();
        http = new HttpClient(transport ?? new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };
    }

    /// <summary>The provider ("google" or "apple") this device is signed in with, or null.</summary>
    public string? SignedInProvider => KeptSignIn()?.Provider;

    /// <summary>1.48 11.10: whether this device is signed in, with which provider, and the account's hash; null when no sign-in is kept.</summary>
    public LocalSignIn? KeptSignIn()
    {
        var k = Kept();
        string? Str(string name) { try { return k?[name]?.GetValue<string>(); } catch (InvalidOperationException) { return null; } }
        var p = Str("provider"); var sub = Str("sub");
        return string.IsNullOrEmpty(p) || string.IsNullOrEmpty(sub) ? null : new LocalSignIn(p, DeviceKeys.AccountHash(p, sub));
    }

    /// <summary>
    /// Signs this device in with Google (the system browser or <paramref name="openBrowser"/>, a loopback address of this machine, PKCE S256, scope openid, no client secret) or, 1.46, with Apple
    /// (Apple's web sign-in through the library's return page, see <see cref="AppleTokenAsync"/>; only when <see cref="LocalConfig.AppleServicesId"/> is configured, else NotSupportedException)
    /// and keeps provider and subject; when that is another provider or subject than the kept one, every open request ends (request_gone) and its reply is never written (1.38).
    /// Failures: signin_cancelled, signin_failed (Detail: the provider's error word), return_not_received, unreachable, request_invalid (the token did not check).
    /// </summary>
    public async Task SignInLocalAsync(string provider, Func<Uri, Task>? openBrowser = null, CancellationToken ct = default)
    {
        if (provider is not ("google" or "apple")) throw new ArgumentException("provider", nameof(provider));
        if (provider == "apple") NeedApple();
        var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        var (_, claims) = provider == "google" ? await GoogleTokenAsync(nonce, openBrowser, ct).ConfigureAwait(false) : await AppleTokenAsync(nonce, openBrowser, ct).ConfigureAwait(false);
        await SwitchKeyAsync(provider, claims.Sub, ct).ConfigureAwait(false); // 1.48 (11.2): the library binds the key to this sign-in
        lock (gate) // 1.38 (L3): serialized with Accept and SignOutLocal
        {
            var kept = Kept();
            var same = kept?["provider"]?.GetValue<string>() == provider && kept["sub"]?.GetValue<string>() == claims.Sub;
            if (!same) SettleOpen(); // a reply to a request made for another subject must not write over this sign-in (also with nothing kept: the request's own token may be another account)
            // The same account signing in again keeps its accepted reply; another account starts empty.
            Keep(provider, claims.Sub, same ? kept!["reply"] : null, kept?["iat"]?.GetValue<long>());
        }
    }

    /// <summary>Recovers the same entry with the registered key and a fresh, read-only check of its bound account.</summary>
    public async Task<KeyholeEntry> RecoverParentAsync(string provider, KeyholeClient client, Func<Uri, Task>? openBrowser = null, CancellationToken ct = default)
    {
        var keys = keyholeSetup?.Keys ?? throw new LoginBillingException("no_key");
        var pub = keys.Pub ?? throw new LoginBillingException("no_key");
        var snapshot = await client.RecoveryAsync(pub, ct).ConfigureAwait(false);
        if (snapshot.Result.Role == "parent") return snapshot.Result;
        var nonce = LocalProofs.Nonce("lbk1-recover", Keyholes.NewNonce());
        var (_, identity) = await IdentifyAsync(provider, nonce, openBrowser, ct).ConfigureAwait(false);
        var account = DeviceKeys.AccountHash(provider, identity.Sub);
        if (keys.With((_, current) => current, account) != pub) throw new LoginBillingException("other_account");
        return await client.RecoverAsync(snapshot, pub, account, ct).ConfigureAwait(false);
    }

    /// <summary>Answers a pasted replacement code with a sealed key-only return link after confirmation.</summary>
    public async Task<string?> AnswerReplacementCodeAsync(string text, Func<string, Task<bool>> confirm, Func<Uri, Task>? openBrowser = null, CancellationToken ct = default)
    {
        var code = LocalWire.ParseCode(text);
        if (code.DeviceKey is not { } target || code.Role is not { } role || code.WantingAppId is not { } w)
            throw new LoginBillingException("request_invalid");
        var provider = LocalProofs.IdentityProvider(code.Token);
        var id = code.Qr.Id;
        var subject = LocalProofs.VerifyIdentityToken(code.Token, provider, await KeysAsync(provider, ct).ConfigureAwait(false), config.Audiences, code.IdentityNonce, Clock()).Sub;
        var setup = keyholeSetup ?? throw new LoginBillingException("no_key");
        var account = DeviceKeys.AccountHash(provider, subject);
        var pub = setup.Keys.With((_, current) => current, account) ?? throw new LoginBillingException("other_account");
        if (!await confirm(role).ConfigureAwait(false)) return null;
        var (token, identity) = await IdentifyAsync(provider, Keyholes.AddNonce(id, pub), openBrowser, ct).ConfigureAwait(false);
        if (identity.Sub != subject) throw new LoginBillingException("other_account");
        var add = setup.Keys.With((key, current) => current == pub
            ? Keyholes.SignAdd(key, setup.AppId, target, role, Clock().ToUnixTimeMilliseconds()) : null, account)
            ?? throw new LoginBillingException("account_changed");
        var reply = new JsonObject { ["v"] = 1, ["id"] = id, ["s"] = "none", ["pt"] = token, ["add"] = add.ToJson() };
        var sealedReply = LocalWire.Seal(code.Qr.Key, id, "reply", reply.ToJsonString());
        return LocalWire.JoinLink(w, "lbr1:" + id + "." + Base64Url.EncodeToString(sealedReply.AsSpan(4)));
    }

    private Task<(string Token, IdentityClaims Claims)> IdentifyAsync(string provider, string nonce, Func<Uri, Task>? openBrowser, CancellationToken ct) =>
        provider switch
        {
            "google" => GoogleTokenAsync(nonce, openBrowser, ct),
            "apple" => AppleTokenAsync(nonce, openBrowser, ct),
            _ => throw new LoginBillingException("provider_unsupported")
        };

    /// <summary>1.52: the open request's own sign-in kept through SignInLocalAsync's keep (same account: the accepted reply stays; another: it starts empty), then the request ends.</summary>
    private void KeepRequestSignIn(LocalRequest request)
    {
        lock (gate)
        {
            if (!open.TryGetValue(request.Id, out var o) || !ReferenceEquals(o, request)) throw new LoginBillingException("request_gone");
            var kept = Kept();
            var same = kept?["provider"]?.GetValue<string>() == request.Provider && kept["sub"]?.GetValue<string>() == request.OwnSub;
            if (!same) SettleOpen();
            Keep(request.Provider, request.OwnSub, same ? kept!["reply"] : null, kept?["iat"]?.GetValue<long>());
        }
        request.Dispose();
    }

    /// <summary>
    /// 1.53 (11.12), 1.57, 1.60: true for exactly what the library's scanners accept: the join link of a device (lbq4), of a browser (lbw1), the join code (lbc1) or the return link (lbr1; no bare form for these), the bare lbq4 text (as the phone's parse takes them); the bare lbw1 text is not the library's; lbq1 and lbq2 are not the library's. A product's own reader hands every scanned text here first; it never matches the library's forms itself.
    /// </summary>
    public static bool IsLibraryQR(string text)
    {
        if (!text.StartsWith("lbq4:", StringComparison.Ordinal) && !text.StartsWith(LocalWire.JoinPrefix, StringComparison.Ordinal)) return false;
        foreach (var parse in new Func<string, object>[] { LocalWire.ParseQr, LocalWire.ParseBrowserQr, LocalWire.ParseCode, LocalWire.ParseReturn })
        {
            try { _ = parse(text); return true; } catch (LoginBillingException) { }
        }
        return false;
    }

    /// <summary>Opens the provider page in the system browser, never in an embedded view.</summary>
    public static Task OpenSystemBrowser(Uri url)
    {
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        return Task.CompletedTask;
    }

    private void NeedApple()
    {
        if (config.AppleServicesId is null) throw new NotSupportedException("Apple sign-in is not configured: give LocalConfig.AppleServicesId and AppleReturnUrl.");
    }

    /// <summary>
    /// Makes a request (a new QR): a random id and one-time key; it signs in itself first (1.46: Google or Apple, the browser each try, no earlier <see cref="SignInLocalAsync"/> needed) with a token whose nonce is bound to the id, its hash in the QR and the token itself in the hello;
    /// when that provider or subject is not the kept one, accepting the reply replaces the kept sign-in (1.38). "apple" without <see cref="LocalConfig.AppleServicesId"/>: NotSupportedException.
    /// Listens on this device's private addresses. No private address: unreachable_same_wifi at once ("put both on the same network (the same LAN), marked as a private network").
    /// </summary>
    /// <param name="handOver">1.49: true asks the parent to hand its role to this device (the person's own choice); false (the default) asks to be a child.</param>
    /// <param name="parentAppId">1.60: the app id the join code is addressed to (the app that will answer); null takes this device's own app id (config, else the keyholes'); with neither, <see cref="LocalRequest.Code"/> is null.</param>
    /// <param name="wantingAppId">1.62: the app id the return link opens (the code's w); null takes this device's own app id. One that does not fit an app id (1 to 128 of A-Z a-z 0-9 . _ -) is an ArgumentException, before any sign-in. The QR stays this device's own app.</param>
    public async Task<LocalRequest> MakeRequestAsync(string provider, Func<Uri, Task>? openBrowser = null, CancellationToken ct = default, bool handOver = false, string? parentAppId = null, string? wantingAppId = null)
    {
        if (provider is not ("google" or "apple")) throw new ArgumentException("provider", nameof(provider));
        if (wantingAppId is not null && !LocalWire.AppIdFits(wantingAppId)) throw new ArgumentException("wantingAppId", nameof(wantingAppId));
        if (provider == "apple") NeedApple();
        var addresses = Addresses();
        if (addresses.Count > 4) Log?.Invoke("login-billing local: " + (addresses.Count - 4) + " private addresses left out of the QR (at most 4)"); // 1.50: never silently; a count, no address value
        addresses = addresses.Take(4).ToList();
        if (addresses.Count == 0) throw new LoginBillingException("unreachable_same_wifi");
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        var ownAppId = config.AppId ?? keyholeSetup?.AppId;
        int started;
        lock (gate) started = generation; // F6: a sign-out or a sign-in of another account during the sheet changes this
        var (token, claims) = provider == "google" ? await GoogleTokenAsync(LocalProofs.Nonce("lbl2", id), openBrowser, ct).ConfigureAwait(false) : await AppleTokenAsync(LocalProofs.Nonce("lbl2", id), openBrowser, ct).ConfigureAwait(false);
        // 1.48 (11.2): after the token verified, the key of this sign-in's account (another account leaves first); its pub is the hello's k. 1.48 K2: h covers k and r too.
        var pub = await SwitchKeyAsync(provider, claims.Sub, ct).ConfigureAwait(false);
        var role = pub is null ? null : handOver ? "parent" : "child";
        var request = new LocalRequest(id, RandomNumberGenerator.GetBytes(16), provider, token, Keyholes.HelloHash(token, pub, role), claims.Sub,
            addresses, Clock() + Lifetime, Lifetime, OpenTimeout, async (r, c) => { await KeysAsync(provider, c).ConfigureAwait(false); return Accept(r); }, Release, AcceptConnection,
            pub, role, parentAppId, ownAppId, wantingAppId);
        request.Qr = LocalWire.JoinLink(ownAppId, request.Qr); // 1.49: the join link of the product's app id (config, else the keyholes' one)
        bool gone;
        lock (gate) { gone = generation != started; if (!gone) open[id] = request; }
        if (gone) { request.Dispose(); throw new LoginBillingException("request_gone"); } // never begun: only its listeners stop
        request.Keep = KeepRequestSignIn;
        request.IdentifyCode = async (nonce, cancel) =>
        {
            var (proof, identity) = await IdentifyAsync(provider, nonce, openBrowser, cancel).ConfigureAwait(false);
            var account = DeviceKeys.AccountHash(provider, claims.Sub);
            if (identity.Sub != claims.Sub || keyholeSetup?.Keys.With((_, current) => current, account) != pub)
                throw new LoginBillingException("other_account");
            return proof;
        };
        request.Begin();
        return request;
    }

    private void Release(string id) { lock (gate) open.Remove(id); }

    /// <summary>
    /// 1.60: takes the phone's reply from a return link (the join link with lbr1:, opened in the product's app or pasted): qr_invalid, request_gone (no open request of that id: another id, closed, past the 10 minutes, or the app was ended meanwhile),
    /// sealed_invalid, then the one claim shared with the connection and every check of <see cref="Accept"/>; the request then ends as if taken. Answers what <see cref="LocalRequest.AwaitOutcomeAsync"/> answers and fails with the same refusals.
    /// </summary>
    public async Task<LocalOutcome> TakeAsync(string text)
    {
        var ret = LocalWire.ParseReturn(text);
        LocalRequest? request;
        lock (gate) open.TryGetValue(ret.Id, out request);
        return request is null ? throw new LoginBillingException("request_gone") : await request.TakeSealedAsync(ret.Sealed).ConfigureAwait(false);
    }

    /// <summary>
    /// Checks a reply against its open request and keeps it. request_gone: no open request has the reply's id (also a second reply: the first ends the request, whatever it proved; and a request that ended while the reply was checked: nothing is written).
    /// The store proof (Apple jws; Play data and sig) is checked, then pt, which every reply carries (1.46; missing: proof_invalid): a token of the request's own provider (nonce lbp2, or from 1.48 K1 the add's nonce when the reply carries an add whose signer is a canonical point; that provider's keys) whose subject
    /// must be this device's own (other_account). A Play proof ends at pt's iat plus GoogleDays (and needs a Google request, else request_invalid), an Apple proof at its own end.
    /// "none" is not_paid (a listed account in <see cref="LocalConfig.FreeAccounts"/> is paid by its own sign-in, 1.43, never by a reply). A Google period that is not after now is ended. The request's provider's public keys must be fetched already
    /// (<see cref="MakeRequestAsync"/> fetched them for the device's own token; the wait fetches them again when the hour is out); with none it is unreachable. Public for tests; <see cref="LocalRequest.AwaitPaidAsync"/> calls it.
    /// </summary>
    public LocalPaid Accept(LocalReply reply)
    {
        lock (gate) return AcceptOne(reply); // 1.38 (L3): serialized with SignInLocalAsync's keep and SignOutLocal
    }

    private LocalPaid AcceptOne(LocalReply reply)
    {
        LocalRequest? request;
        lock (gate) { if (!open.Remove(reply.Id, out request)) throw new LoginBillingException("request_gone"); }
        var claimed = false;
        try
        {
            var now = Clock();
            if (reply.Store == "none") { KeepAdd(request, reply, now, ptChecked: false); request.NoneReply = true; throw new LoginBillingException("not_paid"); }
            if (reply.Store is not ("apple" or "google")) throw new LoginBillingException("request_invalid");
            var provider = request.Provider;
            // 1.46: the phone's token is of the request's own provider and its subject is this device's own, for Google and for Apple.
            // 1.48 K1: a reply that carries an add made its pt with the add's nonce (the signer a canonical point); any other reply with the plain one.
            var ptNonce = reply.Add is { } carried && Keyholes.IsPoint(carried.Signer) ? Keyholes.AddNonce(reply.Id, carried.Signer) : LocalProofs.Nonce("lbp2", reply.Id);
            var who = LocalProofs.VerifyIdentityToken(reply.Pt ?? throw new LoginBillingException("proof_invalid"), provider, CachedKeys(provider), config.Audiences, ptNonce, now);
            if (who.Sub != request.OwnSub) throw new LoginBillingException("other_account");
            // 1.56: the add is taken as soon as the pt has verified, before the store proof is judged; a refused proof still ends the paid result with its own code.
            KeepAdd(request, reply, now, ptChecked: true);
            LocalPaid paid;
            long? iat = null;
            try // 1.63: an error judging the proof is the outcome's Refused, not a failed join
            {
                if (reply.Store == "apple")
                {
                    var t = LocalProofs.VerifyAppleTransaction(reply.Jws ?? throw new LoginBillingException("proof_invalid"), config.Apple ?? throw new LoginBillingException("not_this_app"), now);
                    paid = new LocalPaid(t.ProductId, t.Until, "apple");
                }
                else
                {
                    var p = LocalProofs.VerifyPlayPurchase(reply.Data ?? throw new LoginBillingException("proof_invalid"), reply.Sig ?? throw new LoginBillingException("proof_invalid"), config.Play ?? throw new LoginBillingException("not_this_app"));
                    // A Play proof states no end: it counts from the time Google signed the phone's token, so it needs a Google request.
                    if (provider != "google") throw new LoginBillingException("request_invalid");
                    iat = who.Iat;
                    paid = new LocalPaid(p.ProductId, DateTimeOffset.FromUnixTimeSeconds(who.Iat).AddDays(config.GoogleDays), "google");
                    if (paid.Until <= now) throw new LoginBillingException("ended"); // 1.38: refused here, not only by PaidUntil
                }
            }
            catch (LoginBillingException e) { request.RefusedCode = e.Code; throw; }
            // F2 (1.38 L3): the check and the claim are one step; a request that ended meanwhile (its 10 minutes, a sign-out ...) writes nothing, and the expiry that comes after the claim finds it taken.
            if (!request.TryClaim()) throw new LoginBillingException("request_gone");
            claimed = true;
            Keep(provider, who.Sub, JsonNode.Parse(StoredReply(reply))!, iat);
            request.Complete(paid);
            return paid;
        }
        catch (Exception e) { if (claimed) request.Fail(e); else request.Settle(null, e); throw; }
    }

    /// <summary>
    /// 1.47: exposes the reply's add on the request when it is a valid add for this request's key and role; anything else is ignored and never fails the result.
    /// 1.48 K1: behind a pt of the request's own provider, with this device's subject and the add's nonce. A paid reply's pt was checked that way already (<paramref name="ptChecked"/>); a "none" reply's is checked here, and a pt that fails leaves no add and changes nothing else.
    /// </summary>
    /// <summary>1.48 (11.2): this sign-in's key (kept, made, or another account's replaced). A key store that fails leaves no key: the request carries no k and the sign-in goes on, as on every part.</summary>
    private async Task<string?> SwitchKeyAsync(string provider, string sub, CancellationToken ct)
    {
        if (keyholeSetup is not { } kh) return null;
        try { return await kh.Keys.ForAccountAsync(provider, sub, kh.Leave, ct).ConfigureAwait(false); }
        catch (LoginBillingException e) when (e.Code == "key_store_unavailable") { return null; }
    }

    private void KeepAdd(LocalRequest request, LocalReply reply, DateTimeOffset now, bool ptChecked)
    {
        try
        {
            if (keyholeSetup is not { } k || reply.Add is not { } add || request.KeyPub is not { } pub || add.Key != pub || add.Role != request.KeyRole || !Keyholes.VerifyAdd(k.AppId, add)) return;
            if (!ptChecked)
            {
                if (reply.Pt is not { } pt) return;
                if (LocalProofs.VerifyIdentityToken(pt, request.Provider, CachedKeys(request.Provider), config.Audiences, Keyholes.AddNonce(reply.Id, add.Signer), now).Sub != request.OwnSub) return;
            }
            request.Add = add;
        }
        catch (Exception) { }
    }

    private static readonly LocalPaid FreePaid = new("", null, "free");

    // 1.43: the list holds SHA-256(provider + ":" + subject) in lowercase hex, never a raw subject.
    private bool IsFree(string provider, string sub) => free.Contains(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(provider + ":" + sub))));

    /// <summary>What the kept reply proves now (the proof checked again against this device's clock), or null: nothing kept, no sign-in kept (1.40), or the period ended. Call it at every app opening; when null, make a new request.</summary>
    public LocalPaid? PaidUntil()
    {
        // 1.38, F4: whatever is wrong (a record that does not parse, a field missing or of another type, a store that cannot be read, a proof that no longer holds, a store not configured) pays nothing; it never throws.
        try
        {
            if (Kept() is not { } k) return null;
            // 1.40: a paid record never pays without its sign-in (1.31: a sign-out always leaves the device signed out).
            if (new[] { "provider", "sub" }.Any(f => k[f] is not JsonValue v || !v.TryGetValue<string>(out var x) || x.Length == 0)) return null;
            if (IsFree(k["provider"]!.GetValue<string>(), k["sub"]!.GetValue<string>())) return FreePaid; // 1.43: a listed account is paid with no reply
            if (k["reply"] is not JsonObject r) return null;
            string? S(string key) => r[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
            var now = Clock();
            if (S("s") == "apple")
            {
                if (config.Apple is not { } apple) return null;
                var t = LocalProofs.VerifyAppleTransaction(S("jws") ?? "", apple, now);
                return new LocalPaid(t.ProductId, t.Until, "apple");
            }
            if (config.Play is not { } play) return null;
            var p = LocalProofs.VerifyPlayPurchase(S("data") ?? "", S("sig") ?? "", play);
            if (k["iat"] is not JsonValue iat || !iat.TryGetValue<long>(out var issued)) return null;
            var until = DateTimeOffset.FromUnixTimeSeconds(issued).AddDays(config.GoogleDays);
            return until > now ? new LocalPaid(p.ProductId, until, "google") : null;
        }
        catch (Exception) { return null; }
    }

    /// <summary>Removes what this device keeps: provider, subject and the accepted reply, and ends every open request (a reply after this is discarded). Nothing to tell anyone.</summary>
    public void SignOutLocal()
    {
        lock (gate) { SettleOpen(); store.Delete(); } // 1.38 (L3): every open request ends first, so no reply can write after the sign-out
    }

    // Ends every open request (request_gone): stops its listener and forgets its id.
    private void SettleOpen()
    {
        generation++; // F6: a request still behind its sign-in sheet is not in open yet; it compares this at registration
        foreach (var r in open.Values.ToArray()) r.Settle(null, new LoginBillingException("request_gone"));
    }

    // The reply as kept: the proof only; the tokens did their work when it was accepted.
    private static string StoredReply(LocalReply r)
    {
        var o = new JsonObject { ["s"] = r.Store };
        if (r.Jws is not null) o["jws"] = r.Jws;
        if (r.Data is not null) o["data"] = r.Data;
        if (r.Sig is not null) o["sig"] = r.Sig;
        return o.ToJsonString();
    }

    private JsonObject? Kept()
    {
        // F4: a record that does not parse (or is no object) is no record: null, so SignedInProvider and PaidUntil read none and the next sign-in replaces it.
        lock (gate) return store.Read() is { Kind: "local" } p && ParseObject(p.Pass) is { } o ? o : null;
    }

    private static JsonObject? ParseObject(string text)
    {
        try { return JsonNode.Parse(text) as JsonObject; }
        catch (System.Text.Json.JsonException) { return null; }
    }

    private void Keep(string provider, string sub, JsonNode? reply, long? iat)
    {
        var o = new JsonObject { ["provider"] = provider, ["sub"] = sub, ["reply"] = reply?.DeepClone() };
        if (iat is not null) o["iat"] = iat;
        lock (gate) store.Write(new StoredPass(o.ToJsonString(), "local", null));
    }

    /// <summary>The Google flow for desktop apps: the system browser, 127.0.0.1 loopback return, PKCE S256, scope openid, no client secret; the id_token is checked against Google's keys.</summary>
    private async Task<(string Token, IdentityClaims Claims)> GoogleTokenAsync(string nonce, Func<Uri, Task>? openBrowser, CancellationToken ct)
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var state = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        using var ret = new LoopbackReturn();
        var url = new Uri(GoogleAuthUrl + "?" + string.Join("&", new Dictionary<string, string>
        {
            ["client_id"] = config.GoogleClientId, ["redirect_uri"] = ret.Address, ["response_type"] = "code", ["scope"] = "openid", ["state"] = state, ["nonce"] = nonce,
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
        }.Select(p => p.Key + "=" + Uri.EscapeDataString(p.Value))));
        var waiting = ret.AwaitAsync(ReturnTimeout, ct, state);
        await (openBrowser ?? OpenSystemBrowser)(url).ConfigureAwait(false);
        var back = await waiting.ConfigureAwait(false) ?? throw new LoginBillingException("return_not_received");
        if (back.TryGetValue("error", out var error)) throw new LoginBillingException(error == "access_denied" ? "signin_cancelled" : "signin_failed");
        if (!back.TryGetValue("code", out var code)) throw new LoginBillingException("signin_failed"); // 1.48: the loopback took this return only with its own state

        using var request = new HttpRequestMessage(HttpMethod.Post, GoogleTokenUrl)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["code"] = code, ["code_verifier"] = verifier, ["client_id"] = config.GoogleClientId, ["redirect_uri"] = ret.Address, ["grant_type"] = "authorization_code",
            }.Concat(config.GoogleClientSecret is { } secret ? [new KeyValuePair<string, string>("client_secret", secret)] : Array.Empty<KeyValuePair<string, string>>())),
        };
        var (status, text) = await Send(request, ct).ConfigureAwait(false);
        JsonNode? answer = null;
        try { answer = JsonNode.Parse(text); } catch (System.Text.Json.JsonException) { }
        if (status < 200 || status >= 300)
        {
            var why = answer?["error"] is JsonValue v && v.TryGetValue<string>(out var w) && OAuthError.IsMatch(w) ? w : null;
            throw new LoginBillingException("signin_failed", 0, why);
        }
        var token = answer?["id_token"] is JsonValue t && t.TryGetValue<string>(out var s) ? s : throw new LoginBillingException("signin_failed");
        return (token, LocalProofs.VerifyIdentityToken(token, "google", await KeysAsync("google", ct).ConfigureAwait(false), [config.GoogleClientId], nonce, Clock()));
    }

    /// <summary>
    /// 1.46, Apple's web sign-in for a device that is not Apple's: the system browser goes to Apple (response_type "code id_token", response_mode fragment, no scope, <paramref name="nonce"/> as given),
    /// Apple returns to the product's registered https page (<see cref="LocalConfig.AppleReturnUrl"/>), which passes id_token, state and error on to this machine's loopback address by POST. The state is the loopback's random path
    /// and its port. The token is checked with Apple's published keys (signature, issuer, audience = the Services ID, expiry, nonce). Each return writes one line to the app's own log (<see cref="Log"/>), never the token, the code or a subject; Apple's error code, when it is one, goes into the exception's Detail.
    /// </summary>
    private async Task<(string Token, IdentityClaims Claims)> AppleTokenAsync(string nonce, Func<Uri, Task>? openBrowser, CancellationToken ct)
    {
        var services = config.AppleServicesId ?? throw new NotSupportedException("Apple sign-in is not configured: give LocalConfig.AppleServicesId and AppleReturnUrl.");
        using var ret = new LoopbackReturn();
        var state = ret.Address[(ret.Address.LastIndexOf('/') + 1)..] + "." + new Uri(ret.Address).Port;
        var url = new Uri(AppleAuthUrl + "?" + string.Join("&", new Dictionary<string, string>
        {
            ["client_id"] = services, ["redirect_uri"] = config.AppleReturnUrl!, ["response_type"] = "code id_token", ["response_mode"] = "fragment", ["state"] = state, ["nonce"] = nonce,
        }.Select(p => p.Key + "=" + Uri.EscapeDataString(p.Value))));
        var waiting = ret.AwaitAsync(ReturnTimeout, ct, state);
        await (openBrowser ?? OpenSystemBrowser)(url).ConfigureAwait(false);
        var back = await waiting.ConfigureAwait(false) ?? throw new LoginBillingException("return_not_received");
        Log?.Invoke(AppleReturnLine(Clock(), back));
        if (back.TryGetValue("error", out var error))
            throw error == "user_cancelled_authorize" ? new LoginBillingException("signin_cancelled") : new LoginBillingException("signin_failed", 0, AppleError.IsMatch(error) ? error : null);
        if (!back.TryGetValue("id_token", out var token) || token.Length == 0) throw new LoginBillingException("signin_failed");
        return (token, LocalProofs.VerifyIdentityToken(token, "apple", await KeysAsync("apple", ct).ConfigureAwait(false), [services], nonce, Clock()));
    }

    /// <summary>1.46: the one log line for an Apple return: time, fields that arrived, Apple's error code ("other" when it is no code word).</summary>
    internal static string AppleReturnLine(DateTimeOffset at, IReadOnlyDictionary<string, string> back)
    {
        var fields = new[] { "id_token", "state", "error" }.Where(f => back.TryGetValue(f, out var v) && v.Length > 0).ToArray();
        var error = back.TryGetValue("error", out var e) && e.Length > 0 ? (AppleError.IsMatch(e) ? e : "other") : null;
        return "login-billing apple return " + at.UtcDateTime.ToString("o") + " fields=" + (fields.Length == 0 ? "none" : string.Join(",", fields)) + (error is null ? "" : " error=" + error);
    }

    /// <summary>The provider's published keys: fetched, then kept for an hour.</summary>
    internal async Task<JsonNode> KeysAsync(string provider, CancellationToken ct)
    {
        lock (gate) if (keys.TryGetValue(provider, out var k) && Clock() - k.At < KeysTtl) return k.Keys;
        var url = provider == "google" ? GoogleKeysUrl : AppleKeysUrl;
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        var (status, text) = await Send(request, ct).ConfigureAwait(false);
        JsonNode? jwks = null;
        try { jwks = JsonNode.Parse(text); } catch (System.Text.Json.JsonException) { }
        if (status != 200 || jwks?["keys"] is not JsonArray) throw new LoginBillingException("unreachable");
        lock (gate) keys[provider] = (jwks, Clock());
        return jwks;
    }

    private JsonNode CachedKeys(string provider)
    {
        lock (gate) return keys.TryGetValue(provider, out var k) ? k.Keys : throw new LoginBillingException("unreachable");
    }

    /// <summary>One call to Google or Apple: answers up to 64 KB, a redirect is never followed and a foreign final address is refused. Only a code leaves on failure (the exception text can carry the URL).</summary>
    private async Task<(int Status, string Body)> Send(HttpRequestMessage request, CancellationToken ct)
    {
        var sent = request.RequestUri!;
        HttpResponseMessage response;
        try { response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { throw new LoginBillingException("unreachable"); }
        using (response)
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400 || !Wire.SameOrigin(sent, response.RequestMessage?.RequestUri)) throw new LoginBillingException("bad_response", status);
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int n;
            while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + n > MaxBody) throw new LoginBillingException("response_too_large", status);
                buffer.Write(chunk, 0, n);
            }
            return (status, Encoding.UTF8.GetString(buffer.ToArray()));
        }
    }
}
