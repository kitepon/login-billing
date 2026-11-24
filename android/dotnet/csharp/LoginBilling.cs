using System.Text.Json;
using System.Text.Json.Serialization;
using Android.App;
using Android.Content;
using Android.OS;
using Dev.Kitepon.Loginbilling.Dotnet;

namespace Kitepon.LoginBilling;

/// <summary>The server's word for one purchase (wire words attached, other_account, invalid, store_unreachable = not yet confirmed, ended).</summary>
public enum ReceiptOutcome
{
    [JsonStringEnumMemberName("attached")] Attached,
    [JsonStringEnumMemberName("other_account")] OtherAccount,
    [JsonStringEnumMemberName("invalid")] Invalid,
    [JsonStringEnumMemberName("store_unreachable")] StoreUnreachable,
    [JsonStringEnumMemberName("ended")] Ended,
}

/// <summary>None (signed out), Store (own Google sign-in), Handoff (logged in by another phone; never buys) or Signed (web sign-in, 1.20; never buys).</summary>
public enum PassKind
{
    [JsonStringEnumMemberName("none")] None,
    [JsonStringEnumMemberName("store")] Store,
    [JsonStringEnumMemberName("handoff")] Handoff,
    [JsonStringEnumMemberName("signed")] Signed,
}

/// <summary>What an approval came to (contract 1.20): approved (with the pass id), declined, or not needed (the other device already has access; never a failure).</summary>
public enum ApproveOutcome
{
    [JsonStringEnumMemberName("approved")] Approved,
    [JsonStringEnumMemberName("declined")] Declined,
    [JsonStringEnumMemberName("not_needed")] NotNeeded,
}

public sealed record Entitlement(string ProductId, string Kind, string Store, string? ExpiresAt);
public sealed record Credited(string PurchaseId, string ProductId, int Quantity);
public sealed record ReceiptResult(IReadOnlyList<Entitlement> Entitlements, IReadOnlyList<Credited> Credited, IReadOnlyList<ReceiptOutcome> ReceiptResults);
/// <summary>What a sign-in answers on this side; k and the purchase mark stay in the library.</summary>
public sealed record SignInResult(IReadOnlyList<Entitlement> Entitlements, IReadOnlyList<Credited> Credited, IReadOnlyList<ReceiptOutcome> ReceiptResults);
public sealed record Price(string FormattedPrice, long PriceMicros, string Currency);
public sealed record PricingPhase(string FormattedPrice, long PriceMicros, string Currency, string BillingPeriod);
public sealed record Offer(string BasePlanId, string? OfferId, string OfferToken, IReadOnlyList<PricingPhase> Phases);
public sealed record ProductInfo(string ProductId, string Name, string Title, string Description, Price? OneTimePrice, IReadOnlyList<Offer> Offers);
public sealed record HttpReply(int Status, string Body);
/// <summary>What the product shows to be logged in by the person's phone: the QR (QrPayload), the typed code and the check number.</summary>
public sealed record LoginStart(string QrPayload, string ShortCode, string CheckNumber, string ExpiresAt);
public sealed record ApproveResult(ApproveOutcome Outcome, string? PassId);
/// <summary>Contract 1.31: whether the operator was told of a sign-out; the device is signed out either way. Delivered: ok or pass_* (already dead), or no pass was kept. NotDelivered: no connection, a timeout or any other answer; the pass dies unused within 14 days.</summary>
public enum SignOutResult { Delivered, NotDelivered }
public sealed record LinkedDevice(string PassId, string Label, string LinkedAt);
/// <summary>The server's check of the kept pass. K is the account (contract 1.39, as Desktop's PassCheck): the product may hand it to its own server; it is no secret but no display value either.</summary>
public sealed record CheckResult(PassKind Kind, IReadOnlyList<Entitlement> Entitlements, string K, string PassId)
{
    public override string ToString() => "CheckResult(" + Kind + ")";
}
internal sealed record EntitlementsAnswer(IReadOnlyList<Entitlement> Entitlements);
internal sealed record CodeAnswer(string Code);

/// <summary>A library failure: the wire code or a device-side code (docs/function-diagram.md); the message is the code.</summary>
/// <remarks><see cref="Reason"/>: the provider's numeric reason where the platform gives one (Google's 28444, an Auth Tab result); device side only.</remarks>
/// <remarks><see cref="Detail"/>: why a web sign-in failed, from the server's fixed list (provider_denied, exchange_failed:..., token_invalid:..., internal).</remarks>
public sealed class LoginBillingException(string code, int status, int? reason = null, string? detail = null) : Exception(code)
{
    public string Code { get; } = code;
    public int Status { get; } = status;
    public int? Reason { get; } = reason;
    public string? Detail { get; } = detail;
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ReceiptResult))]
[JsonSerializable(typeof(SignInResult))]
[JsonSerializable(typeof(ProductInfo[]))]
[JsonSerializable(typeof(Entitlement[]))]
[JsonSerializable(typeof(HttpReply))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(ReceiptOutcome))]
[JsonSerializable(typeof(LoginStart))]
[JsonSerializable(typeof(ApproveResult))]
[JsonSerializable(typeof(LinkedDevice[]))]
[JsonSerializable(typeof(CheckResult))]
[JsonSerializable(typeof(EntitlementsAnswer))]
[JsonSerializable(typeof(CodeAnswer))]
[JsonSerializable(typeof(LocalConfig))]
[JsonSerializable(typeof(LocalPaid))]
[JsonSerializable(typeof(LocalSignIn))]
[JsonSerializable(typeof(MadeRequest))]
[JsonSerializable(typeof(OwnPurchase))]
[JsonSerializable(typeof(OwnPurchase[]))]
[JsonSerializable(typeof(KeyholeEntry))]
[JsonSerializable(typeof(KeyholeAdd))]
[JsonSerializable(typeof(RemovedAnswer))]
internal sealed partial class Wire : JsonSerializerContext;

/// <summary>
/// The library's android part for a .NET Android app. One instance per deployment (contract 1.24); every rule runs in the Kotlin part, this only translates.
/// Answers arrive on the main thread. Call <see cref="StartAsync"/> at launch and on foreground.
/// </summary>
/// <param name="webReturn">Contract 1.20, web sign-in with Apple: the verified https App Link or the Auth Tab scheme the operator lists; null when not used.</param>
/// <param name="storageName">Contract 1.24: this instance's storage name ([a-z0-9_]{1,40}), one per deployment; null keeps the place of every earlier version.</param>
public sealed class LoginBilling(Context context, string serverClientId, string baseUrl, string? webReturn = null, string? storageName = null)
{
    private readonly DotnetLoginBilling lb = new(context.ApplicationContext ?? context, serverClientId, baseUrl, webReturn, storageName);

    internal sealed class Pending : Java.Lang.Object, ICallback
    {
        private readonly TaskCompletionSource<string?> done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<string?> Task => done.Task;
        public void OnResult(string? json) => done.TrySetResult(json);
        public void OnError(string code, int status, int reason, string detail) =>
            done.TrySetException(new LoginBillingException(code, status, reason < 0 ? null : reason, detail.Length == 0 ? null : detail));
    }

    internal static Task<string?> Call(Action<ICallback> start)
    {
        var pending = new Pending();
        start(pending);
        return pending.Task;
    }

    private static string Label(string? deviceLabel) => deviceLabel ?? Build.Model ?? "Android";

    private static ReceiptResult? Receipts(string? json) => json is null ? null : JsonSerializer.Deserialize(json, Wire.Default.ReceiptResult);

    /// <summary>Connects Play Billing and sends every purchase held now; null and nothing sent unless the pass is a store pass.</summary>
    public async Task<ReceiptResult?> StartAsync() => Receipts(await Call(lb.Start));

    /// <summary>Sends every purchase Play holds; null with a handoff pass.</summary>
    public async Task<ReceiptResult?> RefreshAsync() => Receipts(await Call(lb.Refresh));

    /// <summary>Google sign-in by Credential Manager on <paramref name="activity"/>; with purchases, what Play holds goes along.</summary>
    public async Task<SignInResult> SignInAsync(Activity activity, string? deviceLabel = null, bool withPurchases = true) =>
        JsonSerializer.Deserialize((await Call(cb => lb.SignIn(activity, Label(deviceLabel), withPurchases, cb)))!, Wire.Default.SignInResult)!;

    /// <summary>
    /// Contract 1.25, for a dev server only (compile the call into debug builds only): the normal sign-in, with an id token the dev server made
    /// for the server's nonce in place of the Credential Manager sheet. <paramref name="idToken"/> gets the nonce and answers the token for
    /// <paramref name="provider"/> ("google" or "apple"); a failing function ends the sign-in as signin_failed. The pass is a store pass.
    /// </summary>
    /// <remarks>With <paramref name="stopOthers"/> it is the stop-all-others sign-in (as StopAllOthersAsync, without its sheet): every older pass of the account is refused.</remarks>
    public async Task<SignInResult> SignInForTestingAsync(string provider, Func<string, Task<string>> idToken, string? deviceLabel = null, bool withPurchases = true, bool stopOthers = false) =>
        JsonSerializer.Deserialize((await Call(cb => lb.SignInForTesting(provider, Label(deviceLabel), withPurchases, stopOthers, new TokenBridge(idToken), cb)))!, Wire.Default.SignInResult)!;

    /// <summary>
    /// Contract 1.25 as amended, for a dev server only (compile the call into debug builds only): Play Billing cannot be faked on a device, so this
    /// sends a Google receipt the product put into the kit's fake Play (<paramref name="productId"/>, <paramref name="purchaseToken"/>) through the
    /// normal receipt path; the pass the answer carries is kept. A signed or handoff pass: not_store_device.
    /// </summary>
    public async Task<ReceiptResult?> AttachReceiptForTestingAsync(string productId, string purchaseToken) =>
        Receipts(await Call(cb => lb.AttachReceiptForTesting(productId, purchaseToken, cb)));

    /// <summary>Lost or stolen phone: a Google sign-in that stops every other login of the account; only this phone's new pass survives.</summary>
    public async Task<SignInResult> StopAllOthersAsync(Activity activity, string? deviceLabel = null) =>
        JsonSerializer.Deserialize((await Call(cb => lb.StopAllOthers(activity, Label(deviceLabel), cb)))!, Wire.Default.SignInResult)!;

    /// <summary>What Play knows of these products. Call it before <see cref="PurchaseAsync"/>, which buys by product id.</summary>
    public async Task<ProductInfo[]> ProductDetailsAsync(IEnumerable<string> productIds, bool subscription)
    {
        var ids = JsonSerializer.Serialize(productIds.ToArray(), Wire.Default.StringArray);
        return JsonSerializer.Deserialize((await Call(cb => lb.ProductDetails(ids, subscription, cb)))!, Wire.Default.ProductInfoArray)!;
    }

    /// <summary>The server's word for that purchase; null when cancelled or pending. Needs a sign-in (pass_invalid) and a product from <see cref="ProductDetailsAsync"/> (product_unknown).</summary>
    public async Task<ReceiptOutcome?> PurchaseAsync(Activity activity, string productId, string? offerToken = null)
    {
        var word = await Call(cb => lb.Purchase(activity, productId, offerToken, cb));
        return word is null ? null : JsonSerializer.Deserialize($"\"{word}\"", Wire.Default.ReceiptOutcome);
    }

    /// <summary>A request to the product's own routes (base origin only) with the pass; the pass never leaves the library here.</summary>
    public async Task<HttpReply> AuthorizedRequestAsync(string url, string method = "GET", string? body = null, string contentType = "application/json") =>
        JsonSerializer.Deserialize((await Call(cb => lb.AuthorizedRequest(url, method, body, contentType, cb)))!, Wire.Default.HttpReply)!;

    /// <summary>Removes pass, k, purchase mark and linked devices, also when the server was not reached (contract 1.31); the result says whether it was. Only a record that cannot be removed throws (pass_store_unavailable).</summary>
    public async Task<SignOutResult> SignOutAsync() => await Call(lb.SignOut) == "not_delivered" ? SignOutResult.NotDelivered : SignOutResult.Delivered;

    public PassKind PassKind => lb.PassKind() switch { "store" => PassKind.Store, "handoff" => PassKind.Handoff, "signed" => PassKind.Signed, _ => PassKind.None };

    // ---- Contract 1.20 and the handoff ----

    /// <summary>A product duty: call in the activity's OnCreate (before it starts), so the Auth Tab can hand the web sign-in's return back.</summary>
    public void RegisterWebReturn(Activity activity) => lb.RegisterWebReturn(activity);

    /// <summary>A product duty where the browser has no Auth Tab: hand the App Link intent over; true when it was this login's return.</summary>
    public bool OnWebReturn(Intent? intent) => lb.OnWebReturn(intent);

    /// <summary>Web sign-in (Apple on Android): signin_cancelled, signin_failed, or return_not_received when no return came.</summary>
    public async Task<IReadOnlyList<Entitlement>> SignInWebAsync(Activity activity, string provider = "apple", bool stopOthers = false) =>
        JsonSerializer.Deserialize((await Call(cb => lb.SignInWeb(activity, provider, stopOthers, cb)))!, Wire.Default.EntitlementsAnswer)!.Entitlements;

    /// <summary>Being logged in by the person's phone (QR or typed code); null when this device already has access (nothing to receive).</summary>
    public async Task<LoginStart?> StartLoginAsync(string? deviceLabel = null)
    {
        var json = await Call(cb => lb.StartLogin(Label(deviceLabel), cb));
        return json is null ? null : JsonSerializer.Deserialize(json, Wire.Default.LoginStart);
    }

    /// <summary>Waits until the phone confirmed (slot_gone after 5 minutes).</summary>
    public Task WaitForPassAsync() => Call(lb.WaitForPass);

    /// <summary>Approves a scanned QR or typed code. <paramref name="confirm"/> is the product's screen (label, check number) and answers the person's choice.</summary>
    public async Task<ApproveResult> ApproveAsync(string payload, Func<string, string, Task<bool>> confirm) =>
        JsonSerializer.Deserialize((await Call(cb => lb.Approve(payload, new ConfirmBridge(confirm), cb)))!, Wire.Default.ApproveResult)!;

    public IReadOnlyList<LinkedDevice> LinkedDevices => JsonSerializer.Deserialize(lb.LinkedDevicesJson(), Wire.Default.LinkedDeviceArray)!;

    public Task StopAsync(string passId) => Call(cb => lb.Stop(passId, cb));

    /// <summary>A one-use code for the user's own server at <paramref name="audience"/> (scheme://host[:port], the address this app connects to).</summary>
    public async Task<string> ProveStartAsync(string audience, string nonce, string? ticketFor = null) =>
        JsonSerializer.Deserialize((await Call(cb => lb.ProveStart(audience, nonce, ticketFor, cb)))!, Wire.Default.CodeAnswer)!.Code;

    /// <summary>The home calls for the user's own server (selfhosted-form.md section 6): this device's pass proves to it; <paramref name="store"/> is the product's.</summary>
    public HomeConnection HomeConnection(IHomeStore store, TimeSpan? reproveEvery = null) => new(store, (a, n, t, _) => ProveStartAsync(a, n, t), reproveEvery);

    /// <summary>The kind and entitlements of the kept pass, asked of the server.</summary>
    public async Task<CheckResult> CheckAsync() => JsonSerializer.Deserialize((await Call(lb.Check))!, Wire.Default.CheckResult)!;

    private sealed class TokenBridge(Func<string, Task<string>> idToken) : Java.Lang.Object, ITestToken
    {
        public void Token(string nonce, TokenAnswer answer) => _ = Run(nonce, answer);

        // The library waits for exactly one answer; a failing function ends the sign-in.
        private async Task Run(string nonce, TokenAnswer answer)
        {
            string token;
            try { token = await idToken(nonce); }
            catch (Exception) { answer.Fail(); return; }
            answer.Answer(token);
        }
    }

    private sealed class ConfirmBridge(Func<string, string, Task<bool>> confirm) : Java.Lang.Object, IConfirm
    {
        public void Confirm(string deviceLabel, string checkNumber, ConfirmAnswer answer) => _ = Run(deviceLabel, checkNumber, answer);

        // The library waits for exactly one answer; a failing screen counts as "no".
        private async Task Run(string deviceLabel, string checkNumber, ConfirmAnswer answer)
        {
            var yes = false;
            try { yes = await confirm(deviceLabel, checkNumber); }
            catch (Exception) { yes = false; }
            finally { answer.Answer(yes); }
        }
    }
    public IReadOnlyList<Entitlement> Entitlements => JsonSerializer.Deserialize(lb.EntitlementsJson(), Wire.Default.EntitlementArray)!;
    /// <summary>Product ids of purchases on this device the server answered other_account in the last send.</summary>
    public IReadOnlyList<string> OtherAccountProducts => JsonSerializer.Deserialize(lb.OtherAccountProductsJson(), Wire.Default.StringArray)!;

    /// <summary>
    /// For the product's own HttpClient (contract 1.8): sets the pass on requests to the base origin and keeps a renewed or drops a dead one.
    /// The renewed-pass header is taken out of the response, so product code never sees a pass. The default inner handler never follows
    /// a redirect; an <paramref name="inner"/> of your own should not either (AllowAutoRedirect = false): its Authorization header would travel on.
    /// A response whose final address is not the base origin is never noted, whatever the inner handler did.
    /// </summary>
    public DelegatingHandler CreateHttpHandler(HttpMessageHandler? inner = null) =>
        new PassHandler(lb.PassHeader, lb.NoteResponse, inner ?? new HttpClientHandler { AllowAutoRedirect = false });

    /// <summary>
    /// Contract 1.39 (as Desktop's PassHeader): the Authorization value ("Bearer ...") for a URL of the base origin, else null, for a product's own stack
    /// that a handler cannot carry (a WebSocket upgrade). Send it to that URL only, never log it; after the call, a handler-less product loses renewals.
    /// </summary>
    public string? PassHeader(string url) => lb.PassHeader(url);
}
