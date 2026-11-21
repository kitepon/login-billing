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

/// <summary>None (signed out), Store (own Google sign-in) or Handoff (logged in by another phone; never buys).</summary>
public enum PassKind { None, Store, Handoff }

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

/// <summary>A library failure: the wire code or a device-side code (docs/function-diagram.md); the message is the code.</summary>
public sealed class LoginBillingException(string code, int status) : Exception(code)
{
    public string Code { get; } = code;
    public int Status { get; } = status;
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ReceiptResult))]
[JsonSerializable(typeof(SignInResult))]
[JsonSerializable(typeof(ProductInfo[]))]
[JsonSerializable(typeof(Entitlement[]))]
[JsonSerializable(typeof(HttpReply))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(ReceiptOutcome))]
internal sealed partial class Wire : JsonSerializerContext;

/// <summary>
/// The library's android part for a .NET Android app. One instance per app; every rule runs in the Kotlin part, this only translates.
/// Answers arrive on the main thread. Call <see cref="StartAsync"/> at launch and on foreground.
/// </summary>
public sealed class LoginBilling(Context context, string serverClientId, string baseUrl)
{
    private readonly DotnetLoginBilling lb = new(context.ApplicationContext ?? context, serverClientId, baseUrl);

    private sealed class Pending : Java.Lang.Object, ICallback
    {
        private readonly TaskCompletionSource<string?> done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<string?> Task => done.Task;
        public void OnResult(string? json) => done.TrySetResult(json);
        public void OnError(string code, int status) => done.TrySetException(new LoginBillingException(code, status));
    }

    private static Task<string?> Call(Action<ICallback> start)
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

    /// <summary>Removes pass, k, purchase mark and linked devices; if the server was not reached everything stays, so it can be retried.</summary>
    public Task SignOutAsync() => Call(lb.SignOut);

    public PassKind PassKind => lb.PassKind() switch { "store" => PassKind.Store, "handoff" => PassKind.Handoff, _ => PassKind.None };
    public IReadOnlyList<Entitlement> Entitlements => JsonSerializer.Deserialize(lb.EntitlementsJson(), Wire.Default.EntitlementArray)!;
    /// <summary>Product ids of purchases on this device the server answered other_account in the last send.</summary>
    public IReadOnlyList<string> OtherAccountProducts => JsonSerializer.Deserialize(lb.OtherAccountProductsJson(), Wire.Default.StringArray)!;

    /// <summary>
    /// For the product's own HttpClient (contract 1.8): sets the pass on requests to the base origin and keeps a renewed or drops a dead one.
    /// The renewed-pass header is taken out of the response, so product code never sees a pass.
    /// </summary>
    public DelegatingHandler CreateHttpHandler(HttpMessageHandler? inner = null) => new PassHandler(lb, inner ?? new HttpClientHandler());

    private sealed class PassHandler(DotnetLoginBilling lb, HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private const string Renewed = "Login-Billing-Pass";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.AbsoluteUri;
            var sent = url is null ? null : lb.PassHeader(url);
            if (sent is not null)
            {
                request.Headers.Remove("Authorization");
                request.Headers.TryAddWithoutValidation("Authorization", sent);
            }
            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (sent is null) return response;
            var renewed = response.Headers.TryGetValues(Renewed, out var values) ? values.FirstOrDefault() : null;
            response.Headers.Remove(Renewed);
            var status = (int)response.StatusCode;
            lb.NoteResponse(url!, status, renewed, status >= 400 ? await ErrorCode(response, cancellationToken).ConfigureAwait(false) : null, sent);
            return response;
        }

        // The wire error body is {"error": code}; at most 64 KB is read, as the library does.
        private static async Task<string?> ErrorCode(HttpResponseMessage response, CancellationToken cancellationToken)
        {
            if (response.Content.Headers.ContentType?.MediaType != "application/json") return null;
            try
            {
                await response.Content.LoadIntoBufferAsync(64 * 1024, cancellationToken).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
                return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException) { return null; }
        }
    }
}
