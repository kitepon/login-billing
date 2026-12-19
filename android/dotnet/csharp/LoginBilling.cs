using System.Text.Json.Serialization;
using Dev.Kitepon.Loginbilling.Dotnet;

namespace Kitepon.LoginBilling;

public sealed record Price(string FormattedPrice, long PriceMicros, string Currency);
public sealed record PricingPhase(string FormattedPrice, long PriceMicros, string Currency, string BillingPeriod);
public sealed record Offer(string BasePlanId, string? OfferId, string OfferToken, IReadOnlyList<PricingPhase> Phases);
public sealed record ProductInfo(string ProductId, string Name, string Title, string Description, Price? OneTimePrice, IReadOnlyList<Offer> Offers);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ProductInfo[]))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(LocalConfig))]
[JsonSerializable(typeof(LocalPaid))]
[JsonSerializable(typeof(LocalOutcome))]
[JsonSerializable(typeof(LocalSignIn))]
[JsonSerializable(typeof(MadeRequest))]
[JsonSerializable(typeof(OwnPurchase))]
[JsonSerializable(typeof(OwnPurchase[]))]
[JsonSerializable(typeof(KeyholeEntry))]
[JsonSerializable(typeof(KeyholeAdd))]
[JsonSerializable(typeof(RemovedAnswer))]
internal sealed partial class Wire : JsonSerializerContext;

/// <summary>Turns a Kotlin callback into a task: every call of the library answers once, on the main thread.</summary>
internal static class Calls
{
    private sealed class Pending : Java.Lang.Object, ICallback
    {
        private readonly TaskCompletionSource<string?> done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<string?> Task => done.Task;
        public void OnResult(string? json) => done.TrySetResult(json);
        public void OnError(string code, int status, int reason, string detail) =>
            done.TrySetException(new LoginBillingException(code, status, reason < 0 ? null : reason, detail.Length == 0 ? null : detail));
    }

    /// <summary>Runs a facade constructor: the core's exception becomes this library's LoginBillingException with the same code (nothing Kotlin-specific crosses).</summary>
    internal static T Make<T>(Func<T> create)
    {
        try { return create(); }
        catch (Java.Lang.Throwable e) { throw new LoginBillingException(DotnetErrors.Code(e), DotnetErrors.Status(e)); }
    }

    internal static Task<string?> Call(Action<ICallback> start)
    {
        var pending = new Pending();
        start(pending);
        return pending.Task;
    }
}
