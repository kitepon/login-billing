using System.Text.Json.Serialization;
using Dev.Kitepon.Loginbilling.Dotnet;

namespace Kitepon.LoginBilling;

public sealed record Price(string FormattedPrice, long PriceMicros, string Currency);
public sealed record PricingPhase(string FormattedPrice, long PriceMicros, string Currency, string BillingPeriod);
public sealed record Offer(string BasePlanId, string? OfferId, string OfferToken, IReadOnlyList<PricingPhase> Phases);
public sealed record ProductInfo(string ProductId, string Name, string Title, string Description, Price? OneTimePrice, IReadOnlyList<Offer> Offers);

/// <summary>A library failure: a device-side code (docs/function-diagram.md); the message is the code.</summary>
/// <remarks><see cref="Reason"/>: the provider's numeric reason where the platform gives one (Google's 28444, an Auth Tab result); device side only.</remarks>
/// <remarks><see cref="Detail"/>: why a browser sign-in failed, the provider's own plain error word.</remarks>
public sealed class LoginBillingException(string code, int status, int? reason = null, string? detail = null) : Exception(code)
{
    public string Code { get; } = code;
    public int Status { get; } = status;
    public int? Reason { get; } = reason;
    public string? Detail { get; } = detail;
}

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

    internal static Task<string?> Call(Action<ICallback> start)
    {
        var pending = new Pending();
        start(pending);
        return pending.Task;
    }
}
