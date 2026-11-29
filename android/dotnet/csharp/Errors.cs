namespace Kitepon.LoginBilling;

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

