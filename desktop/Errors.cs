namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// A library failure: the wire code (or a device-side code such as return_not_received, signin_cancelled, signed_in) and the HTTP status.
/// The message is the code. <see cref="Detail"/>: the browser sign-in's reason word (provider_denied, exchange_failed:..., token_invalid:..., internal), or for key_store_unavailable on Windows the OS error number ("0x80090029").
/// No record, K, secret or person data ever goes into an error.
/// </summary>
public sealed class LoginBillingException(string code, int status = 0, string? detail = null) : Exception(code)
{
    public string Code { get; } = code;
    public int Status { get; } = status;
    public string? Detail { get; } = detail;
}
