using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// The wire to the operator (docs/wire-v1.md): JSON POST under the base, Bearer when a pass goes along. https only (http for localhost,
/// 127.0.0.1, [::1]); redirects are never followed (an answer whose final address is not the base origin is refused, also on a product's transport); answers are read up to 64 KB. Errors carry the code and status only.
/// </summary>
internal sealed class Wire
{
    internal const string RenewedHeader = "Login-Billing-Pass";
    private const int MaxBody = 64 * 1024;
    private readonly string baseUrl;
    private readonly Uri baseUri;
    private readonly HttpClient http;

    public Wire(string baseUrl, HttpMessageHandler? transport)
    {
        this.baseUrl = baseUrl.TrimEnd('/');
        if (!Uri.TryCreate(this.baseUrl, UriKind.Absolute, out var u)) throw new LoginBillingException("bad_request");
        var local = u.Host is "localhost" or "127.0.0.1" or "[::1]" or "::1";
        if (!(u.Scheme == "https" || (u.Scheme == "http" && local))) throw new LoginBillingException("bad_request");
        baseUri = u;
        http = new HttpClient(transport ?? new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };
    }

    public bool IsBase(Uri? url) => PassHandler.SameOrigin(baseUri, url);

    /// <summary>The base origin (scheme://host:port); contract 1.29 keeps it beside the pass.</summary>
    public string Origin => baseUri.Scheme + "://" + baseUri.Host + ":" + baseUri.Port;

    /// <summary>The answer body as JSON and the renewed pass, if any; a non-2xx answer throws its code.</summary>
    public async Task<(JsonNode Body, string? Renewed)> Post(string path, JsonObject body, string? pass, CancellationToken ct)
    {
        var (status, text, renewed) = await Send(baseUrl + "/" + path, HttpMethod.Post, body.ToJsonString(), "application/json", pass, ct).ConfigureAwait(false);
        if (status < 200 || status >= 300) throw new LoginBillingException(ErrorCode(text) ?? "internal", status);
        try { return (JsonNode.Parse(text) ?? throw new LoginBillingException("bad_response", status), renewed); }
        catch (System.Text.Json.JsonException) { throw new LoginBillingException("bad_response", status); }
    }

    public async Task<(int Status, string Body, string? Renewed)> Send(string url, HttpMethod method, string? body, string contentType, string? pass, CancellationToken ct, string? keyHeader = null)
    {
        using var request = new HttpRequestMessage(method, url);
        if (pass is not null) request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + pass);
        if (keyHeader is not null) request.Headers.TryAddWithoutValidation(Keyholes.HeaderName, keyHeader);
        if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, contentType);
        HttpResponseMessage response;
        // The exception text can carry the URL; only the code leaves.
        try { response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { throw new LoginBillingException("unreachable"); }
        using (response)
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400 || !IsBase(response.RequestMessage?.RequestUri)) throw new LoginBillingException("bad_response", status); // 1.34: a followed redirect's foreign answer plants nothing
            var renewed = response.Headers.TryGetValues(RenewedHeader, out var v) ? v.FirstOrDefault() : null;
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int n;
            while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + n > MaxBody) throw new LoginBillingException("response_too_large", status);
                buffer.Write(chunk, 0, n);
            }
            return (status, Encoding.UTF8.GetString(buffer.ToArray()), string.IsNullOrEmpty(renewed) ? null : renewed);
        }
    }

    public static string? ErrorCode(string body)
    {
        try { return JsonNode.Parse(body)?["error"]?.GetValue<string>(); }
        catch (Exception) { return null; }
    }
}
