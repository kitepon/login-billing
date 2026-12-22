using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// The transport of the keyholes client: one HTTP request to the product's own server. https, or plain http on loopback and private-LAN hosts only (1.76, 11.8);
/// redirects are never followed (an answer whose final address is not the base origin is refused, also on a product's transport); answers are read up to 64 KB. Errors carry the code and status only.
/// </summary>
internal sealed class Wire
{
    private const int MaxBody = 64 * 1024;
    private readonly Uri baseUri;
    private readonly HttpClient http;

    public Wire(string baseUrl, HttpMessageHandler? transport)
    {
        if (!Uri.TryCreate(baseUrl.TrimEnd('/'), UriKind.Absolute, out var u)) throw new LoginBillingException("bad_request");
        if (!(u.Scheme == "https" || (u.Scheme == "http" && IsLocalNetworkHost(u)))) throw new LoginBillingException("bad_request");
        baseUri = u;
        http = new HttpClient(transport ?? new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };
    }

    /// <summary>Loopback or private-LAN host (1.76, 11.8): RFC1918, 169.254/16, fc00::/7, fe80::/10, *.local. Reads the host only, no lookup.</summary>
    internal static bool IsLocalNetworkHost(Uri u)
    {
        var h = u.Host.ToLowerInvariant();
        if (h is "localhost" or "127.0.0.1" or "[::1]" or "::1") return true;
        if (u.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 && IPAddress.TryParse(h.Trim('[', ']'), out var ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var b = ip.GetAddressBytes();
            return b.Length == 4
                ? b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
                : (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
        }
        return u.HostNameType == UriHostNameType.Dns && h.Length > ".local".Length && h.EndsWith(".local", StringComparison.Ordinal);
    }

    public bool IsBase(Uri? url) => SameOrigin(baseUri, url);

    // Scheme, host and port; the final address is unknown (null) only if the inner handler dropped it, which counts as foreign.
    internal static bool SameOrigin(Uri sent, Uri? final) =>
        final is not null && Uri.Compare(sent, final, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

    public async Task<(int Status, string Body)> Send(string url, HttpMethod method, string? body, string contentType, CancellationToken ct, string? keyHeader = null)
    {
        using var request = new HttpRequestMessage(method, url);
        if (keyHeader is not null) request.Headers.TryAddWithoutValidation(Keyholes.HeaderName, keyHeader);
        if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, contentType);
        HttpResponseMessage response;
        // The exception text can carry the URL; only the code leaves.
        try { response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { throw new LoginBillingException("request_failed"); }
        using (response)
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400 || !IsBase(response.RequestMessage?.RequestUri)) throw new LoginBillingException("bad_response", status); // 1.34: a followed redirect's foreign answer plants nothing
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

    public static string? ErrorCode(string body)
    {
        try { return JsonNode.Parse(body)?["error"]?.GetValue<string>(); }
        catch (Exception) { return null; }
    }
}
