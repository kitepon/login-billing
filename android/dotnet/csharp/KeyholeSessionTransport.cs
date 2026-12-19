using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Kitepon.LoginBilling;

internal sealed class KeyholeSessionTransport
{
    private const int MaxBody = 64 * 1024;
    private readonly Uri origin;
    private readonly HttpClient http;
    private readonly Func<Uri, AuthenticationHeaderValue?>? authorization;

    public KeyholeSessionTransport(string baseUrl, CookieContainer cookies, Func<Uri, AuthenticationHeaderValue?>? authorization)
    {
        if (!TryOrigin(baseUrl, out var uri) || uri.Query.Length != 0)
            throw new LoginBillingException("bad_request", 0);
        origin = uri;
        ArgumentNullException.ThrowIfNull(cookies);
        this.authorization = authorization;
        http = new HttpClient(new HttpClientHandler
        {
            CookieContainer = cookies,
            AllowAutoRedirect = false,
        });
    }

    // Contract 1.76 (11.8): https, or plain http on a loopback or private-LAN host (the host text only, no lookup); same rule as desktop Wire.cs.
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

    private static bool TryOrigin(string url, out Uri uri)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var parsed) &&
            (parsed.Scheme == "https" || (parsed.Scheme == "http" && IsLocalNetworkHost(parsed))) &&
            parsed.UserInfo.Length == 0 && parsed.Fragment.Length == 0)
        {
            uri = parsed;
            return true;
        }
        uri = null!;
        return false;
    }

    public async Task<(int Status, string Body)> SendAsync(string url, string method, byte[]? body, string keyHeader)
    {
        // Uri canonicalizes certain paths. Reject an address whose signed path the handler would change.
        var slash = url.IndexOf("://", StringComparison.Ordinal) is var at and >= 0 ? url.IndexOf('/', at + 3) : -1;
        if (slash < 0 || !TryOrigin(url, out var uri) || uri.Scheme != origin.Scheme || uri.IdnHost != origin.IdnHost || uri.Port != origin.Port ||
            !url.AsSpan(slash).SequenceEqual(uri.PathAndQuery))
            throw new LoginBillingException("bad_request", 0);

        using var request = new HttpRequestMessage(new HttpMethod(method), uri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Add("Login-Billing-Key", keyHeader);
        AuthenticationHeaderValue? credential;
        try { credential = authorization?.Invoke(uri); }
        catch (Exception) { throw new LoginBillingException("authorization_failed", 0); }
        request.Headers.Authorization = credential;
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (status is >= 300 and < 400)
            throw new LoginBillingException("bad_response", status);

        await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        using var output = new MemoryStream();
        var chunk = new byte[8192];
        int count;
        while ((count = await stream.ReadAsync(chunk, token).ConfigureAwait(false)) > 0)
        {
            if (output.Length + count > MaxBody)
                throw new LoginBillingException("response_too_large", status);
            output.Write(chunk, 0, count);
        }
        return (status, Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length));
    }
}
