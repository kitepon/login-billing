using System.Text.Json;

namespace Kitepon.LoginBilling;

/// <summary>Called after the product's own request: url, status, renewed pass header, error code, the Authorization value sent.</summary>
internal delegate void NoteResponse(string url, int status, string? renewedPass, string? errorCode, string? sent);

/// <summary>
/// The HTTP handler behind LoginBilling.CreateHttpHandler. Kept apart from the binding so its rules run in a plain .NET test (android/dotnet/tests).
/// The pass goes only to the base origin (passHeader answers null elsewhere) and is noted only from a response whose final address is that same origin
/// (contract section 3; Airi F1 on 0.9.0: a followed redirect must neither carry the pass away nor plant another origin's pass).
/// </summary>
internal sealed class PassHandler(Func<string, string?> passHeader, NoteResponse note, HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private const string Renewed = "Login-Billing-Pass";

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // Kept before sending: a handler that follows a redirect rewrites request.RequestUri to the final address.
        var sentTo = request.RequestUri;
        var url = sentTo?.AbsoluteUri;
        var sent = url is null ? null : passHeader(url);
        if (sent is not null)
        {
            request.Headers.Remove("Authorization");
            request.Headers.TryAddWithoutValidation("Authorization", sent);
        }
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (sent is null || !SameOrigin(sentTo!, response.RequestMessage?.RequestUri)) return response;
        var renewed = response.Headers.TryGetValues(Renewed, out var values) ? values.FirstOrDefault() : null;
        response.Headers.Remove(Renewed);
        var status = (int)response.StatusCode;
        note(url!, status, renewed, status >= 400 ? await ErrorCode(response, cancellationToken).ConfigureAwait(false) : null, sent);
        return response;
    }

    // Scheme, host and port; the final address is unknown (null) only if the inner handler dropped it, which counts as foreign.
    internal static bool SameOrigin(Uri sent, Uri? final) =>
        final is not null && Uri.Compare(sent, final, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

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
