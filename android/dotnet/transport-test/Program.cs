using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Kitepon.LoginBilling;

// Tests only: run the Android package's managed sender against the loopback gateway from the JVM fixture.
var origin = new Uri(args[0]);
var cookies = new CookieContainer();
cookies.Add(origin, new Cookie("lb_session", "fixture", "/p") { Secure = true });
var transport = new KeyholeSessionTransport(origin.AbsoluteUri + "p", cookies, null);
if (args.Contains("--check-authorization"))
{
    await CheckAuthorizationAsync();
    return;
}

while (Console.ReadLine() is { } line)
{
    var request = JsonSerializer.Deserialize<SignedRequest>(line)!;
    try
    {
        var (status, body) = await transport.SendAsync(request.Url, request.Method, request.Body, request.KeyHeader);
        Console.WriteLine(JsonSerializer.Serialize(new Result(status, body, null)));
    }
    catch (LoginBillingException e)
    {
        Console.WriteLine(JsonSerializer.Serialize(new Result(e.Status, "", e.Code)));
    }
    catch (HttpRequestException)
    {
        Console.WriteLine(JsonSerializer.Serialize(new Result(0, "", "unreachable")));
    }
}

async Task CheckAuthorizationAsync()
{
    const string fixture = "synthetic-callback-text";
    const string signedHeader = "fixture-signed-header";
    var url = new Uri(origin, "/p/test-authorization").AbsoluteUri;
    var countUrl = new Uri(origin, "/p/test-authorization-count").AbsoluteUri;
    var callbackFailure = (Exception?)new LoginBillingException(fixture, 499, 17, fixture);

    var session = new KeyholeSessionTransport(origin.AbsoluteUri + "p", cookies, _ =>
    {
        if (callbackFailure is { } failure) throw failure;
        return new AuthenticationHeaderValue("Bearer", "authorization-fixture");
    });

    async Task ExpectErrorAsync(string address, string code, int status)
    {
        try { await session.SendAsync(address, "POST", null, signedHeader); }
        catch (LoginBillingException error) when (error.Code == code && error.Status == status)
        {
            if (error.Message == code && error.InnerException is null && error.Reason is null && error.Detail is null &&
                !error.ToString().Contains(fixture, StringComparison.Ordinal)) return;
        }
        throw new InvalidOperationException("Unexpected library error");
    }

    var before = await transport.SendAsync(countUrl, "POST", null, signedHeader);
    await ExpectErrorAsync(url, "authorization_failed", 0);
    callbackFailure = new InvalidOperationException(fixture, new Exception(fixture));
    await ExpectErrorAsync(url, "authorization_failed", 0);
    var after = await transport.SendAsync(countUrl, "POST", null, signedHeader);
    if (before != after) throw new InvalidOperationException("A request was sent after callback failure");

    callbackFailure = null;
    if (await session.SendAsync(url, "POST", null, signedHeader) != (200, "{}"))
        throw new InvalidOperationException("Authorization was not sent on retry");
    if (await transport.SendAsync(url, "POST", null, signedHeader) != (401, "{\"error\":\"session_required\"}"))
        throw new InvalidOperationException("The sender changed the gateway refusal");
    await ExpectErrorAsync(new Uri(origin, "/p/redirect").AbsoluteUri, "bad_response", 307);
    await ExpectErrorAsync("https://foreign.example/p/test-authorization", "bad_request", 0);
    Console.WriteLine("Callback failures were opaque and sent no request. Authorization retry and ordinary sender errors passed.");
}

record SignedRequest(string Url, string Method, byte[]? Body, string KeyHeader);
record Result(int Status, string Body, string? Error);
