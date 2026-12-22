using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Kitepon.LoginBilling;

// Tests only: run the Android package's managed sender against the loopback gateway from the JVM fixture.
var origin = new Uri(args[0]);
var cookies = new CookieContainer();
cookies.Add(origin, new Cookie("lb_session", "fixture", "/p") { Secure = true });
var transport = new KeyholeSessionTransport(origin.AbsoluteUri + "p", cookies, null);
if (args.Contains("--check-origin"))
{
    await CheckOriginAsync();
    return;
}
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
        Console.WriteLine(JsonSerializer.Serialize(new Result(0, "", "request_failed")));
    }
}

// Contract 1.76 (11.8): plain http only on a loopback or private-LAN host; the check reads the host text.
async Task CheckOriginAsync()
{
    void Expect(bool ok, string what) { if (!ok) throw new InvalidOperationException(what); }
    bool Accepts(string baseUrl)
    {
        try { _ = new KeyholeSessionTransport(baseUrl, new CookieContainer(), null); return true; }
        catch (LoginBillingException e) when (e.Code == "bad_request") { return false; }
    }
    foreach (var h in new[] { "127.0.0.1:8080", "localhost", "[::1]:8080", "10.1.2.3", "172.16.0.5", "172.31.255.1", "192.168.0.9:3000", "169.254.1.1", "[fc00::1]", "[fd12::1]", "[fe80::1]", "body.local" })
        Expect(Accepts("http://" + h + "/p"), "private http refused: " + h);
    foreach (var h in new[] { "example.com", "8.8.8.8", "172.32.0.1", "172.15.0.1", "192.169.0.1", "localhost.evil.example", "x.local.evil.example", "[2001:db8::1]" })
        Expect(!Accepts("http://" + h + "/p"), "public http accepted: " + h);
    Expect(Accepts("https://example.com/p") && !Accepts("ftp://127.0.0.1/p") && !Accepts("http://u@127.0.0.1/p") && !Accepts("http://127.0.0.1/p#f"), "https, userinfo or fragment rule changed");

    // SendAsync on a private http origin reaches a real loopback server; another host, port or scheme is refused before any request.
    using var listener = new HttpListener();
    var port = new Random().Next(20000, 40000);
    listener.Prefixes.Add($"http://127.0.0.1:{port}/p/");
    listener.Start();
    var served = Task.Run(async () =>
    {
        var ctx = await listener.GetContextAsync();
        ctx.Response.StatusCode = 200;
        await ctx.Response.OutputStream.WriteAsync("{}"u8.ToArray());
        ctx.Response.Close();
    });
    var session = new KeyholeSessionTransport($"http://127.0.0.1:{port}/p", new CookieContainer(), null);
    Expect(await session.SendAsync($"http://127.0.0.1:{port}/p/x", "POST", null, "k") == (200, "{}"), "private http not sent");
    await served;
    foreach (var bad in new[] { $"http://127.0.0.1:{port + 1}/p/x", $"http://localhost:{port}/p/x", $"https://127.0.0.1:{port}/p/x", "http://example.com/p/x" })
    {
        try { await session.SendAsync(bad, "POST", null, "k"); }
        catch (LoginBillingException e) when (e.Code == "bad_request") { continue; }
        throw new InvalidOperationException("Not refused: " + bad);
    }
    Console.WriteLine("Private-LAN http accepted; public http, other origin and other scheme refused.");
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
