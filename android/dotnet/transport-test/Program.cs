using System.Net;
using System.Text.Json;
using Kitepon.LoginBilling;

// Tests only: run the Android package's managed sender against the loopback gateway from the JVM fixture.
var origin = new Uri(args[0]);
var cookies = new CookieContainer();
cookies.Add(origin, new Cookie("lb_session", "fixture", "/p") { Secure = true });
var transport = new KeyholeSessionTransport(origin.AbsoluteUri + "p", cookies, null);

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

record SignedRequest(string Url, string Method, byte[]? Body, string KeyHeader);
record Result(int Status, string Body, string? Error);
