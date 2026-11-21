using System.Net;
using System.Net.Sockets;
using Kitepon.LoginBilling;

// Two local servers on two ports are two origins: "base" (the library's base origin) and "other".
var basePort = FreePort();
var otherPort = FreePort();
var baseUrl = $"http://127.0.0.1:{basePort}";
var otherUrl = $"http://127.0.0.1:{otherPort}";
var otherHits = new List<string?>(); // the Authorization header each request to "other" carried

using var baseServer = Serve(basePort, (req, res) =>
{
    switch (req.Url!.AbsolutePath)
    {
        case "/away": res.StatusCode = 302; res.RedirectLocation = $"{otherUrl}/plant"; break;
        case "/renew": res.AddHeader("Login-Billing-Pass", "RENEWED"); break;
        case "/dead": res.StatusCode = 401; res.ContentType = "application/json"; Write(res, """{"error":"pass_refused"}"""); break;
    }
});
using var otherServer = Serve(otherPort, (req, res) =>
{
    lock (otherHits) otherHits.Add(req.Headers["Authorization"]);
    res.AddHeader("Login-Billing-Pass", "FOREIGN");
});

var notes = new List<(string Url, int Status, string? Renewed, string? Error, string? Sent)>();
string? PassHeader(string url) => url.StartsWith(baseUrl + "/") ? "Bearer PASS" : null;
void Note(string url, int status, string? renewed, string? error, string? sent) => notes.Add((url, status, renewed, error, sent));
HttpClient Client(bool followRedirects) => new(new PassHandler(PassHeader, Note, new HttpClientHandler { AllowAutoRedirect = followRedirects }));

// 1. The default inner handler (no redirect): the 302 comes back as it is, nothing reaches the other origin.
using (var http = Client(followRedirects: false))
{
    var r = await http.GetAsync($"{baseUrl}/away");
    Check(r.StatusCode == HttpStatusCode.Found, "302 is returned, not followed");
    Check(otherHits.Count == 0, "nothing reached the other origin");
    Check(notes.Count == 1 && notes[0].Status == 302 && notes[0].Renewed is null && notes[0].Sent == "Bearer PASS", "the base origin's own 302 is noted, with no renewal");
}

// 2. A product's inner handler that follows redirects: the foreign answer is never noted, its pass never kept.
notes.Clear();
using (var http = Client(followRedirects: true))
{
    var r = await http.GetAsync($"{baseUrl}/away");
    Check(r.StatusCode == HttpStatusCode.OK && otherHits.Count == 1, "the redirect was followed by the product's handler");
    Check(notes.Count == 0, "a response from another origin is never noted (no FOREIGN pass kept)");
    Console.WriteLine($"info: Authorization forwarded by this platform's handler on a cross-origin redirect: {(otherHits[0] is null ? "no" : "YES")}");
}

// 3. Same origin: a renewal is noted and the header is taken out of the response.
notes.Clear();
using (var http = Client(followRedirects: false))
{
    var r = await http.GetAsync($"{baseUrl}/renew");
    Check(notes.Count == 1 && notes[0].Renewed == "RENEWED" && notes[0].Url == $"{baseUrl}/renew", "a renewal from the base origin is noted");
    Check(!r.Headers.Contains("Login-Billing-Pass"), "the product never sees the pass header");
    notes.Clear();
    await http.GetAsync($"{baseUrl}/dead");
    Check(notes.Count == 1 && notes[0].Status == 401 && notes[0].Error == "pass_refused", "an error code is read from the base origin's JSON body");
}

// 4. A request to another origin carries no pass and is not noted.
notes.Clear(); otherHits.Clear();
using (var http = Client(followRedirects: false))
{
    await http.GetAsync($"{otherUrl}/direct");
    Check(otherHits.Count == 1 && otherHits[0] is null && notes.Count == 0, "another origin gets no pass and is not noted");
}

Check(!PassHandler.SameOrigin(new Uri("https://a.example/x"), new Uri("https://a.example:444/x")), "another port is another origin");
Check(PassHandler.SameOrigin(new Uri("https://A.example/x"), new Uri("https://a.example:443/y")), "host case and the default port are the same origin");
Check(!PassHandler.SameOrigin(new Uri("https://a.example/x"), null), "an unknown final address counts as foreign");
Console.WriteLine("PassHandler checks: all passed");
return 0;

static void Check(bool ok, string what)
{
    if (!ok) { Console.Error.WriteLine($"FAILED: {what}"); Environment.Exit(1); }
    Console.WriteLine($"ok: {what}");
}

static int FreePort()
{
    var l = new TcpListener(IPAddress.Loopback, 0);
    l.Start();
    var port = ((IPEndPoint)l.LocalEndpoint).Port;
    l.Stop();
    return port;
}

static void Write(HttpListenerResponse res, string text)
{
    var bytes = System.Text.Encoding.UTF8.GetBytes(text);
    res.OutputStream.Write(bytes);
}

static HttpListener Serve(int port, Action<HttpListenerRequest, HttpListenerResponse> handle)
{
    var listener = new HttpListener();
    listener.Prefixes.Add($"http://127.0.0.1:{port}/");
    listener.Start();
    _ = Task.Run(async () =>
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = await listener.GetContextAsync(); } catch { return; }
            handle(ctx.Request, ctx.Response);
            ctx.Response.Close();
        }
    });
    return listener;
}
