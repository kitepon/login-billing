using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Kitepon.LoginBilling.Desktop;

// desktop/build.sh starts tests/server.mjs (the real server part with the test kit) and passes its address.
var root = Environment.GetEnvironmentVariable("LB_TEST_BASE") ?? throw new InvalidOperationException("LB_TEST_BASE");
var api = root + "/auth/v1";
var plain = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false });

// The person's browser: asks the provider (the test kit) for the callback address, opens it, follows its one 302 to this machine's return.
Func<Uri, Task> Browser(string sub, bool cancel = false, Func<string, string>? tamper = null) => async url =>
{
    var callback = await plain.GetStringAsync(root + "/test/provider?url=" + Uri.EscapeDataString(url.AbsoluteUri) + "&sub=" + sub + (cancel ? "&cancel=1" : ""));
    var r = await plain.GetAsync(tamper is null ? callback : tamper(callback));
    Check(r.StatusCode == HttpStatusCode.Redirect, "the operator's callback redirects the browser");
    Check(Header(r, "Referrer-Policy") == "no-referrer", "the redirect carries no referrer");
    var page = await plain.GetAsync(r.Headers.Location!);
    Check(Header(page, "Referrer-Policy") == "no-referrer" && !(await page.Content.ReadAsStringAsync()).Contains("http"), "the loopback page loads nothing from outside");
};
async Task<string> Post(string path, object body) =>
    await (await plain.PostAsync(root + path, new StringContent(System.Text.Json.JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"))).Content.ReadAsStringAsync();

// 1. Web sign-in, Google and Apple: a signed pass, kept with its kind; check agrees.
foreach (var provider in new[] { "google", "apple" })
{
    var d = new DesktopLoginBilling(api, new MemoryPassStore());
    var ents = await d.SignInWebAsync(provider, Browser("person-a"));
    Check(ents.Count == 0 && d.PassKind == PassKind.Signed, provider + ": signed, nothing entitled");
    Check((await d.CheckAsync()).Kind == PassKind.Signed, provider + ": check says signed");
}

// 2. Cancel, a refused exchange (with its reason), and no return at all.
{
    var d = new DesktopLoginBilling(api, new MemoryPassStore());
    Check((await Fails(() => d.SignInWebAsync("google", Browser("person-a", cancel: true)))).Code == "signin_cancelled", "cancel is signin_cancelled");
    var e = await Fails(() => d.SignInWebAsync("google", Browser("person-a", tamper: cb => Regex.Replace(cb, "code=[^&]+", "code=not-a-code"))));
    Check(e.Code == "signin_failed" && e.Detail == "exchange_failed:invalid_grant", "a refused exchange says why: " + e.Detail);
    var quiet = new DesktopLoginBilling(api, new MemoryPassStore()) { ReturnTimeout = TimeSpan.FromSeconds(1) };
    Check((await Fails(() => quiet.SignInWebAsync("google", _ => Task.CompletedTask))).Code == "return_not_received", "no return is return_not_received");
    Check(!d.SignedIn && !quiet.SignedIn, "nothing kept after a failure");
}

// 3. The phone of the same account hands its contract to the signed device's own pass.
{
    var d = new DesktopLoginBilling(api, new MemoryPassStore()) { Poll = TimeSpan.FromMilliseconds(50) };
    await d.SignInWebAsync("apple", Browser("person-b"));
    var before = await d.CheckAsync();
    var phone = JsonNode.Parse(await Post("/test/phone", new { sub = "person-b" }))!["pass"]!.GetValue<string>();
    var start = await d.StartLoginAsync("Linux PC") ?? throw new Exception("a handoff was expected");
    using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20)); // a failed approval must not hold the run for the slot's 5 minutes
    var waiting = d.WaitForPassAsync(limit.Token);
    var approved = await Post("/test/approve", new { pass = phone, slotId = start.QrPayload["lbq1:".Length..] });
    Check(approved == "{}", "the phone approved: " + approved);
    await waiting;
    var after = await d.CheckAsync();
    Check(after.PassId == before.PassId && after.Kind == PassKind.Signed, "the same login, still signed");
    Check(after.Entitlements.Select(x => x.ProductId).SequenceEqual(["monthly"]), "now entitled through the phone's contract");
    Check(await d.StartLoginAsync("Linux PC") is null, "an entitled signed device offers no handoff");
    Check((await d.ProveStartAsync("https://home.example:8443", "nonce-12345", "push")).Length == 22, "a proof code");
}

// 4. An exempt account: nothing to receive.
{
    var d = new DesktopLoginBilling(api, new MemoryPassStore());
    await d.SignInWebAsync("google", Browser("exempt-person"));
    Check(await d.StartLoginAsync("Linux PC") is null, "an exempt signed device offers no handoff");
}

// 5. A refused pass is dropped; a late renewal never overwrites; the own route; no redirect followed; plain http refused.
{
    var storeA = new MemoryPassStore();
    var a = new DesktopLoginBilling(api, storeA);
    await a.SignInWebAsync("google", Browser("person-c"));
    var storeB = new MemoryPassStore();
    storeB.Write(storeA.Read()!);
    var b = new DesktopLoginBilling(api, storeB);
    await a.SignOutAsync();
    Check(!a.SignedIn, "signed out");
    Check((await Fails(() => b.CheckAsync())).Code == "pass_refused" && !b.SignedIn, "a refused copy is dropped");
    var c = new DesktopLoginBilling(api, new MemoryPassStore());
    await c.SignInWebAsync("google", Browser("person-c"));
    var kept = c.PassHeader(api + "/check");
    c.NoteResponse(api + "/x", 200, "LATE-RENEWAL", null, "Bearer some-older-pass");
    Check(c.PassHeader(api + "/check") == kept, "a renewal for an older pass is ignored");
    Check(c.PassHeader("https://evil.example/x") is null, "no pass for another origin");
    Check((await c.AuthorizedRequestAsync(root + "/api/me")).Status == 200, "own route with the pass");
    Check((await Fails(() => c.AuthorizedRequestAsync(root + "/test/redirect"))).Code == "bad_response", "a redirect is never followed");
    Check((await Fails(() => Task.FromResult(new DesktopLoginBilling("http://example.com/auth/v1", new MemoryPassStore())))).Code == "bad_request", "plain http to a real host is refused");
}

// 6. FilePassStore: a round trip, owner-only on Linux, never printed, a corrupt file throws.
{
    var dir = Path.Combine(Path.GetTempPath(), "lb-desktop-" + Guid.NewGuid().ToString("N"));
    try
    {
        var file = Path.Combine(dir, "pass");
        var fs = new FilePassStore(file);
        Check(fs.Read() is null, "nothing stored yet");
        fs.Write(new StoredPass("P", "signed", "K"));
        Check(fs.Read() == new StoredPass("P", "signed", "K"), "round trip");
        if (!OperatingSystem.IsWindows()) Check(File.GetUnixFileMode(file) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "0600");
        Check(fs.Read()!.ToString() == "StoredPass(signed)", "never printed");
        File.WriteAllText(file, "not json");
        Check((await Fails(() => Task.FromResult(fs.Read()))).Code == "pass_store_unavailable", "a corrupt file is an error, never empty");
    }
    finally { Directory.Delete(dir, true); }
}

Console.WriteLine("desktop checks: all passed");
return 0;

static async Task<LoginBillingException> Fails(Func<Task> f)
{
    try { await f(); } catch (LoginBillingException e) { return e; }
    throw new Exception("expected LoginBillingException");
}

static string? Header(HttpResponseMessage r, string name) => r.Headers.TryGetValues(name, out var v) ? v.FirstOrDefault() : null;

static void Check(bool ok, string what)
{
    if (!ok) { Console.Error.WriteLine("FAILED: " + what); Environment.Exit(1); }
    Console.WriteLine("ok: " + what);
}
