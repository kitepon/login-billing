using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

// 6b. Contract 1.22: the provider address is checked before anything opens; an unreadable record never locks the person out.
{
    var good = new[] { ("google", "https://accounts.google.com/o/oauth2/v2/auth?x=1"), ("apple", "https://appleid.apple.com/auth/authorize?x=1"), ("google", "https://accounts.google.com:443/a") };
    Check(good.All(g => DesktopLoginBilling.ProviderAddress(g.Item1, g.Item2).Host.Length > 0), "the provider's own https address is accepted");
    var bad = new[] { ("google", "http://accounts.google.com/a"), ("google", "https://accounts.google.com.evil.example/a"), ("google", "https://evil.example/a"), ("google", "https://user@accounts.google.com/a"),
        ("google", "https://accounts.google.com:8443/a"), ("google", "https://appleid.apple.com/a"), ("apple", "https://accounts.google.com/a"), ("apple", "https://appleid.apple.com./a"),
        ("google", "file:///etc/passwd"), ("google", "calc.exe"), ("google", "") };
    foreach (var (provider, address) in bad)
        Check((await Fails(() => Task.FromResult(DesktopLoginBilling.ProviderAddress(provider, address)))).Code == "signin_failed", "refused: " + provider + " " + address);
    var opened = false;
    var lure = new DesktopLoginBilling("http://127.0.0.1:1/auth/v1", new MemoryPassStore(), new FakeTransport(Reply(200, "{\"loginId\":\"x\",\"providerUrl\":\"https://evil.example/a\"}")));
    Check((await Fails(() => lure.SignInWebAsync("google", _ => { opened = true; return Task.CompletedTask; }))).Code == "signin_failed" && !opened, "a bad address from the server opens nothing");

    var dir = Path.Combine(Path.GetTempPath(), "lb-desktop-" + Guid.NewGuid().ToString("N"));
    try
    {
        var file = Path.Combine(dir, "pass");
        var fs = new FilePassStore(file);
        void Damage() { Directory.CreateDirectory(dir); File.WriteAllText(file, "not json"); }
        Damage();
        var d = new DesktopLoginBilling(api, fs);
        Check((await Fails(() => d.CheckAsync())).Code == "pass_store_unavailable" && (await Fails(() => Task.FromResult(d.SignedIn))).Code == "pass_store_unavailable", "calls nobody asked for over a damaged record: pass_store_unavailable");
        Check((await Fails(() => d.StartLoginAsync("Linux PC"))).Code == "pass_store_unavailable", "starting a phone login over a damaged record: pass_store_unavailable");
        var offline = new DesktopLoginBilling(api, fs, new FakeTransport(null)); // same origin as d (1.29: one store, one origin)
        Check((await Fails(() => offline.SignInWebAsync("google", _ => Task.CompletedTask, stopOthers: true))).Code == "pass_store_unavailable" && File.ReadAllText(file) == "not json", "stopOthers over a damaged record: refused before any request, record untouched");
        await d.SignInWebAsync("google", Browser("person-f"));
        Check(fs.Read() is { Kind: "signed" } && d.SignedIn, "a plain sign-in over a damaged record goes through and replaces it");
        Damage();
        await d.SignOutAsync();
        Check(!File.Exists(file) && !d.SignedIn, "a sign-out over a damaged record removes it");
    }
    finally { Directory.Delete(dir, true); }

    // StartLoginAsync asks the server now, though the sign-in just left an answer in this run's cache.
    var seen = new List<string>();
    var counting = new Counting(seen);
    var asker = new DesktopLoginBilling(api, new MemoryPassStore(), counting);
    await asker.SignInWebAsync("apple", Browser("person-h"));
    Check(asker.Entitlements is not null && !seen.Any(p => p.EndsWith("/check")), "the sign-in left a cached answer and no check call");
    Check(await asker.StartLoginAsync("Linux PC") is not null && seen.Any(p => p.EndsWith("/check")) && seen[^1].EndsWith("/handoff/start"), "StartLoginAsync asks check before it starts the handoff");
}

// 7. The home calls against the real home part (tests/server.mjs: createHomePart mounted at /home/v1, the operator asked in-process, its own clock).
{
    var home = root + "/home/v1";
    var d = new DesktopLoginBilling(api, new MemoryPassStore());
    await d.SignInWebAsync("apple", Browser("person-d"));
    var store = new MemoryHomeStore();
    var at = DateTimeOffset.UtcNow;
    var conn = new HomeConnection(store, d.ProveStartAsync, TimeSpan.FromDays(7), () => at);

    var first = await conn.ConnectHomeAsync(home, "desktop", setupCode: JsonNode.Parse(await plain.GetStringAsync(root + "/test/home/setup"))!["code"]!.GetValue<string>(), ticketFor: "desk-ticket-1");
    Check(first.SessionId.Length > 0 && first.State == "none" && first.ToString() == "HomeSession(none)", "first binding with the setup code: a session, nothing entitled");
    var kept = JsonNode.Parse(store.Record!)!;
    Check(kept["ticketFor"]!.GetValue<string>() == "desk-ticket-1" && kept["base"]!.GetValue<string>() == home, "the record holds the product's ticketFor and the base");
    Check(conn.HomeHeader(home + "/sessions") == "Bearer " + kept["token"]!.GetValue<string>(), "the token goes to the home origin");
    Check(conn.HomeHeader("https://evil.example/home/v1") is null && conn.HomeHeader(home.Replace("http://", "https://")) is null, "no token for another origin or scheme");
    Check((await plain.SendAsync(Req(HttpMethod.Get, home + "/sessions", conn.HomeHeader(home)))).StatusCode == HttpStatusCode.OK, "the home part knows the token");

    Check(await conn.ReproveIfDueAsync() is null, "not due right after the proof");
    at += TimeSpan.FromDays(7);
    var again = await conn.ReproveIfDueAsync() ?? throw new Exception("a reprove was due");
    Check(again.SessionId == first.SessionId, "a real reprove of the same session");
    Check(await conn.ReproveIfDueAsync() is null, "proved now: not due");
    var changed = await conn.ReproveIfDueAsync("desk-ticket-2") ?? throw new Exception("a new ticketFor is due");
    Check(JsonNode.Parse(store.Record!)!["ticketFor"]!.GetValue<string>() == "desk-ticket-2" && changed.SessionId == first.SessionId, "a new ticketFor reproves and is kept");
    Check((await Fails(() => conn.ReproveIfDueAsync(new string('x', 65)))).Code == "bad_request", "an over-long ticketFor is refused");

    // A second connect without ticketFor: the kept session is ended first, a random value is kept.
    var oldToken = JsonNode.Parse(store.Record!)!["token"]!.GetValue<string>();
    var second = await conn.ConnectHomeAsync(home, "desktop");
    var tv = JsonNode.Parse(store.Record!)!["ticketFor"]!.GetValue<string>();
    Check(Regex.IsMatch(tv, "^[A-Za-z0-9_-]{22}$") && second.SessionId != first.SessionId, "a random ticketFor kept for a new session");
    Check((await plain.SendAsync(Req(HttpMethod.Get, home + "/sessions", "Bearer " + oldToken))).StatusCode == HttpStatusCode.Unauthorized, "the earlier session was ended at the home server");

    // EndHomeSession with a live session deletes it at the server and in the store.
    var liveToken = JsonNode.Parse(store.Record!)!["token"]!.GetValue<string>();
    await conn.EndHomeSessionAsync();
    Check(store.Record is null && conn.HomeHeader(home) is null, "end: the record is gone");
    Check((await plain.SendAsync(Req(HttpMethod.Get, home + "/sessions", "Bearer " + liveToken))).StatusCode == HttpStatusCode.Unauthorized, "end: the home server forgot the session");
    await conn.EndHomeSessionAsync();

    // The person's pass ends; the home part notices at its next ticket check (the sweep, 11 minutes later by its own clock): 401, the record goes.
    await conn.ConnectHomeAsync(home, "desktop");
    var viaFacade = d.HomeConnection(new MemoryHomeStore());
    Check(await viaFacade.ReproveIfDueAsync() is null, "the facade's connection starts empty");
    await d.SignOutAsync();
    await plain.GetStringAsync(root + "/test/home/advance?ms=" + 11 * 60_000);
    var swept = await plain.GetStringAsync(root + "/test/home/sweep");
    Check(swept.Contains("session.ended"), "the sweep ended the session of the ended pass: " + swept);
    var gone = await Fails(() => conn.EndHomeSessionAsync());
    Check(gone.Status == 401 && gone.Code == "UNAUTHORIZED" && store.Record is null, "a definite 401 deletes the record");
}

// 8. What keeps the record: 503, 429, unreachable, a redirect; what deletes it: 404 at the end. Transport faked, the record kept by the product's store.
{
    const string Rec = "{\"base\":\"http://192.0.2.1:4180/home/v1\",\"token\":\"SECRET-TOKEN\",\"sessionId\":\"sid\",\"ticketFor\":\"t\",\"provedAt\":0}";
    async Task<(LoginBillingException E, bool Kept)> End(HttpResponseMessage? answer)
    {
        var store = new MemoryHomeStore { Record = Rec };
        var c = new HomeConnection(store, (_, _, _, _) => Task.FromResult("code"), transport: new FakeTransport(answer));
        var e = await Fails(() => c.EndHomeSessionAsync());
        return (e, store.Record is not null);
    }
    var r503 = await End(Reply(503, "{\"error\":\"SESSION_STORE_UNAVAILABLE\"}"));
    Check(r503.E.Code == "SESSION_STORE_UNAVAILABLE" && r503.E.Status == 503 && r503.Kept, "503 keeps the record and says why");
    var r429 = await End(Reply(429, "{\"error\":\"LOGIN_RATE_LIMITED\"}"));
    Check(r429.E.Code == "LOGIN_RATE_LIMITED" && r429.Kept, "429 keeps the record");
    var r500 = await End(Reply(500, "<html>"));
    Check(r500.E.Code == "internal" && r500.Kept, "an answer without a code is internal and keeps the record");
    var rr = await End(Reply(302, ""));
    Check(rr.E.Code == "bad_response" && rr.Kept, "a redirect is bad_response and keeps the record");
    var ru = await End(null);
    Check(ru.E.Code == "unreachable" && ru.Kept && !ru.E.ToString().Contains("SECRET-TOKEN"), "an unreachable server keeps the record; the token is in no error");
    var big = await End(Reply(200, new string('x', 70_000)));
    Check(big.E.Code == "response_too_large" && big.Kept, "an answer over 64 KB is response_too_large");
    var s404 = new MemoryHomeStore { Record = Rec };
    await new HomeConnection(s404, (_, _, _, _) => Task.FromResult("code"), transport: new FakeTransport(Reply(404, "{\"error\":\"SESSION_NOT_FOUND\"}"))).EndHomeSessionAsync();
    Check(s404.Record is null, "404 at the end deletes the record");
    var bad = new HomeConnection(new MemoryHomeStore(), (_, _, _, _) => Task.FromResult("code"), transport: new FakeTransport(null));
    Check((await Fails(() => bad.ConnectHomeAsync("ftp://home.example", "desktop"))).Code == "bad_request", "a base that is not http(s) is refused before any request");
    Check(HomeConnection.AudienceOf("https://Home.Example:8443/home/v1") == "https://home.example:8443" && HomeConnection.AudienceOf("https://home.example:443/x") == "https://home.example"
        && HomeConnection.AudienceOf("http://192.168.1.5:4180/") == "http://192.168.1.5:4180" && HomeConnection.AudienceOf("ftp://x") is null, "the audience is scheme://host[:port]");
}

// 9. Contract 1.23: a store that does not exist yet (a fresh install: no file, no folder) is "no pass", never an error.
// Each case below starts from an app folder that does not exist: <tmp>/lb-fresh-<guid>/App/login-billing/pass, nothing of it on disk.
{
    var top = Path.Combine(Path.GetTempPath(), "lb-fresh-" + Guid.NewGuid().ToString("N"));
    string Fresh(string name) => Path.Combine(top, name, "App", "login-billing", "pass");
    try
    {
        var empty = new FilePassStore(Fresh("empty"));
        Check(empty.Read() is null, "fresh: read answers no pass");
        empty.Delete();
        Check(!Directory.Exists(Path.Combine(top, "empty")), "fresh: delete succeeds and changes nothing");

        var first = new DesktopLoginBilling(api, new FilePassStore(Fresh("signin")));
        await first.SignInWebAsync("google", Browser("person-i"));
        Check(first.PassKind == PassKind.Signed && File.Exists(Fresh("signin")), "fresh: the first web sign-in keeps its pass (the first write makes the folder)");
        if (!OperatingSystem.IsWindows()) Check(File.GetUnixFileMode(Fresh("signin")) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "fresh: the new pass file is 0600");
        await first.SignOutAsync();
        Check(!File.Exists(Fresh("signin")), "the sign-out after it removes the pass");

        await new DesktopLoginBilling(api, new FilePassStore(Fresh("signout"))).SignOutAsync();
        Check(!Directory.Exists(Path.Combine(top, "signout")), "fresh: a sign-out with nothing stored succeeds and writes nothing");

        var owner = new DesktopLoginBilling(api, new FilePassStore(Fresh("home")));
        await owner.SignInWebAsync("apple", Browser("person-d"));
        var homeStore = new MemoryHomeStore();
        var s9 = await new HomeConnection(homeStore, owner.ProveStartAsync).ConnectHomeAsync(root + "/home/v1", "desktop");
        Check(s9.SessionId.Length > 0 && homeStore.Record is not null, "fresh: a home connection from a new machine (a later login of the owner)");

        if (!OperatingSystem.IsWindows())
        {
            var locked = new FilePassStore(Fresh("locked"));
            locked.Write(new StoredPass("P", "signed", "K"));
            var folder = Path.GetDirectoryName(Fresh("locked"))!;
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try { Check((await Fails(() => { locked.Delete(); return Task.CompletedTask; })).Code == "pass_store_unavailable", "a delete that fails for another reason (folder not writable) is pass_store_unavailable"); }
            finally { File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
        }
    }
    finally { if (Directory.Exists(top)) Directory.Delete(top, true); }
}

// 10. The desktop return as a real browser meets it (t5d): a request with a whole head, the close after the page, a silent spare connection.
{
    const string head = "\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: ja\r\n\r\n";
    using (var ret = new LoopbackReturn())
    {
        var u = new Uri(ret.Address);
        var waiting = ret.AwaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None);
        using var hit = new System.Net.Sockets.TcpClient();
        await hit.ConnectAsync(IPAddress.Loopback, u.Port);
        var s = hit.GetStream();
        await s.WriteAsync(Encoding.ASCII.GetBytes("GET " + u.AbsolutePath + "?result=R-10 HTTP/1.1\r\nHost: " + u.Authority + head));
        var page = Encoding.UTF8.GetString(await ReadToEnd(s));
        Check((await waiting)?.GetValueOrDefault("result") == "R-10" && page.StartsWith("HTTP/1.1 200 "), "the return takes a request with a whole head");
        await Task.Delay(200);
        Check(SendsAfterClose(hit), "the return closes without a reset (a reset can take the page from a browser that has not read it yet)");
        Check(page.Contains("<link rel=\"icon\" href=\"data:,\">"), "the page names its icon inline, so the browser asks for nothing more");
    }
    using (var ret = new LoopbackReturn())
    {
        var u = new Uri(ret.Address);
        var waiting = ret.AwaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None);
        using var spare = new System.Net.Sockets.TcpClient();
        await spare.ConnectAsync(IPAddress.Loopback, u.Port); // a browser's preconnected socket: open, silent
        using var hit = new System.Net.Sockets.TcpClient();
        await hit.ConnectAsync(IPAddress.Loopback, u.Port);
        await hit.GetStream().WriteAsync(Encoding.ASCII.GetBytes("GET " + u.AbsolutePath + "?result=R-11 HTTP/1.1\r\nHost: " + u.Authority + head));
        Check((await waiting)?.GetValueOrDefault("result") == "R-11", "a silent connection first is dropped after 5 s and the wait takes the real return");
    }
}

// 11. Contract 1.24: two instances (home and foreign) with their own base origins (127.0.0.1 and localhost, the same test server) and their own pass files.
// Start state: a temp folder that does not exist; each instance gets its own FilePassStore path in it.
{
    var top = Path.Combine(Path.GetTempPath(), "lb-two-" + Guid.NewGuid().ToString("N"));
    var foreignApi = api.Replace("127.0.0.1", "localhost");
    try
    {
        var homePath = Path.Combine(top, "home", "pass");
        var foreignPath = Path.Combine(top, "approval-box", "pass");
        var home = new DesktopLoginBilling(api, new FilePassStore(homePath));
        var foreign = new DesktopLoginBilling(foreignApi, new FilePassStore(foreignPath));
        await home.SignInWebAsync("google", Browser("person-h"));
        var homeBytes = File.ReadAllBytes(homePath);
        await foreign.SignInWebAsync("apple", Browser("person-f"));
        Check(foreign.PassKind == PassKind.Signed && File.Exists(foreignPath) && File.ReadAllBytes(homePath).SequenceEqual(homeBytes), "two instances: a sign-in of one leaves the other's pass file as it was");
        Check(home.PassHeader(foreignApi + "/check") is null && foreign.PassHeader(api + "/check") is null && foreign.PassHeader(foreignApi + "/check") is not null, "two instances: each pass goes only to its own base origin");
        await foreign.SignOutAsync();
        Check(!foreign.SignedIn && File.ReadAllBytes(homePath).SequenceEqual(homeBytes) && (await home.CheckAsync()).Kind == PassKind.Signed, "two instances: a sign-out of one leaves the other signed in");
    }
    finally { if (Directory.Exists(top)) Directory.Delete(top, true); }
}

// 12. Contract 1.29: the library keeps two instances apart itself. Start state: a temp folder that does not exist, new memory stores.
{
    var top = Path.Combine(Path.GetTempPath(), "lb-apart-" + Guid.NewGuid().ToString("N"));
    var foreignApi = api.Replace("127.0.0.1", "localhost");
    try
    {
        var path = Path.Combine(top, "pass");
        var home = new DesktopLoginBilling(api, new FilePassStore(path));
        Check(Refused(() => new DesktopLoginBilling(foreignApi, new FilePassStore(path))), "1.29: a second instance of another origin on the same pass file is refused when it is made");
        var mem = new MemoryPassStore();
        var m1 = new DesktopLoginBilling(api, mem);
        Check(Refused(() => new DesktopLoginBilling(foreignApi, mem)), "1.29: the same for one store object");
        _ = new DesktopLoginBilling(api, mem);
        Check(!home.SignedIn && !m1.SignedIn, "1.29: the same origin may make its instance again");

        // 1.30: another origin's record (another process, an earlier build) is no pass: never sent, replaced whole at sign-in, removed at sign-out.
        var other = new MemoryPassStore();
        var foreign = new StoredPass("PASS-OF-OTHER", "signed", "K-OF-OTHER", "https://other.example:443");
        other.Write(foreign);
        var seen12 = new List<string>();
        var b = new DesktopLoginBilling(api, other, new Counting(seen12));
        Check(!b.SignedIn && b.PassKind == PassKind.None && b.PassHeader(api + "/check") is null, "1.30: another origin's record reads as signed out and is not given to the own stack");
        Check((await Fails(() => b.CheckAsync())).Code == "pass_invalid" && seen12.Count == 0, "1.30: nor sent with a call");
        await b.SignInWebAsync("google", Browser("person-x"));
        Check(other.Read() is { Kind: "signed" } r && r.Pass != foreign.Pass && r.K != foreign.K && r.Origin == foreign.Origin!.Replace("https://other.example:443", "http://127.0.0.1:" + new Uri(api).Port), "1.30: a sign-in replaces it whole with its own and its origin");
        var stale = new MemoryPassStore();
        stale.Write(foreign);
        var seenOut = new List<string>();
        await new DesktopLoginBilling(api, stale, new Counting(seenOut)).SignOutAsync();
        Check(stale.Read() is null && seenOut.Count == 0, "1.30: a sign-out over it sends nothing and removes it");

        var c = new DesktopLoginBilling(api, new MemoryPassStore());
        var cStore = new MemoryPassStore();
        await new DesktopLoginBilling(api, cStore).SignInWebAsync("google", Browser("person-o"));
        var old = cStore.Read()! with { Origin = null, Kind = "store" }; // a record from before 0.18.6: no origin
        var legacy = new MemoryPassStore();
        legacy.Write(old);
        var d = new DesktopLoginBilling(api, legacy);
        Check((await d.CheckAsync()).Kind == PassKind.Signed, "1.29: a record without an origin is read and used as before");
        Check(legacy.Read()!.Origin == new Uri(api).GetLeftPart(UriPartial.Scheme) + new Uri(api).Host + ":" + new Uri(api).Port, "1.29: and carries the origin after its next write");
        _ = c;
    }
    finally { if (Directory.Exists(top)) Directory.Delete(top, true); }
}

// 8. Contract 1.31: a sign-out the person asks for always leaves the device signed out, and says whether the operator was told.
{
    const string offApi = "http://127.0.0.1:1/auth/v1";
    StoredPass Kept() => new("PASS-S", "signed", "K-S", "http://127.0.0.1:1");
    foreach (var (answer, what) in new[] { ((HttpResponseMessage?)null, "no connection"), (Reply(500, "{\"error\":\"internal\"}"), "a 500"), (Reply(429, "{\"error\":\"rate_limited\"}"), "a 429") })
    {
        var store = new MemoryPassStore();
        store.Write(Kept());
        var r = await new DesktopLoginBilling(offApi, store, new FakeTransport(answer)).SignOutAsync();
        Check(r == SignOutResult.NotDelivered && store.Read() is null, "1.31: " + what + ": signed out (no pass, K, kind or origin left), not delivered, no error");
    }
    var refusedStore = new MemoryPassStore();
    refusedStore.Write(Kept());
    Check(await new DesktopLoginBilling(offApi, refusedStore, new FakeTransport(Reply(401, "{\"error\":\"pass_refused\"}"))).SignOutAsync() == SignOutResult.Delivered && refusedStore.Read() is null, "1.31: pass_refused: delivered, signed out");
    var live = new DesktopLoginBilling(api, new MemoryPassStore());
    await live.SignInWebAsync("google", Browser("person-s"));
    Check(await live.SignOutAsync() == SignOutResult.Delivered && !live.SignedIn, "1.31: ok from the real operator: delivered, signed out");

    var during = new SignOutAnswer(503);
    var liveStore = new MemoryPassStore();
    var d = new DesktopLoginBilling(api, liveStore, during);
    await d.SignInWebAsync("google", Browser("person-s"));
    var before = liveStore.Read()!.Pass;
    during.Meanwhile = () => d.SignInWebAsync("google", Browser("person-t"));
    Check(await d.SignOutAsync() == SignOutResult.NotDelivered && d.SignedIn && liveStore.Read()!.Pass != before, "1.31: a sign-in that lands during an undelivered sign-out is left as it is");

    var stuck = new StuckStore(Kept());
    Check((await Fails(() => new DesktopLoginBilling(offApi, stuck, new FakeTransport(null)).SignOutAsync())).Code == "pass_store_unavailable" && stuck.Read() is not null, "1.31: a record that cannot be removed: pass_store_unavailable, not signed out");
}

// 12. Contract 1.34: an answer whose final address is not the base origin is refused on a product's transport too (a handler that follows redirects), and nothing is kept.
{
    const string baseApi = "https://op.example/auth/v1";
    HttpResponseMessage Foreign(string json, string pass, string host = "https://evil.example")
    {
        var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json), RequestMessage = new HttpRequestMessage(HttpMethod.Post, host + "/auth/v1/x") };
        r.Headers.TryAddWithoutValidation("Login-Billing-Pass", pass);
        return r;
    }
    async Task<string> CodeOf(Func<Task> f) { try { await f(); return "none"; } catch (LoginBillingException e) { return e.Code; } }

    var kept = new MemoryPassStore();
    kept.Write(new StoredPass("PASS-OLD", "signed", "K-F", "https://op.example:443"));
    var viaHeader = new DesktopLoginBilling(baseApi, kept, new ByPath(_ => Foreign("{\"kind\":\"signed\",\"k\":\"K-F\",\"passId\":\"P\",\"entitlements\":[]}", "PASS-PLANTED")));
    Check(await CodeOf(() => viaHeader.CheckAsync()) == "bad_response" && kept.Read()!.Pass == "PASS-OLD", "1.34: a foreign final address with a renewed-pass header: bad_response, the kept pass is not replaced");

    var bare = new MemoryPassStore();
    var takes = new ByPath(path => path switch
    {
        "handoff/start" => Own("{\"slotId\":\"s\",\"takeSecret\":\"t\",\"qrPayload\":\"q\",\"shortCode\":\"c\",\"checkNumber\":\"1\",\"expiresAt\":\"" + DateTimeOffset.UtcNow.AddMinutes(5).ToString("O") + "\"}"),
        _ => Foreign("{\"status\":\"ready\",\"pass\":\"PASS-PLANTED\"}", ""),
    });
    HttpResponseMessage Own(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json) };
    var viaBody = new DesktopLoginBilling(baseApi, bare, takes);
    await viaBody.StartLoginAsync("laptop");
    Check(await CodeOf(() => viaBody.WaitForPassAsync()) == "bad_response" && bare.Read() is null, "1.34: a foreign final address with a pass in the body: bad_response, nothing is written to the store");

    var ownKept = new MemoryPassStore();
    ownKept.Write(new StoredPass("PASS-OLD", "signed", "K-F", "https://op.example:443"));
    var own = Own("{\"kind\":\"signed\",\"k\":\"K-F\",\"passId\":\"P\",\"entitlements\":[]}");
    own.Headers.TryAddWithoutValidation("Login-Billing-Pass", "PASS-RENEWED");
    await new DesktopLoginBilling(baseApi, ownKept, new FakeTransport(own)).CheckAsync();
    Check(ownKept.Read()!.Pass == "PASS-RENEWED", "1.34: an answer from the base origin still renews the pass");

    var homeStore = new MemoryHomeStore();
    var home = new HomeConnection(homeStore, (_, _, _, _) => Task.FromResult("code"), transport: new ByPath(path => path == "login/nonce" ? Own("{\"nonce\":\"n\"}")
        : Foreign("{\"token\":\"TOKEN-PLANTED\",\"sessionId\":\"sid\",\"state\":\"none\",\"entitlements\":[]}", "", "http://evil.example")));
    Check(await CodeOf(() => home.ConnectHomeAsync("http://192.0.2.1:4180/home/v1", "desktop")) == "bad_response" && homeStore.Record is null, "1.34: the home connection refuses a foreign final address too and keeps no record");
}

// 13. Contract 1.34: the loopback listener gives one connection 5 s in all; a peer that sends a byte now and then cannot hold the wait.
{
    using var ret = new LoopbackReturn();
    var u = new Uri(ret.Address);
    var waiting = ret.AwaitAsync(TimeSpan.FromSeconds(9), CancellationToken.None);
    using var drip = new System.Net.Sockets.TcpClient();
    await drip.ConnectAsync(IPAddress.Loopback, u.Port);
    var dripping = Task.Run(async () =>
    {
        try { for (var i = 0; i < 7; i++) { await drip.GetStream().WriteAsync(new byte[] { (byte)'G' }); await Task.Delay(1000); } } catch (Exception) { }
    });
    await Task.Delay(500);
    using var hit = new System.Net.Sockets.TcpClient();
    await hit.ConnectAsync(IPAddress.Loopback, u.Port);
    await hit.GetStream().WriteAsync(Encoding.ASCII.GetBytes("GET " + u.AbsolutePath + "?result=R-13 HTTP/1.1\r\nHost: " + u.Authority + "\r\n\r\n"));
    var clock = System.Diagnostics.Stopwatch.StartNew();
    Check((await waiting)?.GetValueOrDefault("result") == "R-13" && clock.Elapsed < TimeSpan.FromSeconds(8), "1.34: a connection that drips a byte a second is dropped after 5 s in all; the real return after it is taken");
    await dripping;
}

// 14. Contract 1.34: a reason with a trailing line feed is not exposed (the pattern ends at the end of the text).
{
    var d = new DesktopLoginBilling(api, new MemoryPassStore());
    var e = await Fails(() => d.SignInWebAsync("google", async url =>
    {
        var callback = await plain.GetStringAsync(root + "/test/provider?url=" + Uri.EscapeDataString(url.AbsoluteUri) + "&sub=person-a");
        var r = await plain.GetAsync(Regex.Replace(callback, "code=[^&]+", "code=not-a-code"));
        await plain.GetAsync(Regex.Replace(r.Headers.Location!.ToString(), "reason=[^&]+", m => m.Value + "%0A"));
    }));
    Check(e.Code == "signin_failed" && e.Detail is null, "1.34: a reason with a trailing line feed is not exposed as Detail: " + e.Detail);
}

// 1.36 local form: every case of vectors/local/cases.json (the shared proof of docs/local-form.md), at the case file's `now`, with the file's test root standing in for Apple's.
{
    var dir = AppContext.BaseDirectory;
    while (!File.Exists(Path.Combine(dir, "vectors", "local", "cases.json"))) dir = Path.GetDirectoryName(dir) ?? throw new FileNotFoundException("vectors/local/cases.json");
    var cases = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "vectors", "local", "cases.json")))!;
    // The code a verifier answers: "ok", the error code, or "ok:" + the answer's values; it must equal the case's expectation.
    HashSet<int> LoopbackListeners() => System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Where(e => IPAddress.IsLoopback(e.Address)).Select(e => e.Port).ToHashSet();
string Outcome(Func<string> verify) { try { return verify(); } catch (LoginBillingException e) { return "error:" + e.Code; } }
    string Expect(JsonNode x) => x["error"] is { } er ? "error:" + er.GetValue<string>() : "ok:" + string.Join("|", ((JsonObject)x).Where(p => p.Key != "ok").Select(p => p.Key + "=" + p.Value));
    void Group(string name, IEnumerable<(string Name, string Got, string Want)> results)
    {
        var all = results.ToList();
        var bad = all.Where(r => r.Got != r.Want).ToList();
        Console.WriteLine($"local form {name}: {all.Count - bad.Count}/{all.Count} cases pass, {bad.Count(r => r.Want.StartsWith("error:"))} of {all.Count(r => r.Want.StartsWith("error:"))} refusals failed");
        foreach (var r in bad) Console.Error.WriteLine("  case differs: " + r.Name + " (" + r.Got.Split('|')[0] + " for " + r.Want.Split('|')[0] + ")");
        Check(bad.Count == 0, "1.36 local form: every " + name + " case gives its expected answer");
    }

    var a = cases["apple"]!;
    var now = DateTimeOffset.FromUnixTimeMilliseconds(a["now"]!.GetValue<long>());
    string[] Strings(JsonNode? n) => n!.AsArray().Select(x => x!.GetValue<string>()).ToArray();
    AppleRules Apple(bool sandbox) => new(Strings(a["config"]!["bundleIds"]), Strings(a["config"]!["products"]), sandbox, [X509Certificate2.CreateFromPem(a["testRoot"]!.GetValue<string>())]);
    string Tx(string jws, AppleRules r) { var t = LocalProofs.VerifyAppleTransaction(jws, r, now); return "ok:productId=" + t.ProductId + "|until=" + (t.Until?.ToUnixTimeMilliseconds().ToString() ?? "null") + "|original=" + t.Original; }
    string AppleWant(JsonNode x) => x["error"] is null ? "ok:productId=" + x["productId"] + "|until=" + (x["until"]?.ToString() ?? "null") + "|original=" + x["original"] : Expect(x);
    Group("apple", a["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(), Outcome(() => Tx(c["jws"]!.GetValue<string>(), Apple(false))), AppleWant(c["expect"]!)))
        .Append(("sandbox on", Outcome(() => Tx(a["sandboxOn"]!["jws"]!.GetValue<string>(), Apple(true))), AppleWant(a["sandboxOn"]!["expect"]!))));
    Check(Convert.ToHexString(X509Certificate2.CreateFromPem(LocalProofs.AppleRootG3Pem).GetCertHash(HashAlgorithmName.SHA256)) == "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179", "1.36 local form: the embedded root is Apple Root CA - G3");
    Check(Outcome(() => { LocalProofs.VerifyAppleTransaction(a["cases"]![0]!["jws"]!.GetValue<string>(), new AppleRules(["dev.example.app"], ["monthly"]), now); return "ok"; }) == "error:proof_invalid", "1.36 local form: the test root is not Apple's: the default root refuses the test chain");

    var p = cases["play"]!;
    var play = new PlayRules(p["config"]!["packageName"]!.GetValue<string>(), Strings(p["config"]!["products"]), p["config"]!["publicKey"]!.GetValue<string>());
    Group("play", p["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
        Outcome(() => { var r = LocalProofs.VerifyPlayPurchase(c["data"]!.GetValue<string>(), c["sig"]!.GetValue<string>(), play); return "ok:productId=" + r.ProductId + "|token=" + r.Token; }),
        c["expect"]!["error"] is null ? "ok:productId=" + c["expect"]!["productId"] + "|token=" + c["expect"]!["token"] : Expect(c["expect"]!))));

    var t = cases["tokens"]!;
    var tnow = DateTimeOffset.FromUnixTimeMilliseconds(t["now"]!.GetValue<long>());
    Check(LocalProofs.Nonce("lbl2", t["requestId"]!.GetValue<string>()) == t["requestNonce"]!.GetValue<string>(), "1.36 local form: the request nonce");
    Check(LocalProofs.Nonce("lbp2", t["requestId"]!.GetValue<string>()) == t["replyNonce"]!.GetValue<string>(), "1.36 local form: the reply nonce");
    Group("token", t["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
        Outcome(() => { var r = LocalProofs.VerifyIdentityToken(c["token"]!.GetValue<string>(), c["provider"]!.GetValue<string>(), t["jwks"]!, Strings(t["config"]!["audiences"]),
            LocalProofs.Nonce(c["use"]!.GetValue<string>() == "request" ? "lbl2" : "lbp2", t["requestId"]!.GetValue<string>()), tnow); return "ok:sub=" + r.Sub + "|iat=" + r.Iat; }),
        c["expect"]!["error"] is null ? "ok:sub=" + c["expect"]!["sub"] + "|iat=" + c["expect"]!["iat"] : Expect(c["expect"]!))));

    // The platform's chain building must not stand in for a certificate the proof does not carry: a decoy root in x5c[2], or an intermediate that did not sign the leaf.
    {
        X509Certificate2 Ca(string cn, X509Certificate2? issuer, string? oid, bool ca)
        {
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, ca && issuer is not null, 0, true));
            if (oid is not null) req.CertificateExtensions.Add(new X509Extension(new Oid(oid), [5, 0], false));
            var from = DateTimeOffset.Parse("2020-01-01T00:00:00Z");
            return issuer is null ? req.CreateSelfSigned(from, from.AddYears(20)) : req.Create(issuer, from, from.AddYears(10), RandomNumberGenerator.GetBytes(8)).CopyWithPrivateKey(key);
        }
        var caRoot = Ca("root", null, null, true); var decoy = Ca("decoy", null, null, true);
        var intA = Ca("intA", caRoot, "1.2.840.113635.100.6.2.1", true); var intB = Ca("intB", caRoot, "1.2.840.113635.100.6.2.1", true);
        var leaf = Ca("leaf", intA, "1.2.840.113635.100.6.11.1", false);
        string B64U(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string Jws(params X509Certificate2[] chain)
        {
            var body = B64U("{\"bundleId\":\"dev.example.app\",\"productId\":\"unlock\",\"originalTransactionId\":\"1\",\"environment\":\"Production\",\"signedDate\":" + now.AddDays(-1).ToUnixTimeMilliseconds() + "}");
            var input = B64U("{\"alg\":\"ES256\",\"x5c\":[" + string.Join(",", chain.Select(c => "\"" + Convert.ToBase64String(c.RawData) + "\"")) + "]}") + "." + body;
            return input + "." + Convert.ToBase64String(leaf.GetECDsaPrivateKey()!.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
        var rules = new AppleRules(["dev.example.app"], ["unlock"], false, [caRoot]);
        Check(Outcome(() => Tx(Jws(leaf, intA, caRoot), rules)).StartsWith("ok:"), "1.36 local form: a made chain leaf, intermediate, root is accepted");
        Check(Outcome(() => Tx(Jws(leaf, intA, decoy), rules)) == "error:proof_invalid", "1.36 local form: a root in x5c other than the one the chain ends in is refused");
        Check(Outcome(() => Tx(Jws(leaf, intB, caRoot), rules)) == "error:proof_invalid", "1.36 local form: an intermediate that did not sign the leaf is refused");
    }

    // 1.36 frames: the shared vectors, the length refused before any body is read, a round trip.
    var f = cases["frames"]!;
    var fkey = Base64Url.DecodeFromChars(f["key"]!.GetValue<string>());
    var fid = f["requestId"]!.GetValue<string>();
    Group("frame", f["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
        Outcome(() => "ok:plain=" + LocalWire.OpenFrame(fkey, fid, c["dir"]!.GetValue<string>(), Convert.FromBase64String(c["frame"]!.GetValue<string>()))),
        c["expect"]!["error"] is null ? "ok:plain=" + c["expect"]!["plain"] : Expect(c["expect"]!))));
    Check(LocalWire.OpenFrame(fkey, fid, "reply", LocalWire.Seal(fkey, fid, "reply", "{\"v\":1}")) == "{\"v\":1}", "1.36 local form: a sealed frame opens under its key");
    Check(Outcome(() => { LocalWire.Seal(fkey, fid, "reply", new string('x', LocalWire.MaxFrame)); return "ok"; }) == "error:frame_too_long", "1.36 local form: a frame over 16 KiB is not made");
    Check((await Fails(() => LocalWire.ReadFrameAsync(new MemoryStream([0, 0, 0x40, 1]), fkey, fid, "reply", default))).Code == "frame_too_long", "1.36 local form: a too long frame is refused from its header, before its body is read");

    // 1.36 QR: the shared vectors and make/parse.
    string QrWant(JsonNode x) => x["error"] is { } er ? "error:" + er.GetValue<string>()
        : "ok:id=" + x["id"] + "|addresses=" + string.Join(",", Strings(x["addresses"])) + "|port=" + x["port"] + "|hash=" + (x["hash"]?.ToString() ?? "null");
    Group("qr", cases["qr"]!["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
        Outcome(() => { var q = LocalWire.ParseQr(c["qr"]!.GetValue<string>()); return "ok:id=" + q.Id + "|addresses=" + string.Join(",", q.Addresses) + "|port=" + q.Port + "|hash=" + (q.Hash ?? "null"); }),
        QrWant(c["expect"]!))));
    // 1.53: IsLibraryQR is true for exactly the cases the parse takes (link and bare text) and for a handoff QR; false for a foreign text
    Check(cases["qr"]!["cases"]!.AsArray().All(c => DesktopLocal.IsLibraryQR(c!["qr"]!.GetValue<string>()) == (c["expect"]!["error"] is null))
        && DesktopLocal.IsLibraryQR("lbq1:AAAAAAAAAAAAAAAAAAAAAA") && DesktopLocal.IsLibraryQR("lbq2:AAAAAAAAAAAAAAAAAAAAAA.0123456789ABCDEF")
        && !DesktopLocal.IsLibraryQR("https://example.com/") && !DesktopLocal.IsLibraryQR("WIFI:S:home;;"), "1.53 IsLibraryQR: the join link, the bare text and a handoff QR are the library's; a foreign text is not");
    {
        var made = LocalWire.ParseQr(LocalWire.MakeQr(fid, fkey, [IPAddress.Parse("192.168.1.20"), IPAddress.Parse("fd12:3456:789a::5")], 4321, "cmEC2Iir2IofvEStNOQwW8fHv7RUhokZwRTrzm2Tz50"));
        Check(made.Id == fid && made.Key.SequenceEqual(fkey) && made.Port == 4321 && made.Addresses.Count == 2 && made.Hash is not null, "1.36 local form: a made QR is parsed back as made");
    }

    // 1.36 the one private-address rule.
    {
        var pub = new[] { "8.8.8.8", "100.64.0.1", "100.127.255.254", "169.254.1.1", "127.0.0.1", "0.0.0.0", "172.15.0.1", "172.32.0.1", "192.169.0.1", "11.0.0.1", "::1", "fe80::1", "2001:db8::1", "2606:4700::1", "::ffff:10.0.0.1", "fbff::1", "fe00::1" };
        var priv = new[] { "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255", "fc00::1", "fd12:3456:789a::5" };
        Check(LocalWire.Private(pub.Select(IPAddress.Parse)).Count == 0, "1.36 local form: no public, shared, link-local or loopback address is a private address");
        Check(LocalWire.Private(priv.Select(IPAddress.Parse)).Count == priv.Length && LocalWire.Private(priv.Select(IPAddress.Parse)).Take(6).All(x => x.AddressFamily == AddressFamily.InterNetwork), "1.36 local form: private addresses are taken, IPv4 first (0.22.1: the request takes four and logs the rest as a count)");
        Check(priv.All(x => LocalWire.IsPrivate(IPAddress.Parse(x))), "1.36 local form: every private range is private");
        Check(LocalWire.PrivateAddresses().All(LocalWire.IsPrivate), "1.36 local form: this machine's addresses chosen for listening are all private");
        Check(((FilePassStore)LocalStore.ForApp("T")).FullPath.EndsWith(Path.Combine("T", "login-billing", "local")), "1.36 local form: the local record has its own file beside the pass");
    }

    // 1.36 DesktopLocal: real sockets on 127.0.0.1 (the address source is injected, a real phone's QR names private addresses), a fake phone, a fake Google.
    {
        var rsa = RSA.Create(2048);
        string B64(byte[] b) => Base64Url.EncodeToString(b);
        var pk = rsa.ExportParameters(false);
        var jwksText = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"n\":\"" + B64(pk.Modulus!) + "\",\"e\":\"" + B64(pk.Exponent!) + "\"}]}";
        var nowSec = now.ToUnixTimeSeconds();
        var desktopClient = "desktop-client.apps.googleusercontent.com";
        var androidClient = Strings(t["config"]!["audiences"])[1];
        const string appleServices = "dev.example.app.web", appleReturn = "https://login.example.test/return"; // 1.46: the product's Services ID and the library's static return page registered on it
        string Jwt(string aud, string nonce, string sub, bool apple = false, string? kid = null, long? iat = null)
        {
            var head = B64(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"kid\":\"" + (kid ?? "k1") + "\"}"));
            var body = B64(Encoding.UTF8.GetBytes(new JsonObject { ["iss"] = apple ? "https://appleid.apple.com" : "https://accounts.google.com", ["aud"] = aud, ["sub"] = sub, ["iat"] = iat ?? nowSec - 60, ["exp"] = nowSec + 3600, ["nonce"] = nonce }.ToJsonString()));
            return head + "." + body + "." + B64(rsa.SignData(Encoding.ASCII.GetBytes(head + "." + body), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        string ReplyJson(string id, string s, string? jws = null, string? data = null, string? sig = null, string? pt = null, JsonNode? add = null)
        {
            var o = new JsonObject { ["v"] = 1, ["id"] = id, ["s"] = s };
            if (add is not null) o["add"] = add.DeepClone();
            if (jws is not null) o["jws"] = jws;
            if (data is not null) o["data"] = data;
            if (sig is not null) o["sig"] = sig;
            if (pt is not null) o["pt"] = pt;
            return o.ToJsonString();
        }

        // Google, faked: its token endpoint signs a token for the nonce the browser was sent; its public keys are the test key.
        string? authNonce = null, nonceOverride = null, signSub = "subject-A";
        Dictionary<string, string>? authQuery = null;
        var forms = new List<Dictionary<string, string>>();
        var keyFetches = 0;
        var google = new FakeHttp((req, body) =>
        {
            var host = req.RequestUri!.Host;
            if (host == "oauth2.googleapis.com")
            {
                forms.Add(body.Split('&').Select(x => x.Split('=', 2)).ToDictionary(x => Uri.UnescapeDataString(x[0]), x => Uri.UnescapeDataString(x[1])));
                return Reply(200, "{\"id_token\":\"" + Jwt(desktopClient, nonceOverride ?? authNonce!, signSub) + "\"}");
            }
            keyFetches++;
            return host is "www.googleapis.com" or "appleid.apple.com" ? Reply(200, jwksText) : Reply(404, "{}");
        });
        // Apple, faked (1.46): the static return page passes what Apple put in the fragment to the loopback by POST; its keys are the test key. appleSub: the Apple account that signs in.
        string appleSub = "iphone-sub";
        Dictionary<string, string>? appleQuery = null;
        string? appleUrl = null;
        Dictionary<string, string> QueryOf(Uri u) => u.Query.TrimStart('?').Split('&').Select(x => x.Split('=', 2)).ToDictionary(x => Uri.UnescapeDataString(x[0]), x => Uri.UnescapeDataString(x[1]));
        // What the page does: POST the fields to http://127.0.0.1:<port>/<path token>, both read from state ("<token>.<port>"). `to` overrides the address; the answer is returned.
        async Task<HttpResponseMessage> PagePost(Dictionary<string, string> q, Dictionary<string, string> fields, string? to = null, string? type = "application/x-www-form-urlencoded")
        {
            var dot = q["state"].LastIndexOf('.');
            using var body = new StringContent(string.Join("&", fields.Select(f => Uri.EscapeDataString(f.Key) + "=" + Uri.EscapeDataString(f.Value))), Encoding.ASCII, type ?? "text/plain");
            return await plain.PostAsync(to ?? "http://127.0.0.1:" + q["state"][(dot + 1)..] + "/" + q["state"][..dot], body);
        }
        // The status a request is answered with (0: the connection is refused, the listener having closed on it).
        async Task<int> Code(Func<Task<HttpResponseMessage>> send) { try { return (int)(await send()).StatusCode; } catch (HttpRequestException) { return 0; } }
        // The person's browser: opens Google's or Apple's address, then the provider sends it back to the loopback return.
        async Task OpenBrowser(Uri u)
        {
            if (u.Host == "appleid.apple.com")
            {
                appleQuery = QueryOf(u);
                appleUrl = u.AbsoluteUri;
                var page = await PagePost(appleQuery, new() { ["id_token"] = Jwt(appleServices, appleQuery["nonce"], appleSub, apple: true), ["state"] = appleQuery["state"] });
                Check(page.StatusCode == HttpStatusCode.OK, "1.46 local form: the loopback takes the page's POST");
                return;
            }
            authQuery = QueryOf(u);
            authNonce = authQuery["nonce"];
            Check(u.Host == "accounts.google.com", "1.36 local form: the browser is sent to Google");
            await plain.GetAsync(authQuery["redirect_uri"] + "?code=authcode&state=" + Uri.EscapeDataString(authQuery["state"]));
        }
        var config = new LocalConfig([.. Strings(t["config"]!["audiences"]), appleServices], desktopClient, Apple(false), play, AppleServicesId: appleServices, AppleReturnUrl: appleReturn);
        DesktopLocal NewLocal(IPassStore? st = null, Func<IReadOnlyList<IPAddress>>? addresses = null, LocalKeyholes? kh = null) =>
            new(config, st ?? new MemoryPassStore(), google) { Clock = () => now, Addresses = addresses ?? (() => [IPAddress.Loopback]), ReturnTimeout = TimeSpan.FromSeconds(10), KeyholeSetup = kh };

        // The QR as the phone reads it; here by hand, since the loopback address would be refused by a real phone's check.
        (string Id, byte[] Key, int Port, string? Hash) QrOf(string qr)
        {
            if (qr.StartsWith(LocalWire.JoinPrefix, StringComparison.Ordinal)) qr = qr[(qr.IndexOf('#') + 1)..]; // 1.49: the join link's fragment is the lbq4 text
            var o = JsonNode.Parse(Base64Url.DecodeFromChars(qr.AsSpan(5)))!;
            return (o["id"]!.GetValue<string>(), Base64Url.DecodeFromChars(o["k"]!.GetValue<string>()), o["p"]!.GetValue<int>(), o["h"]?.GetValue<string>());
        }
        // Connects like the phone: sends the sealed open at once, reads the hello, sends `reply` sealed (the key given, default the QR's, seals open and reply), reads what comes back (null: the desktop dropped it).
        async Task<(string? Hello, string? Back)> Phone(string qr, string? reply, byte[]? key = null)
        {
            var (id, k, port, _) = QrOf(qr);
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, port);
            var s = c.GetStream();
            using var limit = new CancellationTokenSource(5000);
            string hello;
            try
            {
                await s.WriteAsync(LocalWire.Seal(key ?? k, id, "open", "{\"v\":1}"), limit.Token);
                hello = await LocalWire.ReadFrameAsync(s, k, id, "hello", limit.Token);
            }
            catch (Exception e) when (e is EndOfStreamException or IOException) { return (null, null); }
            if (reply is not null) await s.WriteAsync(LocalWire.Seal(key ?? k, id, "reply", reply), limit.Token);
            try { return (hello, await LocalWire.ReadFrameAsync(s, k, id, "taken", limit.Token)); }
            catch (Exception e) when (e is EndOfStreamException or IOException) { return (hello, null); }
        }
        // A reply that never comes must fail the run, not hold it for the 10 minutes.
        Task<LocalPaid> Wait(LocalRequest r) => r.AwaitPaidAsync(new CancellationTokenSource(15000).Token);
        async Task<bool> Refuses(int port)
        {
            try { using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, port); return false; }
            catch (SocketException) { return true; }
        }
        var play0 = p["cases"]![0]!;
        var apple0 = a["cases"]![0]!;
        string AppleJws() => apple0["jws"]!.GetValue<string>();
        const string Taken = "{\"v\":1,\"taken\":true}";

        // The good path, Google: Android phone (Play proof) and pt; hello carries the token whose hash is in the QR.
        {
            var kept = new MemoryPassStore();
            var local = NewLocal(kept);
            using var req = await local.MakeRequestAsync("google", OpenBrowser);
            var (id, _, port, hash) = QrOf(req.Qr);
            Check(forms.Count == 1 && !forms[0].ContainsKey("client_secret") && forms[0].Keys.Order().SequenceEqual(["client_id", "code", "code_verifier", "grant_type", "redirect_uri"]), "1.36 local form: Google's token call sends no client secret");
            Check(authQuery!["scope"] == "openid" && authQuery["code_challenge_method"] == "S256" && authQuery["client_id"] == desktopClient && authQuery["redirect_uri"].StartsWith("http://127.0.0.1:")
                && authQuery["code_challenge"] == B64(SHA256.HashData(Encoding.ASCII.GetBytes(forms[0]["code_verifier"]))) && forms[0]["redirect_uri"] == authQuery["redirect_uri"],
                "1.36 local form: Google's flow for desktop apps: loopback, PKCE S256, scope openid");
            Check(authNonce == LocalProofs.Nonce("lbl2", id), "1.36 local form: the Google token is made for nonce lbl2|id");
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "google", data: play0["data"]!.GetValue<string>(), sig: play0["sig"]!.GetValue<string>(), pt: Jwt(androidClient, LocalProofs.Nonce("lbp2", id), "subject-A")));
            var paid = await waiting;
            var (hello, back) = await phone;
            var tok = JsonNode.Parse(hello!)!["t"]!.GetValue<string>();
            Check(hash == B64(SHA256.HashData(Encoding.UTF8.GetBytes(tok))) && LocalProofs.VerifyIdentityToken(tok, "google", JsonNode.Parse(jwksText)!, [desktopClient], LocalProofs.Nonce("lbl2", id), now).Sub == "subject-A", "1.36 local form: the hello carries the device's own token, whose hash is the QR's");
            Check(back == Taken, "1.36 local form: the phone is answered with a sealed taken");
            Check(paid == new LocalPaid("monthly", DateTimeOffset.FromUnixTimeSeconds(nowSec - 60).AddDays(31), "google"), "1.36 local form: a Play proof counts 31 days from pt's iat");
            Check(await Refuses(port), "1.36 local form: the listener is closed once a reply is taken");
            Check(local.PaidUntil() == paid && local.SignedInProvider == "google" && keyFetches == 1, "1.36 local form: kept and checked again (Google's keys fetched once)");
            Check(local.KeptSignIn() == new LocalSignIn("google", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("google:subject-A")))) && !local.KeptSignIn()!.ToString().Contains("subject-A"), "1.48 11.10 local form: the kept sign-in reads as provider and account hash, never the subject");
            Check(Outcome(() => { local.Accept(new LocalReply(id, "google")); return "ok"; }) == "error:request_gone", "1.36 local form: a second reply finds no open request");
            local.Clock = () => paid.Until!.Value.AddSeconds(1);
            Check(local.PaidUntil() is null, "1.36 local form: a Play proof ends with its period");
            local.Clock = () => now;
            local.SignOutLocal();
            Check(local.PaidUntil() is null && local.SignedInProvider is null && kept.Read() is null, "1.36 local form: sign-out removes what is kept");
            Check(local.KeptSignIn() is null, "1.48 11.10 local form: signed out, no kept sign-in");
        }

        // Apple, from an iPhone to a device that is not Apple's (1.46): the device signed in with Apple itself, its token in the hello and its hash in the QR; pt is the iPhone's, of the same subject; the proof's own end.
        {
            var kept = new MemoryPassStore();
            var local = NewLocal(kept);
            using var req = await local.MakeRequestAsync("apple", OpenBrowser);
            var (id, _, _, hash) = QrOf(req.Qr);
            Check(appleQuery!["nonce"] == LocalProofs.Nonce("lbl2", id), "1.46 local form: the Apple token is made for nonce lbl2|id");
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true)));
            var paid = await waiting;
            var (hello, back) = await phone;
            var tok = JsonNode.Parse(hello!)!["t"]!.GetValue<string>();
            Check(hash == B64(SHA256.HashData(Encoding.UTF8.GetBytes(tok))) && LocalProofs.VerifyIdentityToken(tok, "apple", JsonNode.Parse(jwksText)!, [appleServices], LocalProofs.Nonce("lbl2", id), now).Sub == "iphone-sub" && back == Taken,
                "1.46 local form: the hello of an Apple request carries the device's own Apple token, whose hash is the QR's; taken");
            Check(paid == new LocalPaid("monthly", DateTimeOffset.FromUnixTimeMilliseconds(1797552000000), "apple") && local.SignedInProvider == "apple", "1.36 local form: Apple's proof ends at its own date; the device's Apple sign-in is kept");
            local.Clock = () => DateTimeOffset.FromUnixTimeMilliseconds(1797552000000).AddSeconds(1);
            Check(local.PaidUntil() is null, "1.36 local form: an Apple proof ends with its own date");
        }

        // An iPhone signed in with Google answering a Google request: pt follows the hello, the Apple proof's own end counts.
        {
            var local = NewLocal();
            using var req = await local.MakeRequestAsync("google", OpenBrowser);
            var id = QrOf(req.Qr).Id;
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt(androidClient, LocalProofs.Nonce("lbp2", id), "subject-A")));
            var paid = await waiting;
            await phone;
            Check(paid == new LocalPaid("monthly", DateTimeOffset.FromUnixTimeMilliseconds(1797552000000), "apple"), "1.36 local form: an Apple proof with a Google pt ends at the proof's own date");
        }

        // Another account: refused, and the phone gets no taken.
        {
            var local = NewLocal();
            using var req = await local.MakeRequestAsync("google", OpenBrowser);
            var id = QrOf(req.Qr).Id;
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt(androidClient, LocalProofs.Nonce("lbp2", id), "someone-else")));
            var e = await Fails(() => waiting);
            Check(e.Code == "other_account" && e.Message == "other_account" && (await phone).Back is null && local.PaidUntil() is null, "1.36 local form: another Google account is other_account; nothing kept, no taken");
        }

        // 1.52 (0.22.3): "start here" on a device in no entry: the request's own sign-in is kept with no second browser, and the request ends
        {
            var opened = 0;
            Task Counted(Uri u) { opened++; return OpenBrowser(u); }
            var keeper = NewLocal();
            var req = await keeper.MakeRequestAsync("google", Counted);
            var waiting = req.AwaitPaidAsync();
            var before = keeper.KeptSignIn();
            req.KeepSignIn();
            var after = keeper.KeptSignIn();
            Check(before is null && after?.Provider == "google" && opened == 1 && (await Fails(() => waiting)).Code == "request_gone" && Outcome(() => { req.KeepSignIn(); return "ok"; }) == "error:request_gone", "1.52 local form: KeepSignIn keeps the request's sign-in with no second browser, ends the request, and is request_gone after");
        }

        // 0.22.1 (contract 1.50): one listener serves every address of the request; a connection to another local address is closed before anything; more than four is logged as a count.
        {
            async Task<bool> HelloOver(IPAddress at, LocalRequest r)
            {
                var (qid, qkey, qport, _) = QrOf(r.Qr);
                try
                {
                    using var tcp = new TcpClient(at.AddressFamily);
                    await tcp.ConnectAsync(at, qport);
                    var st = tcp.GetStream();
                    st.ReadTimeout = 3000;
                    await st.WriteAsync(LocalWire.Seal(qkey, qid, "open", "{\"v\":1}"));
                    _ = await LocalWire.ReadFrameAsync(st, qkey, qid, "hello", new CancellationTokenSource(3000).Token);
                    return true;
                }
                catch (Exception) { return false; }
            }
            // 0.22.2 (1.51): Indivilia's Linux PC: four Docker bridges listed before the LAN; the LAN address must be in the QR
            (IPAddress, string) F(string a, string n) => (IPAddress.Parse(a), n);
            var docker = new[] { F("172.22.0.1", "br-1a2b3c"), F("172.18.0.1", "docker0"), F("172.23.0.1", "br-4d5e6f"), F("172.19.0.1", "veth01"), F("192.168.1.5", "enp46s0") };
            Check(LocalWire.ByReach(docker, new HashSet<IPAddress> { IPAddress.Parse("192.168.1.5") })[0].ToString() == "192.168.1.5" && LocalWire.ByReach(docker, new HashSet<IPAddress>())[0].ToString() == "192.168.1.5", "0.22.2 local form: five addresses with the LAN last: the LAN comes first (by the route, and by the names when no route is told)");
            Check(string.Join(",", LocalWire.ByReach([F("fd00::1", "en0"), F("192.168.1.9", "en0"), F("10.0.0.2", "utun3")], new HashSet<IPAddress> { IPAddress.Parse("10.0.0.2") })) == "10.0.0.2,192.168.1.9,fd00::1", "0.22.2 local form: the route's address first, virtual last, IPv4 before IPv6");
            var fiveLines = new List<string>();
            var fiveLan = new DesktopLocal(config, new MemoryPassStore(), google) { Clock = () => now, Addresses = () => LocalWire.ByReach([F("10.0.0.22", "br-1"), F("10.0.0.18", "docker0"), F("10.0.0.23", "br-2"), F("10.0.0.19", "veth0"), F("127.0.0.1", "enp46s0")], new HashSet<IPAddress> { IPAddress.Loopback }), ReturnTimeout = TimeSpan.FromSeconds(10), Log = fiveLines.Add };
            using var fiveLanReq = await fiveLan.MakeRequestAsync("google", OpenBrowser);
            var lanQr = JsonNode.Parse(Base64Url.DecodeFromChars(fiveLanReq.Qr.AsSpan(5)))!["a"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
            Check(lanQr.Count == 4 && lanQr[0] == "127.0.0.1" && await HelloOver(IPAddress.Loopback, fiveLanReq) && fiveLines.SequenceEqual(["login-billing local: 1 private addresses left out of the QR (at most 4)"]), "0.22.2 local form: the LAN (here 127.0.0.1) is in the QR and served; the bridge left out is a count in the log");
            using var both = await NewLocal(addresses: () => [IPAddress.Loopback, IPAddress.IPv6Loopback]).MakeRequestAsync("google", OpenBrowser);
            var bothQr = JsonNode.Parse(Base64Url.DecodeFromChars(both.Qr.AsSpan(5)))!;
            Check(bothQr["a"]!.AsArray().Count == 2 && await HelloOver(IPAddress.IPv6Loopback, both) && await HelloOver(IPAddress.Loopback, both), "0.22.1 local form: two addresses are both in the QR and both served by one listener");
            using var one = await NewLocal(addresses: () => [IPAddress.IPv6Loopback]).MakeRequestAsync("google", OpenBrowser);
            Check(await HelloOver(IPAddress.IPv6Loopback, one) && !await HelloOver(IPAddress.Loopback, one), "0.22.1 local form: a connection to a local address that is not the request's is closed before anything");
            var lines = new List<string>();
            var five = new DesktopLocal(config, new MemoryPassStore(), google) { Clock = () => now, Addresses = () => [.. Enumerable.Range(1, 5).Select(i => IPAddress.Parse("127.0.0." + i))], ReturnTimeout = TimeSpan.FromSeconds(10), Log = lines.Add };
            using var fiveReq = await five.MakeRequestAsync("google", OpenBrowser);
            Check(JsonNode.Parse(Base64Url.DecodeFromChars(fiveReq.Qr.AsSpan(5)))!["a"]!.AsArray().Count == 4 && lines.SequenceEqual(["login-billing local: 1 private addresses left out of the QR (at most 4)"]), "0.22.1 local form: more than four addresses: four in the QR and the rest logged as a count, no address");
        }

        // 1.47 section 10, 1.48 K1 and K2: the hello carries k and r when the part has keyholes, and h covers them; a parent phone's add in the reply is checked and exposed as request.Add, behind a pt made with the add's nonce, and ignored when it is not for this key and role or does not verify.
        {
            const string khApp = "dev.example.app";
            var dk = new DeviceKeys(new MemoryDeviceKeyStore());
            var myPub = await dk.ForAccountAsync("google", "subject-A");
            using var parent = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var nowMs = now.ToUnixTimeMilliseconds();
            var kh = new LocalKeyholes(khApp, dk);
            string? SignerOf(JsonNode? n) { try { return n?["signer"]?.GetValue<string>(); } catch (Exception) { return null; } }
            // The pt of an honest phone: the add's nonce when the reply carries an add with a signer, else the plain one.
            Func<string, string> Honest(JsonNode? addNode, string sub = "subject-A") => id => Jwt(androidClient, SignerOf(addNode) is { } sg && Keyholes.IsPoint(sg) ? Keyholes.AddNonce(id, sg) : LocalProofs.Nonce("lbp2", id), sub);
            Func<string, string> Plain(string sub = "subject-A") => id => Jwt(androidClient, LocalProofs.Nonce("lbp2", id), sub);
            // pt: how the phone makes its token (null: it sends none, only for a "none" reply).
            async Task<(LocalRequest Req, JsonNode Hello, string Outcome, string? Hash)> KhRun(LocalKeyholes? setup, bool none, JsonNode? addNode, Func<string, string>? pt = null, bool noPt = false, bool handOver = false)
            {
                var local = NewLocal(kh: setup);
                var req = await local.MakeRequestAsync("google", OpenBrowser, handOver: handOver);
                var (id, _, _, hash) = QrOf(req.Qr);
                var waiting = Wait(req);
                var token = noPt ? null : (pt ?? Honest(addNode))(id);
                var phone = Phone(req.Qr, none ? ReplyJson(id, "none", pt: token, add: addNode) : ReplyJson(id, "apple", jws: AppleJws(), pt: token, add: addNode));
                string outcome;
                try { outcome = (await waiting).ProductId; } catch (LoginBillingException e) { outcome = e.Code; }
                return (req, JsonNode.Parse((await phone).Hello!)!, outcome, hash);
            }
            var good = Keyholes.SignAdd(parent, khApp, myPub, "child", nowMs);

            var plainRun = await KhRun(null, false, null);
            Check(!plainRun.Hello.AsObject().ContainsKey("k") && !plainRun.Hello.AsObject().ContainsKey("r") && plainRun.Req.Add is null && plainRun.Outcome == "monthly", "1.47 local form: a request without keyholes sends no k and no r");
            Check(plainRun.Hash == Keyholes.HelloHash(plainRun.Hello["t"]!.GetValue<string>(), null, null) && plainRun.Hash == B64(SHA256.HashData(Encoding.UTF8.GetBytes(plainRun.Hello["t"]!.GetValue<string>()))), "1.48 K2 local form: with no k the QR's h covers the token alone");
            var fresh = new DeviceKeys(new MemoryDeviceKeyStore());
            var noKey = await KhRun(new LocalKeyholes(khApp, fresh), false, good.ToJson());
            Check(noKey.Hello["k"]?.GetValue<string>() == fresh.Pub && noKey.Hello["r"]?.GetValue<string>() == "child" && noKey.Req.Add is null && noKey.Outcome == "monthly", "1.48 (11.2) local form: keyholes with no key yet: the request makes the key of its sign-in's account and sends it (an add for another key is ignored)");
            var broken = await KhRun(new LocalKeyholes(khApp, new DeviceKeys(new BrokenKeyStore())), false, null);
            Check(!broken.Hello.AsObject().ContainsKey("k") && broken.Req.Add is null && broken.Outcome == "monthly", "1.48 (11.2) local form: a key store that fails at the switch leaves the request without k; the sign-in and the paid check go on");
            var withKh = await KhRun(kh, false, good.ToJson());
            var helloT = withKh.Hello["t"]!.GetValue<string>();
            Check(withKh.Hello["v"]!.GetValue<int>() == 1 && withKh.Hello["k"]?.GetValue<string>() == myPub && withKh.Hello["r"]?.GetValue<string>() == "child" && helloT.Length > 0, "1.47 local form: with keyholes the hello carries k (own pub) and r (role) besides v and t");
            Check(withKh.Hash == Keyholes.HelloHash(helloT, myPub, "child") && withKh.Hash == B64(SHA256.HashData(Encoding.UTF8.GetBytes(helloT + "|" + myPub + "|child"))) && withKh.Hash != Keyholes.HelloHash(helloT, null, null), "1.48 K2 local form: with k and r the QR's h covers token | k | r");
            Check(withKh.Outcome == "monthly" && withKh.Req.Add == good, "1.47 local form: a valid add is exposed on the request after AwaitPaidAsync, the paid result as before (its pt made with the add's nonce)");
            var withNone = await KhRun(kh, true, good.ToJson());
            Check(withNone.Outcome == "not_paid" && withNone.Req.Add == good, "1.48 K1 local form: a none reply with the same account's pt made with the add's nonce ends not_paid and keeps the add");
            var noAdd = await KhRun(kh, false, null);
            Check(noAdd.Outcome == "monthly" && noAdd.Req.Add is null, "1.47 local form: a reply with no add leaves Add null");

            // 1.48 K1: a stranger who holds only the QR answers none with a self-signed add and no pt: not_paid, no add. Every other pt that is not the same account's, with this add's nonce, is no proof either.
            var strangerAdd = Keyholes.SignAdd(stranger, khApp, myPub, "child", nowMs).ToJson();
            var k1 = await KhRun(kh, true, strangerAdd, noPt: true);
            Check(k1.Outcome == "not_paid" && k1.Req.Add is null, "1.48 K1 local form: a stranger's none reply with a self-signed add and no pt: not_paid and no add");
            var k1None = await KhRun(kh, true, good.ToJson(), noPt: true);
            Check(k1None.Outcome == "not_paid" && k1None.Req.Add is null, "1.48 K1 local form: a none reply with an add and no pt: no add");
            foreach (var (what, make) in new (string, Func<string, string>)[]
            {
                ("the plain nonce", Plain()),
                ("the nonce of another signer", id => Jwt(androidClient, Keyholes.AddNonce(id, Keyholes.PublicKey(stranger)), "subject-A")),
                ("another request's nonce", id => Jwt(androidClient, Keyholes.AddNonce("other-request", good.Signer), "subject-A")),
                ("another subject", Honest(good.ToJson(), "someone-else")),
                ("an audience that is not the product's", id => Jwt("stranger-client", Keyholes.AddNonce(id, good.Signer), "subject-A")),
                ("a token that is not the request's provider", id => Jwt("dev.example.app", Keyholes.AddNonce(id, good.Signer), "subject-A", apple: true)),
                ("a token that is not a token", id => "not.a.token"),
            })
            {
                var r = await KhRun(kh, true, good.ToJson(), make);
                Check(r.Outcome == "not_paid" && r.Req.Add is null, "1.48 K1 local form: a none reply whose pt has " + what + " keeps no add, and the result stays not_paid");
            }
            var noKeyholes = await KhRun(null, true, good.ToJson());
            Check(noKeyholes.Outcome == "not_paid" && noKeyholes.Req.Add is null, "1.48 K1 local form: a device without keyholes keeps no add from a none reply");
            // A paid reply carrying an add whose pt has the plain nonce is refused; with the add's nonce it is paid and keeps the add.
            var plainPt = await KhRun(kh, false, good.ToJson(), Plain());
            Check(plainPt.Outcome == "other_request" && plainPt.Req.Add is null, "1.48 K1 local form: a paid reply carrying an add whose pt has the plain nonce is refused (other_request)");
            var otherSigner = await KhRun(kh, false, good.ToJson(), id => Jwt(androidClient, Keyholes.AddNonce(id, Keyholes.PublicKey(stranger)), "subject-A"));
            Check(otherSigner.Outcome == "other_request" && otherSigner.Req.Add is null, "1.48 K1 local form: a paid reply whose pt names another signer than the add's is refused (other_request)");
            var addNoPt = await KhRun(kh, false, good.ToJson(), noPt: true);
            Check(addNoPt.Outcome == "proof_invalid" && addNoPt.Req.Add is null, "1.48 K1 local form: a paid reply with no pt is proof_invalid, an add or not");
            var junkSigner = JsonNode.Parse((good with { Signer = good.Signer + "A" }).ToJson().ToJsonString())!;
            var junk = await KhRun(kh, false, junkSigner, Plain());
            Check(junk.Outcome == "monthly" && junk.Req.Add is null, "1.48 K1 local form: an add whose signer is no canonical point is checked with the plain nonce, and kept never");

            foreach (var (what, bad) in new (string, JsonNode)[]
            {
                ("an add naming another key", Keyholes.SignAdd(parent, khApp, Keyholes.PublicKey(stranger), "child", nowMs).ToJson()),
                ("an add naming another role", Keyholes.SignAdd(parent, khApp, myPub, "parent", nowMs).ToJson()),
                ("an add whose signature does not verify", (good with { Issued = nowMs + 1 }).ToJson()),
                ("an add signed for another app", Keyholes.SignAdd(parent, "other.app", myPub, "child", nowMs).ToJson()),
                ("an add that is malformed", new JsonObject { ["key"] = myPub, ["role"] = 7 }),
                ("an add that is not an object", JsonValue.Create("x")),
            })
                foreach (var none in new[] { false, true })
                {
                    var r = await KhRun(kh, none, bad);
                    Check(r.Outcome == (none ? "not_paid" : "monthly") && r.Req.Add is null, "1.47 local form: " + what + " is ignored (" + (none ? "none" : "paid") + " result unchanged, Add null)");
                }
            Check(new LocalReply("i", "apple", Add: good).ToString() == "LocalReply(apple)" && LocalReply.Parse(ReplyJson("i", "none", add: good.ToJson())).Add == good && LocalReply.Parse(ReplyJson("i", "none", add: JsonValue.Create("x"))).Add is null, "1.47 local form: the reply parses its add (a bad one as none) and never prints it");
            // 1.49: the QR is the join link of the keyholes' app id, the lbq4 text in its fragment
            Check(handedQrIsLink(await NewLocal(kh: kh).MakeRequestAsync("google", OpenBrowser)) && LocalWire.JoinLink("dev.example.app", "lbq4:x") == "https://login-billing.kitepon.dev/join/dev.example.app#lbq4:x" && LocalWire.JoinLink("app id with spaces", "lbq4:x") == "lbq4:x" && LocalWire.JoinLink(null, "lbq4:x") == "lbq4:x", "1.49 local form: the QR is the join link of the app id, the lbq4 text in its fragment");
            static bool handedQrIsLink(LocalRequest r) { using (r) return r.Qr.StartsWith("https://login-billing.kitepon.dev/join/dev.example.app#lbq4:", StringComparison.Ordinal); }
            // 1.49: the hello asks for child; parent only with handOver (the person's choice), and h covers it
            var handed = await KhRun(kh, false, null, handOver: true);
            Check(handed.Hello["r"]?.GetValue<string>() == "parent" && handed.Hash == Keyholes.HelloHash(handed.Hello["t"]!.GetValue<string>(), myPub, "parent"), "1.49 local form: a hand-over request's hello asks for parent (h covers it)");

            // 1.48 (11.2): the library binds the key to each sign-in it makes. A request after a sign-in of another account carries the new account's key, and the leave ran once, with the old key still the signer.
            {
                var dk2 = new DeviceKeys(new MemoryDeviceKeyStore());
                var pubA = await dk2.ForAccountAsync("google", "subject-A");
                var leaves = 0;
                string? leaverKey = null;
                var kh2 = new LocalKeyholes(khApp, dk2, () => { leaves++; leaverKey = dk2.Pub; return Task.CompletedTask; });
                var same = await KhRun(kh2, false, null);
                Check(same.Hello["k"]?.GetValue<string>() == pubA && leaves == 0, "1.48 (11.2) local form: the same account's request keeps its key and never leaves");
                signSub = "subject-B";
                var other = await KhRun(kh2, false, null, Plain("subject-B"));
                signSub = "subject-A";
                var pubB = dk2.Pub;
                Check(other.Outcome == "monthly" && pubB != pubA && other.Hello["k"]?.GetValue<string>() == pubB && leaves == 1 && leaverKey == pubA, "1.48 (11.2) local form: a request after another account's sign-in carries the new account's key, and leave ran once with the old key");
                Check(other.Hash == Keyholes.HelloHash(other.Hello["t"]!.GetValue<string>(), pubB, "child"), "1.48 K2 local form: h covers the new account's key");
                // signInLocal binds as well.
                signSub = "subject-C";
                await NewLocal(kh: kh2).SignInLocalAsync("google", OpenBrowser);
                var pubC = dk2.Pub;
                Check(pubC != pubB && pubC != pubA && leaves == 2 && leaverKey == pubB, "1.48 (11.2) local form: signInLocal of another account leaves with the old key and makes the new account's key");
                await NewLocal(kh: kh2).SignInLocalAsync("google", OpenBrowser);
                signSub = "subject-A";
                Check(dk2.Pub == pubC && leaves == 2, "1.48 (11.2) local form: signInLocal of the same account keeps the key and never leaves");
                // No leave given: the old key is deleted with no server call, and the new account has a new key.
                var dk3 = new DeviceKeys(new MemoryDeviceKeyStore());
                var pub3 = await dk3.ForAccountAsync("google", "someone-else");
                var bare = await KhRun(new LocalKeyholes(khApp, dk3), false, null);
                Check(bare.Outcome == "monthly" && dk3.Pub != pub3 && bare.Hello["k"]?.GetValue<string>() == dk3.Pub, "1.48 (11.2) local form: with no leave given another account's key is deleted and a new one made");
            }
        }

        // A connection that does not open is dropped and the listener waits on; a length over 16 KiB likewise; then a good phone is taken.
        {
            var local = NewLocal();
            using var req = await local.MakeRequestAsync("apple", OpenBrowser);
            var (id, k, port, _) = QrOf(req.Qr);
            var waiting = Wait(req);
            Check((await Phone(req.Qr, ReplyJson(id, "none"), RandomNumberGenerator.GetBytes(16))).Back is null, "1.36 local form: an open sealed under another key is dropped, and no hello is sent");
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, port);
                var s = c.GetStream();
                await s.WriteAsync(LocalWire.Seal(k, id, "open", "{\"v\":1}"));
                await LocalWire.ReadFrameAsync(s, k, id, "hello", default);
                await s.WriteAsync(new byte[] { 0, 0, 0x40, 1 });
                var eof = false;
                try { eof = await s.ReadAsync(new byte[1]) == 0; } catch (IOException) { eof = true; }
                Check(eof, "1.36 local form: a frame over 16 KiB is dropped before its body");
            }
            using (var c = new TcpClient()) { await c.ConnectAsync(IPAddress.Loopback, port); } // a connection that only goes away
            // The open frame comes first: a reply sent with no open is dropped, and no hello was sent to it.
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, port);
                var s = c.GetStream();
                await s.WriteAsync(LocalWire.Seal(k, id, "reply", ReplyJson(id, "none")));
                var got = -1;
                try { got = await s.ReadAsync(new byte[1]); } catch (IOException) { got = 0; }
                Check(got == 0, "1.36 local form: a connection that sends a reply and no open is dropped without a hello");
            }
            Check(!waiting.IsCompleted, "1.36 local form: the listener waits on after dropped connections");
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true)));
            Check((await waiting).ProductId == "monthly" && (await phone).Back == Taken, "1.36 local form: a good reply after dropped ones is taken");
            Check(await Refuses(port), "1.36 local form: a second reply finds the listener closed");
        }

        // 8 connections that say nothing hold every slot until their open is due (here 300 ms, 5 s in use); then they are dropped and the good phone gets in.
        {
            var local = NewLocal();
            local.OpenTimeout = TimeSpan.FromMilliseconds(300);
            using var req = await local.MakeRequestAsync("apple", OpenBrowser);
            var (id, _, port, _) = QrOf(req.Qr);
            var silent = new List<TcpClient>();
            for (var i = 0; i < 8; i++) { var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, port); silent.Add(c); }
            var dropped = 0;
            foreach (var c in silent)
            {
                using var limit = new CancellationTokenSource(3000);
                try { if (await c.GetStream().ReadAsync(new byte[1], limit.Token) == 0) dropped++; } catch (Exception e) when (e is IOException or OperationCanceledException) { if (!limit.IsCancellationRequested) dropped++; }
            }
            foreach (var c in silent) c.Dispose();
            Check(dropped == 8, "1.36 local form: 8 connections with no open are all dropped when the open is due");
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true)));
            Check((await waiting).ProductId == "monthly" && (await phone).Back == Taken, "1.36 local form: after the silent connections the good phone is taken");
        }

        // The 10 minutes (here 300 ms) close the listener; no address is unreachable_same_wifi at once, before any browser.
        {
            var local = NewLocal();
            local.Lifetime = TimeSpan.FromMilliseconds(300);
            using var req = await local.MakeRequestAsync("apple", OpenBrowser);
            var port = QrOf(req.Qr).Port;
            Check((await Fails(() => Wait(req))).Code == "request_expired" && await Refuses(port), "1.36 local form: the request closes when its time ends");
            var none = NewLocal(addresses: () => []);
            Check((await Fails(() => none.MakeRequestAsync("apple", OpenBrowser))).Code == "unreachable_same_wifi", "1.36 local form: no private address is unreachable_same_wifi");
            var opened = false;
            Check((await Fails(() => none.MakeRequestAsync("google", _ => { opened = true; return Task.CompletedTask; }))).Code == "unreachable_same_wifi" && !opened, "1.36 local form: no private address fails at once, before Google's browser");
            using var r2 = await NewLocal().MakeRequestAsync("apple", OpenBrowser);
            r2.Dispose();
            Check(await Refuses(QrOf(r2.Qr).Port), "1.36 local form: Dispose closes the listener");
        }

        // accept's refusals, each with its code. An Apple request needs no browser: every store-proof refusal of the vectors is asked of it (a Play proof there is request_invalid when it holds).
        {
            var local = NewLocal();
            await local.KeysAsync("apple", default);
            async Task<string> Asked(string provider, Func<string, LocalReply> reply)
            {
                using var req = await local.MakeRequestAsync(provider, OpenBrowser);
                return Outcome(() => { local.Accept(reply(QrOf(req.Qr).Id)); return "ok"; });
            }
            string At(string id, string sub = "iphone-sub") => Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), sub, apple: true);
            string Pt(string id, string sub = "subject-A") => Jwt(androidClient, LocalProofs.Nonce("lbp2", id), sub);
            Check(Outcome(() => { local.Accept(new LocalReply("unknown-id", "none")); return "ok"; }) == "error:request_gone", "1.36 local form: a reply for no open request is request_gone");
            Group("accept of an apple proof", a["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
                Asked("apple", id => new LocalReply(id, "apple", Jws: c["jws"]!.GetValue<string>(), Pt: At(id))).GetAwaiter().GetResult(), c["expect"]!["error"] is { } er ? "error:" + er.GetValue<string>() : "ok")));
            Group("accept of a play proof", p["cases"]!.AsArray().Select(c => (c!["name"]!.GetValue<string>(),
                Asked("apple", id => new LocalReply(id, "google", Data: c["data"]!.GetValue<string>(), Sig: c["sig"]!.GetValue<string>(), Pt: At(id))).GetAwaiter().GetResult(), c["expect"]!["error"] is { } er ? "error:" + er.GetValue<string>() : "error:request_invalid")));
            Check(await Asked("apple", id => new LocalReply(id, "none")) == "error:not_paid", "1.36 local form: none is not_paid");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws())) == "error:proof_invalid", "1.46 local form: a reply without pt to an Apple request is proof_invalid");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: At(id, "someone-else"))) == "error:other_account", "1.46 local form: an Apple pt of another subject is other_account");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: At(id))) == "ok", "1.46 local form: an Apple pt of the device's own subject is paid");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Pt(id, "iphone-sub"))) == "error:request_invalid", "1.46 local form: a Google pt for an Apple request is request_invalid (the request's own provider)");
            Check(await Asked("google", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: At(id, "subject-A"))) == "error:request_invalid", "1.46 local form: an Apple pt for a Google request is request_invalid");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Jwt("dev.example.app", LocalProofs.Nonce("lbl2", id), "iphone-sub", apple: true))) == "error:other_request", "1.36 local form: pt made for the lbl2 nonce is other_request");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", "another"), "iphone-sub", apple: true))) == "error:other_request", "1.36 local form: pt of another request is other_request");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Jwt("not-this-app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true))) == "error:request_invalid", "1.36 local form: pt for another audience is request_invalid");
            Check(await Asked("apple", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub"))) == "error:request_invalid", "1.36 local form: a Google token as an Apple request's pt is request_invalid");
            Check(await Asked("apple", id => new LocalReply(id, "xyz", Pt: At(id))) == "error:request_invalid", "1.36 local form: an unknown store is request_invalid");
            Check(await Asked("google", id => new LocalReply(id, "apple", Jws: AppleJws())) == "error:proof_invalid", "1.36 local form: a reply without pt to a request with t is proof_invalid (1.44 F7)");
            Check(await Asked("google", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Pt(id, "someone-else"))) == "error:other_account", "1.36 local form: pt of another subject is other_account");
            Check(await Asked("google", id => new LocalReply(id, "apple", Jws: AppleJws(), Pt: Jwt(androidClient, LocalProofs.Nonce("lbl2", id), "subject-A"))) == "error:other_request", "1.36 local form: the device's own token as pt is other_request");
            Check(await Asked("google", id => new LocalReply(id, "google", Data: play0["data"]!.GetValue<string>(), Sig: play0["sig"]!.GetValue<string>(), Pt: Pt(id))) == "ok", "1.36 local form: a Play proof with pt is accepted");
        }

        // Google's sign-in for desktop apps by itself: no client secret, the nonce checked, a cancel, nothing kept after a failure.
        {
            forms.Clear();
            var kept = new MemoryPassStore();
            var local = NewLocal(kept);
            await local.SignInLocalAsync("google", OpenBrowser);
            Check(local.SignedInProvider == "google" && forms.Count == 1 && !forms[0].ContainsKey("client_secret") && forms[0]["grant_type"] == "authorization_code" && forms[0]["client_id"] == desktopClient, "1.36 local form: SignInLocal keeps provider and subject; no client secret was sent");
            Check(authQuery!["code_challenge"] == B64(SHA256.HashData(Encoding.ASCII.GetBytes(forms[0]["code_verifier"]))), "1.36 local form: the code verifier answers the S256 challenge");
            // 1.37 (Neon on the real endpoint: a Desktop client answers "client_secret is missing."): the product's installed-app secret goes along when set.
            forms.Clear();
            var withSecret = new DesktopLocal(config with { GoogleClientSecret = "installed-app-secret" }, new MemoryPassStore(), google) { Clock = () => now, Addresses = () => [IPAddress.Loopback], ReturnTimeout = TimeSpan.FromSeconds(10) };
            await withSecret.SignInLocalAsync("google", OpenBrowser);
            Check(forms.Count == 1 && forms[0].GetValueOrDefault("client_secret") == "installed-app-secret" && forms[0].ContainsKey("code_verifier"), "1.37 local form: the Google client secret is sent when the product sets it (PKCE kept)");
            local.SignOutLocal();
            nonceOverride = "another-nonce";
            var other = NewLocal();
            var e = await Fails(() => other.SignInLocalAsync("google", OpenBrowser));
            Check(e.Code == "other_request" && other.SignedInProvider is null, "1.36 local form: a token whose nonce is not the one sent is refused (other_request)");
            nonceOverride = null;
            Check((await Fails(() => NewLocal().SignInLocalAsync("google", async u => { var q = u.Query; await plain.GetAsync(Uri.UnescapeDataString(q.Split("redirect_uri=")[1].Split('&')[0]) + "?error=access_denied&state=" + q.Split("state=")[1].Split('&')[0]); }))).Code == "signin_cancelled", "1.36 local form: the person's cancel is signin_cancelled (Google's error carries the state, 1.38)");
            // 1.48: a return with another state, or none, is 404 and the wait goes on (here it ends with no return); the real return after it is taken.
            var google404 = new List<int>();
            var gl = NewLocal();
            gl.ReturnTimeout = TimeSpan.FromSeconds(10);
            string? google404Error = null;
            try { await gl.SignInLocalAsync("google", async u =>
            {
                var q = QueryOf(u);
                authNonce = q["nonce"];
                var back = q["redirect_uri"];
                google404.Add(await Code(() => plain.GetAsync(back + "?code=x&state=wrong")));
                google404.Add(await Code(() => plain.GetAsync(back + "?code=x")));
                google404.Add(await Code(() => plain.GetAsync(back + "?id_token=x")));
                await Code(() => plain.GetAsync(back + "?code=authcode&state=" + Uri.EscapeDataString(q["state"])));
            }); }
            catch (LoginBillingException ge) { google404Error = ge.Code; }
            Check(google404.SequenceEqual([404, 404, 404]) && google404Error is null && gl.SignedInProvider == "google", "1.36, 1.48 local form: a Google return with another state or none is 404 and the wait goes on; the real return is taken (" + string.Join(",", google404) + " " + google404Error + ")");
            var glQuiet = NewLocal();
            glQuiet.ReturnTimeout = TimeSpan.FromMilliseconds(500);
            Check((await Fails(() => glQuiet.SignInLocalAsync("google", async u => await plain.GetAsync(QueryOf(u)["redirect_uri"] + "?code=x&state=wrong")))).Code == "return_not_received", "1.48 local form: a Google return with another state alone is no return (return_not_received)");
            var noApple = new DesktopLocal(config with { AppleServicesId = null, AppleReturnUrl = null }, new MemoryPassStore(), google) { Clock = () => now, Addresses = () => [IPAddress.Loopback] };
            Check((await Fails2<NotSupportedException>(() => noApple.SignInLocalAsync("apple"))).Message.Contains("not configured") && (await Fails2<NotSupportedException>(() => noApple.MakeRequestAsync("apple", OpenBrowser))).Message.Contains("not configured"),
                "1.46 local form: Apple without a Services ID configured is NotSupportedException, for SignInLocal and MakeRequest");
            nonceOverride = null;
            signSub = "subject-A";
        }

        // 1.46: Apple's web sign-in on a device that is not Apple's. The browser goes to Apple with the documented parameters; the library's static page (faked here by the POST) hands id_token and state to the loopback.
        {
            var kept = new MemoryPassStore();
            var local = NewLocal(kept);
            await local.SignInLocalAsync("apple", OpenBrowser);
            var q = appleQuery!;
            var dot = q["state"].LastIndexOf('.');
            Check(appleUrl!.StartsWith("https://appleid.apple.com/auth/authorize?") && appleUrl.Contains("response_type=code%20id_token") && q["response_type"] == "code id_token" && q["response_mode"] == "fragment" && !q.ContainsKey("scope")
                && q["client_id"] == appleServices && q["redirect_uri"] == appleReturn && q["nonce"].Length >= 16, "1.46 local form: Apple's authorize address: code id_token, fragment, no scope, the Services ID and the return page, a nonce");
            Check(Regex.IsMatch(q["state"][..dot], "^[A-Za-z0-9_-]{16,64}$") && int.TryParse(q["state"][(dot + 1)..], out var statePort) && statePort is > 0 and < 65536, "1.46 local form: state is the loopback's random path token, a dot and its port");
            Check(local.SignedInProvider == "apple" && JsonNode.Parse(kept.Read()!.Pass)!["sub"]!.GetValue<string>() == "iphone-sub", "1.46 local form: SignInLocal(apple) keeps provider apple and the subject");

            // Another provider or subject ends an open request; the same subject keeps its accepted reply.
            using var req = await local.MakeRequestAsync("apple", OpenBrowser);
            var id = QrOf(req.Qr).Id;
            var waiting = Wait(req);
            var phone = Phone(req.Qr, ReplyJson(id, "apple", jws: AppleJws(), pt: Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true)));
            await waiting; await phone;
            await local.SignInLocalAsync("apple", OpenBrowser);
            Check(local.PaidUntil() is not null, "1.46 local form: the same Apple account signing in again keeps its accepted reply");
            using var open1 = await local.MakeRequestAsync("apple", OpenBrowser);
            await local.SignInLocalAsync("apple", OpenBrowser);
            Check(!open1.IsSettled, "1.46 local form: the same Apple subject signing in again leaves an open request open");
            appleSub = "apple-other";
            await local.SignInLocalAsync("apple", OpenBrowser);
            appleSub = "iphone-sub";
            Check(open1.IsSettled && local.PaidUntil() is null && JsonNode.Parse(kept.Read()!.Pass)!["sub"]!.GetValue<string>() == "apple-other", "1.46 local form: another Apple subject ends the open request and starts empty");
            using var open2 = await local.MakeRequestAsync("apple", OpenBrowser);
            await local.SignInLocalAsync("google", OpenBrowser);
            Check(open2.IsSettled && local.SignedInProvider == "google", "1.46 local form: another provider ends the open request and replaces the kept sign-in");
        }

        // 1.46: what Apple's return can say. A browser that answers with `fields` of the real state; each case reads the error code, never anything else.
        {
            Func<Uri, Task> Returns(Func<Dictionary<string, string>, Dictionary<string, string>> fields) => async u => { var q = QueryOf(u); (await PagePost(q, fields(q))).Dispose(); };
            string Id(Dictionary<string, string> q, string aud = appleServices, string? nonce = null, string sub = "iphone-sub", bool apple = true) => Jwt(aud, nonce ?? q["nonce"], sub, apple: apple);
            async Task<LoginBillingException> Signin(Func<Uri, Task> browser) => await Fails(() => NewLocal().SignInLocalAsync("apple", browser));
            var cancelled = await Signin(Returns(q => new() { ["error"] = "user_cancelled_authorize", ["state"] = q["state"] }));
            // 1.46: each Apple return writes one line to the app's own log: time, fields, Apple's code; never the token, the code or the subject.
            {
                var lines = new List<string>();
                var logged = new DesktopLocal(config, new MemoryPassStore(), google) { Clock = () => now, Addresses = () => [IPAddress.Loopback], ReturnTimeout = TimeSpan.FromSeconds(10), Log = lines.Add };
                await logged.SignInLocalAsync("apple", OpenBrowser);
                await Fails(() => logged.SignInLocalAsync("apple", Returns(q => new() { ["error"] = "Bad <b>", ["state"] = q["state"] })));
                Check(lines.Count == 2 && lines[0] == "login-billing apple return " + now.UtcDateTime.ToString("o") + " fields=id_token,state" && lines[1].EndsWith(" fields=state,error error=other") && !string.Join("|", lines).Contains(appleSub) && !string.Join("|", lines).Contains("eyJ"),
                    "1.46 local form: each Apple return logs one line (time, fields, Apple's code) and never the token or the subject");
            }
            Check(cancelled.Code == "signin_cancelled", "1.46 local form: user_cancelled_authorize is signin_cancelled");
            var failed = await Signin(Returns(q => new() { ["error"] = "invalid_request", ["state"] = q["state"] }));
            Check(failed.Code == "signin_failed" && failed.Detail == "invalid_request", "1.46 local form: another error is signin_failed with Apple's code as Detail");
            var odd = await Signin(Returns(q => new() { ["error"] = "Bad Code <b>!", ["state"] = q["state"] }));
            Check(odd.Code == "signin_failed" && odd.Detail is null, "1.46 local form: an error that is no code word is signin_failed with no Detail");
            Check((await Signin(Returns(q => new() { ["state"] = q["state"] }))).Code == "signin_failed" && (await Signin(Returns(q => new() { ["id_token"] = "", ["state"] = q["state"] }))).Code == "signin_failed", "1.46 local form: a return with no id_token is signin_failed");
            Check((await Signin(Returns(q => new() { ["id_token"] = Id(q, nonce: "another-nonce"), ["state"] = q["state"] }))).Code == "other_request", "1.46 local form: a token for another nonce is other_request");
            Check((await Signin(Returns(q => new() { ["id_token"] = Id(q, aud: "dev.example.app"), ["state"] = q["state"] }))).Code == "request_invalid", "1.46 local form: a token whose audience is not the Services ID is request_invalid");
            Check((await Signin(Returns(q => new() { ["id_token"] = Id(q, apple: false), ["state"] = q["state"] }))).Code == "request_invalid", "1.46 local form: a token that is not Apple's is request_invalid");
            // 1.48: the device's own Apple token is for the Services ID alone (not another configured audience, Google's client included), and an empty subject is refused (also Google's and a phone's pt).
            Check((await Signin(Returns(q => new() { ["id_token"] = Id(q, aud: desktopClient), ["state"] = q["state"] }))).Code == "request_invalid", "1.48 local form: an Apple web token whose audience is another configured client is request_invalid");
            Check((await Signin(Returns(q => new() { ["id_token"] = Id(q, sub: ""), ["state"] = q["state"] }))).Code == "request_invalid", "1.48 local form: an Apple web token with an empty subject is request_invalid");
            signSub = "";
            var emptyGoogle = await Fails(() => NewLocal().SignInLocalAsync("google", OpenBrowser));
            signSub = "subject-A";
            Check(emptyGoogle.Code == "request_invalid", "1.48 local form: a Google token with an empty subject is request_invalid");
            var quiet = NewLocal();
            quiet.ReturnTimeout = TimeSpan.FromMilliseconds(400);
            Check((await Fails(() => quiet.SignInLocalAsync("apple", _ => Task.CompletedTask))).Code == "return_not_received", "1.46 local form: no return at all is return_not_received");
        }

        // 1.46: the loopback's POST. Everything that is not the return gets its answer and the wait goes on; then the real return is taken.
        {
            string? shown = null;
            var statuses = new List<string>();
            async Task<string> Raw(int port, string request)
            {
                using var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, port);
                await c.GetStream().WriteAsync(Encoding.ASCII.GetBytes(request));
                using var limit = new CancellationTokenSource(4000);
                var buf = new byte[256];
                var n = await c.GetStream().ReadAsync(buf, limit.Token);
                return Encoding.ASCII.GetString(buf, 0, n).Split("\r\n")[0];
            }
            async Task Browser3(Uri u)
            {
                var q = QueryOf(u);
                var dot = q["state"].LastIndexOf('.');
                var port = int.Parse(q["state"][(dot + 1)..]);
                var path = "/" + q["state"][..dot];
                const string Type = "Content-Type: application/x-www-form-urlencoded\r\n";
                var other = await PagePost(q, new() { ["id_token"] = Jwt(appleServices, q["nonce"], "iphone-sub", apple: true), ["state"] = "another.1" });
                statuses.Add("other state " + (int)other.StatusCode);
                var wrongPath = await PagePost(q, new() { ["state"] = q["state"] }, to: "http://127.0.0.1:" + port + "/not-the-path");
                statuses.Add("other path " + (int)wrongPath.StatusCode);
                var text = await PagePost(q, new() { ["state"] = q["state"] }, type: "text/plain");
                statuses.Add("text/plain " + (int)text.StatusCode);
                statuses.Add("no length " + await Raw(port, "POST " + path + " HTTP/1.1\r\nHost: x\r\n" + Type + "\r\n"));
                statuses.Add("too long " + await Raw(port, "POST " + path + " HTTP/1.1\r\nHost: x\r\n" + Type + "Content-Length: 16385\r\n\r\n"));
                statuses.Add("put " + await Raw(port, "PUT " + path + " HTTP/1.1\r\nHost: x\r\n" + Type + "Content-Length: 0\r\n\r\n"));
                statuses.Add("get with another state " + (int)(await plain.GetAsync("http://127.0.0.1:" + port + path + "?error=x&state=another.1")).StatusCode);
                // 1.48: a return needs its own state on a GET too (a token with no state, a code with another, an error with none), and none of them ends the wait.
                statuses.Add("get id_token no state " + await Code(() => plain.GetAsync("http://127.0.0.1:" + port + path + "?id_token=x")));
                statuses.Add("get id_token another state " + await Code(() => plain.GetAsync("http://127.0.0.1:" + port + path + "?id_token=x&state=another.1")));
                statuses.Add("get error no state " + await Code(() => plain.GetAsync("http://127.0.0.1:" + port + path + "?error=x")));
                statuses.Add("get no query " + await Code(() => plain.GetAsync("http://127.0.0.1:" + port + path)));
                statuses.Add("post no state " + await Code(() => PagePost(q, new() { ["id_token"] = Jwt(appleServices, q["nonce"], "iphone-sub", apple: true) })));
                // A body that stops short is dropped within the 5 s, and the real return after it is taken.
                try
                {
                using var stalled = new TcpClient();
                {
                    await stalled.ConnectAsync(IPAddress.Loopback, port);
                    await stalled.GetStream().WriteAsync(Encoding.ASCII.GetBytes("POST " + path + " HTTP/1.1\r\nHost: x\r\n" + Type + "Content-Length: 100\r\n\r\nid_token="));
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    var page = await PagePost(q, new() { ["id_token"] = Jwt(appleServices, q["nonce"], "iphone-sub", apple: true), ["state"] = q["state"] });
                    statuses.Add("after a stalled body " + (int)page.StatusCode + (clock.Elapsed < TimeSpan.FromSeconds(8) ? " in time" : " late"));
                    shown = await page.Content.ReadAsStringAsync();
                }
                }
                catch (SocketException) { statuses.Add("listener closed early"); } // only when a return before it was taken as the return
            }
            var local = NewLocal();
            try { await local.SignInLocalAsync("apple", Browser3); } catch (LoginBillingException be) { statuses.Add("sign-in " + be.Code); }
            shown ??= "";
            Check(statuses.SequenceEqual(["other state 404", "other path 404", "text/plain 400", "no length HTTP/1.1 400 Bad Request", "too long HTTP/1.1 400 Bad Request", "put HTTP/1.1 404 Not Found", "get with another state 404", "get id_token no state 404", "get id_token another state 404", "get error no state 404", "get no query 404", "post no state 404", "after a stalled body 200 in time"]) && local.SignedInProvider == "apple",
                "1.46, 1.48 local form: a POST of another state or none, to another path, of another type, with no or a too long length, another method, a GET with another state or none, and a body that stops short are not the return; the real one is taken (" + string.Join("; ", statuses) + ")");
            Check(shown!.Contains("The sign-in ended. Return to the app.") && !shown.Contains("Apple:"), "1.46 local form: the answer page of a good POST is the same page as before");

            // The error code is shown on the page, escaped, and kept nowhere.
            string? errorPage = null;
            await Fails(() => NewLocal().SignInLocalAsync("apple", async u =>
            {
                var q = QueryOf(u);
                errorPage = await (await PagePost(q, new() { ["error"] = "invalid_<b>request", ["state"] = q["state"] })).Content.ReadAsStringAsync();
            }));
            Check(errorPage!.Contains("Apple: invalid_&lt;b&gt;request") && !errorPage.Contains("<b>"), "1.46 local form: the page shows Apple's error code, HTML-escaped");
            // The GET return of Google is as before: no Apple line for a Google error.
            string? googlePage = null;
            await Fails(() => NewLocal().SignInLocalAsync("google", async u => { var q = QueryOf(u); googlePage = await (await plain.GetAsync(q["redirect_uri"] + "?error=access_denied&state=" + Uri.EscapeDataString(q["state"]))).Content.ReadAsStringAsync(); }));
            Check(googlePage!.Contains("The sign-in ended. Return to the app.") && !googlePage.Contains("Apple:"), "1.46 local form: a GET return shows the page it showed before");
        }

        // 1.46: the configuration. An Apple Services ID that is not an audience, or a return address that is not https, is refused when the part is built.
        {
            string BuiltWith(LocalConfig c) { try { _ = new DesktopLocal(c, new MemoryPassStore(), google); return "built"; } catch (Exception e) { return e.GetType().Name; } }
            Check(BuiltWith(config) == "built" && BuiltWith(config with { AppleServicesId = null, AppleReturnUrl = null }) == "built", "1.46 local form: a config with the Services ID among the audiences and an https return address is built; one with neither is built (control)");
            Check(BuiltWith(config with { AppleServicesId = "dev.example.app.other" }) == "ArgumentException", "1.46 local form: an Apple Services ID that is not among the audiences is an ArgumentException");
            Check(BuiltWith(config with { AppleReturnUrl = "http://login.example.test/return" }) == "ArgumentException" && BuiltWith(config with { AppleReturnUrl = null }) == "ArgumentException" && BuiltWith(config with { AppleReturnUrl = "not a url" }) == "ArgumentException", "1.46 local form: a return address that is not an https URL (or is missing) is an ArgumentException");
            Check(config.ToString() == "LocalConfig(" + desktopClient + ")", "1.46 local form: ToString still shows the Desktop client id only");
        }

        // 1.38: the repairs after the audit of 0.20.0. Each outcome is read as text so that a hang or a crash fails one check instead of ending the run.
        {
            async Task<string> Got(Task t) { try { await t; return "ok"; } catch (LoginBillingException e) { return e.Code; } catch (Exception e) { return e.GetType().Name; } }
            async Task<string?> Said(Task<(string? Hello, string? Back)> t) { try { return (await t).Back; } catch (Exception e) { return e.GetType().Name; } }
            string Paid(Func<LocalPaid?> f) { try { return f() is null ? "null" : "paid"; } catch (Exception e) { return e.GetType().Name; } }
            Task<LocalPaid> Soon(LocalRequest r) => r.AwaitPaidAsync(new CancellationTokenSource(4000).Token);
            string AppleAt(string id) => Jwt("dev.example.app", LocalProofs.Nonce("lbp2", id), "iphone-sub", apple: true);
            string AppleReplyJson(string id) => ReplyJson(id, "apple", jws: AppleJws(), pt: AppleAt(id));
            LocalReply AppleReply(string id) => new(id, "apple", Jws: AppleJws(), Pt: AppleAt(id));
            LocalReply PtReply(string id, string sub = "subject-A", long? iat = null) => new(id, "apple", Jws: AppleJws(), Pt: Jwt(androidClient, LocalProofs.Nonce("lbp2", id), sub, iat: iat));
            string Late(DesktopLocal l, LocalReply r) => Outcome(() => { l.Accept(r); return "ok"; });
            string KeptSub(MemoryPassStore s) => JsonNode.Parse(s.Read()!.Pass)!["sub"]!.GetValue<string>();
            signSub = "subject-A";

            // L2: an error accepting one connection (a reset, or anything else) ends that connection only; the listener ends when the request does.
            foreach (var boom in new Exception[] { new SocketException((int)SocketError.ConnectionReset), new InvalidOperationException("injected") })
            {
                var local = NewLocal();
                var accepts = 0;
                local.AcceptConnection = (l, c) => { if (Interlocked.Increment(ref accepts) <= 2) throw boom; return l.AcceptTcpClientAsync(c); };
                using var req = await local.MakeRequestAsync("apple", OpenBrowser);
                var id = QrOf(req.Qr).Id;
                var waiting = Soon(req);
                var phone = Said(Phone(req.Qr, AppleReplyJson(id)));
                Check(await Got(waiting) == "ok" && await phone == Taken, "1.38 local form (L2): an error accepting one connection (" + boom.GetType().Name + ") ends that connection only; the next phone is taken");
            }
            {
                var local = NewLocal();
                var calls = 0;
                local.AcceptConnection = (l, c) => { Interlocked.Increment(ref calls); return l.AcceptTcpClientAsync(c); };
                var req = await local.MakeRequestAsync("apple", OpenBrowser);
                req.Dispose();
                await Task.Delay(200);
                var seen = calls;
                await Task.Delay(300);
                Check(calls == seen && await Refuses(QrOf(req.Qr).Port), "1.38 local form (L2): a closed request stops accepting (no loop left running)");
            }

            // L3: a sign-out settles every open request; a reply after it is discarded and never written.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                await local.SignInLocalAsync("google", OpenBrowser);
                await local.KeysAsync("apple", default);
                using var req = await local.MakeRequestAsync("apple", OpenBrowser);
                var (id, _, port, _) = QrOf(req.Qr);
                var waiting = Soon(req);
                local.SignOutLocal();
                Check(Late(local, AppleReply(id)) == "error:request_gone" && kept.Read() is null && local.PaidUntil() is null && local.SignedInProvider is null, "1.38 local form (L3): a reply after a sign-out is discarded: nothing kept, not paid");
                Check(await Got(waiting) == "request_gone" && await Refuses(port), "1.38 local form (L3): a sign-out settles and closes every open request");
            }
            // L3: a sign-in of another subject does the same; the same subject signing in again does not touch an open request.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                await local.SignInLocalAsync("google", OpenBrowser);
                using var req = await local.MakeRequestAsync("google", OpenBrowser);
                var (id, _, port, _) = QrOf(req.Qr);
                var waiting = Soon(req);
                await local.SignInLocalAsync("google", OpenBrowser);
                Check(!req.IsSettled && await Refuses(port) == false, "1.38 local form (L3): the same subject signing in again leaves an open request open");
                signSub = "subject-B";
                await local.SignInLocalAsync("google", OpenBrowser);
                signSub = "subject-A";
                Check(Late(local, PtReply(id)) == "error:request_gone" && KeptSub(kept) == "subject-B" && local.PaidUntil() is null, "1.38 local form (L3): a reply after a sign-in of another subject is discarded; the new sign-in stands");
                Check(await Got(waiting) == "request_gone" && await Refuses(port), "1.38 local form (L3): a sign-in of another subject settles and closes every open request");
            }
            // L3 with nothing kept: the request's own token is subject-A; a sign-in of subject-B ends it and stands.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                using var req = await local.MakeRequestAsync("google", OpenBrowser);
                var (id, _, _, _) = QrOf(req.Qr);
                signSub = "subject-B";
                await local.SignInLocalAsync("google", OpenBrowser);
                signSub = "subject-A";
                Check(Late(local, PtReply(id)) == "error:request_gone" && KeptSub(kept) == "subject-B", "1.38 local form (L3): with nothing kept, a sign-in of another subject than the request's ends it; the new sign-in stands");
            }
            // L3: a reply that is accepted after the 10 minutes have ended the request writes nothing.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                local.Lifetime = TimeSpan.FromMilliseconds(300);
                await local.KeysAsync("apple", default);
                using var req = await local.MakeRequestAsync("apple", OpenBrowser);
                var id = QrOf(req.Qr).Id;
                local.Clock = () => { SpinWait.SpinUntil(() => req.IsSettled, 5000); return now; }; // the reply is being checked when the time ends
                Check(Late(local, AppleReply(id)) != "ok" && kept.Read() is null && await Got(Soon(req)) == "request_expired", "1.38 local form (L3): a reply accepted after the request expired writes nothing");
            }

            // The Apple chain alone, with Apple's real chain (vectors apple.realChain) and the shipped root: no roots given.
            {
                var rc = a["realChain"]!;
                var der = rc["x5c"]!.AsArray().Select(x => Convert.FromBase64String(x!.GetValue<string>())).ToList();
                var at = DateTimeOffset.FromUnixTimeMilliseconds(rc["at"]!.GetValue<long>());
                string Chain(X509Certificate2Collection? roots, DateTimeOffset when) => Outcome(() => { LocalProofs.VerifyAppleChain(der, roots, when); return "ok"; });
                Check(Chain(null, at) == "ok", "1.38 local form: Apple's real chain passes with no roots given (the shipped Apple Root CA - G3)");
                Check(Chain(null, DateTimeOffset.FromUnixTimeMilliseconds(rc["expect"]!["beforeTheLeaf"]!["at"]!.GetValue<long>())) == "error:" + rc["expect"]!["beforeTheLeaf"]!["error"] && Chain(null, at.AddYears(10)) == "error:proof_invalid", "1.38 local form: the real chain fails before its leaf's validity and after it");
                Check(Chain([X509Certificate2.CreateFromPem(a["testRoot"]!.GetValue<string>())], at) == "error:" + rc["expect"]!["testRootOnly"], "1.38 local form: the real chain fails with the test root only");
                Check(Chain(null, at) == "ok" && Outcome(() => { LocalProofs.VerifyAppleChain([der[0], der[1]], null, at); return "ok"; }) == "error:proof_invalid" && Outcome(() => { LocalProofs.VerifyAppleChain([der[1], der[0], der[2]], null, at); return "ok"; }) == "error:proof_invalid", "1.38 local form: a chain of two, or out of order, is refused");
            }

            // Uniform rules: a reply that opens under the key but does not parse or names another id is dropped and the wait goes on; none is taken, then not_paid.
            {
                var local = NewLocal();
                using var req = await local.MakeRequestAsync("apple", OpenBrowser);
                var id = QrOf(req.Qr).Id;
                var waiting = Soon(req);
                Check(await Said(Phone(req.Qr, "not json")) is null && await Said(Phone(req.Qr, ReplyJson("another-id", "none"))) is null && !waiting.IsCompleted, "1.38 local form: a reply that does not parse, or names another id, is dropped and the listener waits on");
                Check(await Said(Phone(req.Qr, AppleReplyJson(id))) == Taken && await Got(waiting) == "ok", "1.38 local form: a good reply after dropped ones is taken");
            }
            foreach (var provider in new[] { "apple", "google" })
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                using var req = await local.MakeRequestAsync(provider, OpenBrowser);
                var (id, _, port, _) = QrOf(req.Qr);
                var waiting = Soon(req);
                Check(await Said(Phone(req.Qr, ReplyJson(id, "none"))) == Taken, "1.38 local form: a none reply to a " + provider + " request is answered with a sealed taken");
                Check(await Got(waiting) == "not_paid" && await Refuses(port) && kept.Read() is null, "1.38 local form: after the taken the wait reports not_paid, the listener is closed, nothing is kept");
            }

            // 1.43 accounts outside billing: the config lists SHA-256(provider:subject) in hex (one in capitals: compared in lowercase). Google "free-g" and Apple "iphone-free" are listed.
            {
                string H(string provider, string sub) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(provider + ":" + sub)));
                var freeConfig = config with { FreeAccounts = [H("google", "free-g"), H("apple", "iphone-free").ToUpperInvariant()] };
                DesktopLocal FreeLocal(MemoryPassStore kept) => new(freeConfig, kept, google) { Clock = () => now, Addresses = () => [IPAddress.Loopback], ReturnTimeout = TimeSpan.FromSeconds(10) };
                var freePaid = new LocalPaid("", null, "free");

                // 1: a kept listed sign-in is free with no reply; an unlisted one is paid by nothing.
                foreach (var (sub, expect) in new[] { ("free-g", freePaid), ("subject-A", null) })
                {
                    signSub = sub;
                    var kept = new MemoryPassStore();
                    var local = FreeLocal(kept);
                    await local.SignInLocalAsync("google", OpenBrowser);
                    Check(local.PaidUntil() == expect && JsonNode.Parse(kept.Read()!.Pass)!["reply"] is null, "1.43 local form: a kept " + (expect is null ? "unlisted" : "listed") + " Google sign-in is " + (expect is null ? "paid by nothing (null)" : "free with no reply"));
                }

                // 2: a listed account whose sign-in token fails verification (another nonce) keeps nothing and pays nothing; a reply is never used for the list (1.43).
                {
                    signSub = "free-g";
                    nonceOverride = "another-nonce";
                    var kept = new MemoryPassStore();
                    var local = FreeLocal(kept);
                    string? code = null;
                    try { await local.SignInLocalAsync("google", OpenBrowser); } catch (LoginBillingException e) { code = e.Code; }
                    nonceOverride = null;
                    Check(code is not null && kept.Read() is null && local.PaidUntil() is null, "1.43 local form: a listed account whose sign-in token fails (" + code + ") keeps nothing and pays nothing");
                }
                signSub = "subject-A";
            }

            // Notes: a Google period that is not after now is refused at acceptance.
            {
                var kept = new MemoryPassStore();
                var local = new DesktopLocal(config with { GoogleDays = 1 }, kept, google) { Clock = () => now, Addresses = () => [IPAddress.Loopback], ReturnTimeout = TimeSpan.FromSeconds(10) };
                using var req = await local.MakeRequestAsync("google", OpenBrowser);
                var id = QrOf(req.Qr).Id;
                var old = new LocalReply(id, "google", Data: play0["data"]!.GetValue<string>(), Sig: play0["sig"]!.GetValue<string>(), Pt: Jwt(androidClient, LocalProofs.Nonce("lbp2", id), "subject-A", iat: nowSec - 86400 - 10));
                Check(Late(local, old) == "error:ended" && kept.Read() is null && local.PaidUntil() is null, "1.38 local form: a Google period that ended already is refused at acceptance (ended), nothing kept");
            }
            // Notes: a token missing a claim, or with a literal null part, is request_invalid (never a NullReferenceException).
            {
                var jwks = JsonNode.Parse(jwksText)!;
                var nonce = LocalProofs.Nonce("lbp2", "some-id");
                string Signed(string head, string body)
                {
                    var h = B64(Encoding.UTF8.GetBytes(head)); var b = B64(Encoding.UTF8.GetBytes(body));
                    return h + "." + b + "." + B64(rsa.SignData(Encoding.ASCII.GetBytes(h + "." + b), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                }
                const string Head = "{\"alg\":\"RS256\",\"kid\":\"k1\"}";
                JsonObject Claims() => new() { ["iss"] = "https://accounts.google.com", ["aud"] = androidClient, ["sub"] = "s", ["iat"] = nowSec - 60, ["exp"] = nowSec + 3600, ["nonce"] = nonce };
                string Verdict(string token) { try { LocalProofs.VerifyIdentityToken(token, "google", jwks, [androidClient], nonce, now); return "ok"; } catch (LoginBillingException e) { return e.Code; } catch (Exception e) { return e.GetType().Name; } }
                Check(Verdict(Signed(Head, Claims().ToJsonString())) == "ok", "1.38 local form: the made token is accepted (control)");
                foreach (var claim in new[] { "iss", "aud", "sub", "iat", "exp" })
                {
                    var gone = Claims(); gone.Remove(claim);
                    var nulled = Claims(); nulled[claim] = null;
                    Check(Verdict(Signed(Head, gone.ToJsonString())) == "request_invalid" && Verdict(Signed(Head, nulled.ToJsonString())) == "request_invalid", "1.38 local form: a token without " + claim + " (or with it null) is request_invalid");
                }
                Check(Verdict(Signed("null", Claims().ToJsonString())) == "request_invalid" && Verdict(Signed(Head, "null")) == "request_invalid", "1.38 local form: a token with a literal null header or payload is request_invalid");
            }
            // Notes: a malformed kept record pays nothing; it does not crash the opening check.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(kept);
                string Record(JsonObject reply, long? iat) { var o = new JsonObject { ["provider"] = "google", ["sub"] = "s", ["reply"] = reply }; if (iat is not null) o["iat"] = iat; return o.ToJsonString(); }
                var proof = new JsonObject { ["s"] = "google", ["data"] = play0["data"]!.GetValue<string>(), ["sig"] = play0["sig"]!.GetValue<string>() };
                var results = new[]
                {
                    Record(proof.DeepClone().AsObject(), null),                                                              // a valid proof, no iat
                    Record(new JsonObject { ["s"] = "google" }, nowSec - 60),                                               // no proof
                    Record(new JsonObject { ["s"] = "apple" }, null),                                                       // an apple reply without its jws
                    Record(new JsonObject(), null),                                                                          // no store at all
                }.Select(pass => { kept.Write(new StoredPass(pass, "local", null)); return Paid(local.PaidUntil); }).ToList();
                Check(results.All(r => r == "null"), "1.38 local form: a malformed kept record pays nothing and does not throw (" + string.Join(",", results) + ")");
                kept.Write(new StoredPass(Record(proof.DeepClone().AsObject(), nowSec - 60), "local", null));
                Check(Paid(local.PaidUntil) == "paid", "1.38 local form: a whole kept record still pays (control)");
                // 1.40: no sign-in kept, no pay (1.31): the same whole proof without provider or subject pays nothing.
                var signedOut = new[] { "provider", "sub" }.Select(gone =>
                {
                    var o = JsonNode.Parse(Record(proof.DeepClone().AsObject(), nowSec - 60))!.AsObject(); o.Remove(gone);
                    kept.Write(new StoredPass(o.ToJsonString(), "local", null)); return Paid(local.PaidUntil);
                }).ToList();
                Check(signedOut.All(r => r == "null"), "1.40 local form: a paid record without its sign-in pays nothing (" + string.Join(",", signedOut) + ")");
            }
            // Notes: the return's state is checked before its error: an error with another state is not the return, and the wait goes on.
            {
                var local = NewLocal();
                async Task Browser2(Uri u)
                {
                    var q = u.Query.TrimStart('?').Split('&').Select(x => x.Split('=', 2)).ToDictionary(x => Uri.UnescapeDataString(x[0]), x => Uri.UnescapeDataString(x[1]));
                    authNonce = q["nonce"];
                    await plain.GetAsync(q["redirect_uri"] + "?error=access_denied&state=another");
                    await plain.GetAsync(q["redirect_uri"] + "?code=authcode&state=" + Uri.EscapeDataString(q["state"]));
                }
                Check(await Got(local.SignInLocalAsync("google", Browser2)) == "ok" && local.SignedInProvider == "google", "1.38 local form: an error with another state is ignored and the real return that follows is taken");
                Check((await Fails(() => NewLocal().SignInLocalAsync("google", async u =>
                {
                    var q = u.Query.TrimStart('?').Split('&').Select(x => x.Split('=', 2)).ToDictionary(x => Uri.UnescapeDataString(x[0]), x => Uri.UnescapeDataString(x[1]));
                    await plain.GetAsync(q["redirect_uri"] + "?error=access_denied&state=" + Uri.EscapeDataString(q["state"]));
                }))).Code == "signin_cancelled", "1.38 local form: the person's cancel (the right state) is still signin_cancelled");
            }

            // 1.44 F2: the paid write happens only while the request is open, and the check and the write are one step. The record is written slowly (700 ms) and the request lasts 300 ms:
            // the 10 minutes end while the accept is writing. The old code checked, then wrote, and the expiry answered request_expired for a record that was kept.
            {
                var kept = new MemoryPassStore();
                var local = NewLocal(new SlowWriteStore(kept, 700));
                local.Lifetime = TimeSpan.FromMilliseconds(300);
                await local.KeysAsync("apple", default);
                using var req = await local.MakeRequestAsync("apple", OpenBrowser);
                var id = QrOf(req.Qr).Id;
                var waiting = Soon(req);
                var phone = Said(Phone(req.Qr, AppleReplyJson(id)));
                var outcome = await Got(waiting);
                Check(outcome == "ok" && local.PaidUntil() is not null && await phone == Taken, "1.44 F2 local form: an accept that claimed the open request writes and completes it though the 10 minutes end meanwhile (the wait and the record agree: " + outcome + ")");
            }
            // 1.44 F4: PaidUntil never fails: a record that does not parse pays nothing (a new QR then replaces it); a part with no store configured fails when it is constructed.
            {
                var kept = new MemoryPassStore();
                kept.Write(new StoredPass("this is not json", "local", null));
                var local = NewLocal(kept);
                Check(Paid(local.PaidUntil) == "null" && local.SignedInProvider is null, "1.44 F4 local form: a kept record that is not JSON pays nothing; PaidUntil does not throw");
                kept.Write(new StoredPass("[1]", "local", null));
                Check(Paid(local.PaidUntil) == "null" && local.SignedInProvider is null, "1.44 F4 local form: a kept record that is JSON but no object pays nothing");
                string Built() { try { _ = new DesktopLocal(new LocalConfig(config.Audiences, desktopClient), new MemoryPassStore(), google); return "built"; } catch (Exception e) { return e.GetType().Name; } }
                Check(Built() == "ArgumentException", "1.44 F4 local form: a DesktopLocal with neither Apple nor Play is refused when it is constructed (ArgumentException)");
                var onlyApple = new MemoryPassStore();
                var playOnly = new DesktopLocal(config with { Apple = null }, onlyApple, google) { Clock = () => now, Addresses = () => [IPAddress.Loopback] };
                onlyApple.Write(new StoredPass(new JsonObject { ["provider"] = "apple", ["sub"] = "s", ["reply"] = new JsonObject { ["s"] = "apple", ["jws"] = AppleJws() } }.ToJsonString(), "local", null));
                Check(Paid(playOnly.PaidUntil) == "null", "1.44 F4 local form: a kept apple reply of a part that has no Apple configured pays nothing (no InvalidOperationException)");
                using var req = await playOnly.MakeRequestAsync("apple", OpenBrowser);
                await playOnly.KeysAsync("apple", default);
                Check(Late(playOnly, AppleReply(QrOf(req.Qr).Id)) == "error:not_this_app", "1.44 F4 local form: a reply of a store that is not configured is not_this_app");
            }
            // 1.44 F6: a sign-out (or a sign-in of another account) while the sign-in sheet is open ends the request: request_gone, nothing registered, no listener left.
            {
                var local = NewLocal();
                var before = LoopbackListeners();
                var e = await Got(local.MakeRequestAsync("google", async u => { local.SignOutLocal(); await OpenBrowser(u); }));
                Check(e == "request_gone" && LoopbackListeners().SetEquals(before), "1.44 F6 local form: a sign-out during the sheet ends the request (request_gone) and leaves no listener (" + e + ")");
                using var again = await local.MakeRequestAsync("google", OpenBrowser);
                Check(!again.IsSettled, "1.44 F6 local form: a request made after it is not touched (control)");
            }
            // 1.44 F7 (1.46: every request has the device's own token): a reply that lacks pt is proof_invalid, to a Google and to an Apple request.
            {
                var local = NewLocal();
                await local.KeysAsync("apple", default);
                using var withT = await local.MakeRequestAsync("google", OpenBrowser);
                using var noT = await local.MakeRequestAsync("apple", OpenBrowser);
                var noPt = Late(local, new LocalReply(QrOf(withT.Qr).Id, "apple", Jws: AppleJws()));
                var noAt = Late(local, new LocalReply(QrOf(noT.Qr).Id, "apple", Jws: AppleJws()));
                Check(noPt == "error:proof_invalid" && noAt == "error:proof_invalid", "1.44 F7 local form: a reply without pt is proof_invalid, for a Google and an Apple request (" + noPt + ", " + noAt + ")");
            }
            signSub = "subject-A";
        }
    }
}

// 1.47 keyholes: every case of vectors/keyholes/cases.json (docs/keyholes.md): texts byte for byte, the vector's signatures, every tampered one refused, our own signature with the vector's key.
{
    var dir = AppContext.BaseDirectory;
    while (!File.Exists(Path.Combine(dir, "vectors", "keyholes", "cases.json"))) dir = Path.GetDirectoryName(dir) ?? throw new FileNotFoundException("vectors/keyholes/cases.json");
    var kc = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "vectors", "keyholes", "cases.json")))!;
    var appId = kc["appId"]!.GetValue<string>();
    // The vector's private scalar d with its point, as our own signer.
    ECDsa Imported(string pub)
    {
        var d = kc["keys"]!.AsObject().Select(p => p.Value!).Single(k => k["pub"]!.GetValue<string>() == pub)["d"]!.GetValue<string>();
        var q = Base64Url.DecodeFromChars(pub);
        return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = Base64Url.DecodeFromChars(d), Q = new ECPoint { X = q[1..33], Y = q[33..] } });
    }
    foreach (var c in kc["requests"]!.AsArray())
    {
        var name = c!["name"]!.GetValue<string>();
        var k = c["k"]!.GetValue<string>();
        var body = Encoding.UTF8.GetBytes(c["body"]!.GetValue<string>());
        var t = c["t"]!.GetValue<long>();
        var text = Keyholes.RequestText(appId, k, c["method"]!.GetValue<string>(), c["path"]!.GetValue<string>(), body, c["origin"]!.GetValue<string>(), t, c["n"]!.GetValue<string>());
        Check(text == c["text"]!.GetValue<string>(), "keyholes: the request text is the vector's, byte for byte (" + name + ")");
        var s = c["s"]!.GetValue<string>();
        Check(Keyholes.Verify(k, text, s), "keyholes: the vector's signature verifies (" + name + ")");
        Check(Keyholes.HeaderValue(k, t, c["n"]!.GetValue<string>(), s) == c["header"]!.GetValue<string>(), "keyholes: the header is the vector's (" + name + ")");
        var tam = c["tampered"]!;
        Check(!Keyholes.Verify(k, text, tam["s"]!.GetValue<string>()), "keyholes: a flipped signature is refused (" + name + ")");
        Check(!Keyholes.Verify(k, tam["otherPath"]!.GetValue<string>(), s) && !Keyholes.Verify(k, tam["otherOrigin"]!.GetValue<string>(), s), "keyholes: another path or origin is refused (" + name + ")");
        using var own = Imported(k);
        Check(Keyholes.PublicKey(own) == k, "keyholes: the vector's d gives the vector's point (" + name + ")");
        var fresh = Keyholes.Sign(own, text);
        Check(fresh.Length == 86 && Keyholes.Verify(k, text, fresh) && !Keyholes.Verify(k, tam["otherPath"]!.GetValue<string>(), fresh), "keyholes: our own signature is r||s and verifies (" + name + ")");
    }
    foreach (var c in kc["adds"]!.AsArray())
    {
        var name = c!["name"]!.GetValue<string>();
        var key = c["key"]!.GetValue<string>();
        var role = c["role"]!.GetValue<string>();
        var issued = c["issued"]!.GetValue<long>();
        var signer = c["signer"]!.GetValue<string>();
        var text = Keyholes.AddText(appId, key, role, issued, signer);
        Check(text == c["text"]!.GetValue<string>(), "keyholes: the add text is the vector's, byte for byte (" + name + ")");
        var add = new Add(key, role, issued, signer, c["s"]!.GetValue<string>());
        Check(Keyholes.VerifyAdd(appId, add), "keyholes: the vector's add verifies (" + name + ")");
        Check(!Keyholes.VerifyAdd(appId, add with { S = c["tampered"]!["s"]!.GetValue<string>() }) && !Keyholes.VerifyAdd(appId, add with { S = c["tampered"]!["byChild"]!.GetValue<string>() }), "keyholes: a flipped signature and the child's signature are refused (" + name + ")");
        Check(!Keyholes.VerifyAdd(appId, add with { Role = role == "parent" ? "child" : "parent" }) && !Keyholes.VerifyAdd(appId, add with { Issued = issued + 1 }) && !Keyholes.VerifyAdd("other.app", add), "keyholes: a changed role, time or app id is refused (" + name + ")");
        using var parent = Imported(signer);
        var mine = Keyholes.SignAdd(parent, appId, key, role, issued);
        Check(mine.Signer == signer && mine.Key == key && mine.Role == role && mine.Issued == issued && Keyholes.VerifyAdd(appId, mine), "keyholes: SignAdd with the vector's d verifies (" + name + ")");
        Check(Add.FromJson(JsonNode.Parse(mine.ToJson().ToJsonString())) == mine, "keyholes: the add goes to JSON and back (" + name + ")");
    }
    Check(!Keyholes.Verify("AAAA", "x", "AAAA") && !Keyholes.Verify("not base64!", "x", "y"), "keyholes: a malformed key or signature is a refusal, not an exception");
    Check(Keyholes.Origin(new Uri("HTTPS://API.Example.com:443/x?y=1")) == "https://api.example.com" && Keyholes.Origin(new Uri("http://localhost:8080/a")) == "http://localhost:8080" && Keyholes.Origin(new Uri("https://api.example.com:8443/")) == "https://api.example.com:8443", "keyholes: the origin is lower case, without a default port");
    Check((await Fails(async () => Keyholes.AddText("a\nb", "k", "child", 1, "s"))).Code == "bad_request" && (await Fails(async () => Keyholes.AddText(appId, "k", "admin", 1, "s"))).Code == "bad_request", "keyholes: an app id with a line feed and an unknown role are refused");

    // 1.48: the cases every verifier refuses (a high-s twin, a spare base64url bit in a signature, a key spelled with a spare bit whose text names that spelling), for requests and for adds.
    var refused = kc["refused"]!.AsArray();
    Check(refused.Count >= 6, "1.48 keyholes: the vector file has its refused cases (" + refused.Count + ")");
    foreach (var c in refused)
    {
        var name = c!["name"]!.GetValue<string>();
        var key = c["key"]!.GetValue<string>();
        var text = c["text"]!.GetValue<string>();
        var sig = c["s"]!.GetValue<string>();
        Check(!Keyholes.Verify(key, text, sig), "1.48 keyholes: Verify refuses " + name);
        if (c["kind"]!.GetValue<string>() == "add")
        {
            var f = text.Split('\n');
            Check(!Keyholes.VerifyAdd(appId, new Add(f[3], f[4], long.Parse(f[5]), f[6], sig)), "1.48 keyholes: VerifyAdd refuses " + name);
        }
    }
    // The twin of a good signature, made by hand, and a padded spelling.
    foreach (var c in kc["requests"]!.AsArray().Concat(kc["adds"]!.AsArray()))
    {
        var sig = Base64Url.DecodeFromChars(c!["s"]!.GetValue<string>());
        var key = c["k"]?.GetValue<string>() ?? c["signer"]!.GetValue<string>();
        var text = c["text"]!.GetValue<string>();
        var n = System.Numerics.BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", System.Globalization.NumberStyles.AllowHexSpecifier);
        var s = new System.Numerics.BigInteger(sig.AsSpan(32), isUnsigned: true, isBigEndian: true);
        var twin = (n - s).ToByteArray(isUnsigned: true, isBigEndian: true);
        var high = sig.ToArray();
        Array.Clear(high, 32, 32);
        twin.CopyTo(high, 64 - twin.Length);
        using var lenient = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = Base64Url.DecodeFromChars(key)[1..33], Y = Base64Url.DecodeFromChars(key)[33..] } });
        Check(lenient.VerifyData(Encoding.UTF8.GetBytes(text), high, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "1.48 keyholes: the other side's twin of a vector signature is valid for a lenient verifier (the refusal is ours)");
        Check(!Keyholes.Verify(key, text, Base64Url.EncodeToString(high)) && !Keyholes.Verify(key, text, c["s"]!.GetValue<string>() + "=") && !Keyholes.Verify(key + "=", text, c["s"]!.GetValue<string>()), "1.48 keyholes: a high-s twin and a padded spelling are refused, the vector's own is not");
    }
    // K2 and K1 vectors.
    foreach (var c in kc["helloHash"]!.AsArray())
        Check(Keyholes.HelloHash(c!["t"]!.GetValue<string>(), c["k"]?.GetValue<string>(), c["r"]?.GetValue<string>()) == c["h"]!.GetValue<string>(), "1.48 K2 keyholes: the QR hash is the vector's (" + c["name"] + ")");
    foreach (var c in kc["addNonce"]!.AsArray())
        Check(Keyholes.AddNonce(c!["id"]!.GetValue<string>(), c["signer"]!.GetValue<string>()) == c["nonce"]!.GetValue<string>() && LocalProofs.Nonce("lbp2", c["id"]!.GetValue<string>()) == c["plain"]!.GetValue<string>(), "1.48 K1 keyholes: the add's nonce and the plain nonce are the vector's (" + c["name"] + ")");
    Check((await Fails(async () => Keyholes.AddNonce("id", "AAAA"))).Code == "bad_request" && !Keyholes.IsPoint("AAAA") && Keyholes.IsPoint(kc["keys"]!["parent"]!["pub"]!.GetValue<string>()) && !Keyholes.IsPoint(kc["keys"]!["parent"]!["pub"]!.GetValue<string>() + "="), "1.48 K1 keyholes: the add's nonce needs a canonical 65-byte point");

    // 1.48 low s when signing: every signature is r || s with s at most n/2, from the file's ECDsa and through the device's key; 300 signatures meet a high s about 150 times before the repair.
    {
        var half = System.Numerics.BigInteger.Parse("07FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8", System.Globalization.NumberStyles.AllowHexSpecifier);
        using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = Keyholes.PublicKey(k);
        var bad = 0;
        for (var i = 0; i < 300; i++)
        {
            var sig = Keyholes.Sign(k, "text " + i);
            var s = new System.Numerics.BigInteger(Base64Url.DecodeFromChars(sig).AsSpan(32), isUnsigned: true, isBigEndian: true);
            if (s > half || sig.Length != 86 || !Keyholes.Verify(pub, "text " + i, sig)) bad++;
        }
        Check(bad == 0, "1.48 keyholes: 300 signatures all have s at most n/2, are 86 characters and verify (" + bad + " did not)");
        var dks = new DeviceKeys(new MemoryDeviceKeyStore());
        var dpub = await dks.ForAccountAsync("google", "sub-low");
        var viaKeys = Enumerable.Range(0, 100).Select(i => dks.With((key, p) => Keyholes.Sign(key, "t" + i))!).ToList();
        Check(viaKeys.All(sg => new System.Numerics.BigInteger(Base64Url.DecodeFromChars(sg).AsSpan(32), isUnsigned: true, isBigEndian: true) <= half) && Keyholes.Verify(dpub, "t0", viaKeys[0]), "1.48 keyholes: the device's key signs with low s too (header and add go through the same Sign)");
        Check(Enumerable.Range(0, 100).Select(i => Keyholes.SignAdd(dks, appId, dpub, "child", 1795000000000 + i)).All(a => Keyholes.VerifyAdd(appId, a)), "1.48 keyholes: SignAdd's signatures are low-s and verify");
    }

    // Rule 7: the app id counts UTF-16 code units, 1 to 128 (an emoji is two).
    {
        var ok = string.Concat(Enumerable.Repeat("\U0001F600", 64));
        var tooLong = ok + "\U0001F600";
        Check(ok.Length == 128 && Keyholes.AddText(ok, "k", "child", 1, "s").Contains(ok) && (await Fails(async () => Keyholes.AddText(tooLong, "k", "child", 1, "s"))).Code == "bad_request" && (await Fails(async () => Keyholes.AddText("", "k", "child", 1, "s"))).Code == "bad_request", "1.48 keyholes: an app id is 1 to 128 UTF-16 code units");
        var baseUri = new Uri("https://api.example.com/auth/v1");
        _ = new KeyholeClient(baseUri, ok, new DeviceKeys(new MemoryDeviceKeyStore()));
        Check((await Fails(async () => _ = new KeyholeClient(baseUri, tooLong, new DeviceKeys(new MemoryDeviceKeyStore())))).Code == "bad_request", "1.48 keyholes: the client counts the app id in UTF-16 code units too");
    }
}

// 1.47 the device's key: one per account, the same account the same key, another account leaves first with the old key.
{
    var store = new MemoryDeviceKeyStore();
    var keys = new DeviceKeys(store);
    Check(keys.Pub is null, "device keys: none before a sign-in");
    var a1 = await keys.ForAccountAsync("google", "sub-1");
    var a2 = await keys.ForAccountAsync("google", "sub-1", () => throw new Exception("leave must not run for the same account"));
    Check(a1 == a2 && a1 == keys.Pub && a1.Length == 87, "device keys: the same account goes on with the same key");
    Check(store.Read()!.Account == DeviceKeys.AccountHash("google", "sub-1") && DeviceKeys.AccountHash("google", "sub-1") != DeviceKeys.AccountHash("apple", "sub-1") && DeviceKeys.AccountHash("google", "sub-1").Length == 64, "device keys: the account is hex SHA-256 of provider:subject");
    string? during = null;
    var leaves = 0;
    var b = await keys.ForAccountAsync("apple", "sub-2", () => { leaves++; during = keys.Pub; return Task.CompletedTask; });
    Check(leaves == 1 && during == a1, "device keys: another account runs leave first, with the old key still the signer");
    Check(b != a1 && b == keys.Pub && store.Read()!.Account == DeviceKeys.AccountHash("apple", "sub-2"), "device keys: then a new key for the new account");
    var c = await keys.ForAccountAsync("google", "sub-1", () => throw new LoginBillingException("unreachable"));
    Check(c != a1 && c != b && c == keys.Pub, "device keys: a leave that fails does not hold the switch back, and the old key is never reused");
    keys.DeleteKey();
    Check(keys.Pub is null && store.Read() is null, "device keys: DeleteKey removes it");
    keys.DeleteKey();
    Check(keys.Pub is null, "device keys: DeleteKey with no key is nothing");
}

// 1.47 the file store: 0600 in a 0700 folder, kept across instances, replaced by another account, gone on delete.
if (!OperatingSystem.IsWindows())
{
    var tmp = Path.Combine(Path.GetTempPath(), "lb-keyholes-" + Guid.NewGuid().ToString("N"));
    try
    {
        var file = Path.Combine(tmp, "app", "login-billing", "key");
        var one = new DeviceKeys(new FileDeviceKeyStore(file));
        var pub = await one.ForAccountAsync("google", "sub-1");
        Check(File.GetUnixFileMode(file) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "device keys: the key file is 0600");
        Check(File.GetUnixFileMode(Path.GetDirectoryName(file)!) == (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute), "device keys: its folder is 0700");
        Check(!File.Exists(file + ".tmp"), "device keys: no temporary file is left");
        var two = new DeviceKeys(new FileDeviceKeyStore(file));
        Check(two.Pub == pub && await two.ForAccountAsync("google", "sub-1") == pub, "device keys: a new instance on the file finds the same key");
        var sig = two.With((k, p) => Keyholes.Sign(k, "text"))!;
        Check(Keyholes.Verify(pub, "text", sig), "device keys: the key read back from the file signs for its pub");
        var other = await two.ForAccountAsync("google", "sub-2");
        Check(other != pub && new DeviceKeys(new FileDeviceKeyStore(file)).Pub == other && File.GetUnixFileMode(file) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "device keys: another account replaces the file's key, still 0600");
        two.DeleteKey();
        Check(!File.Exists(file) && new DeviceKeys(new FileDeviceKeyStore(file)).Pub is null, "device keys: DeleteKey removes the file");
        File.WriteAllText(file, "not json");
        Check((await Fails(async () => _ = new DeviceKeys(new FileDeviceKeyStore(file)).Pub)).Code == "key_store_unavailable", "device keys: an unreadable file is key_store_unavailable, not 'no key'");
    }
    finally { Directory.Delete(tmp, true); }
}

// 1.47 the client against a fake server part: the header's fields and signature, time_off retried once, leave deleting the key without a server.
{
    var appId = "dev.example.app";
    var baseUri = new Uri("https://api.example.com/auth/v1");
    var keys = new DeviceKeys(new MemoryDeviceKeyStore());
    var pub = await keys.ForAccountAsync("google", "sub-1");
    var seen = new List<(string Path, string Body, string Header)>();
    // The fake checks what a server part checks: the header parses, the signature verifies over the text rebuilt from the request, its own origin, t near now.
    string? Judge(HttpRequestMessage r, string body, long nowMs)
    {
        var h = r.Headers.GetValues(Keyholes.HeaderName).Single();
        var m = Regex.Match(h, "^v1 k=(\\S{87}) t=(\\d+) n=(\\S{22}) s=(\\S{86})$");
        if (!m.Success || m.Groups[1].Value != pub) return "header";
        var t = long.Parse(m.Groups[2].Value);
        var text = Keyholes.RequestText(appId, pub, r.Method.Method, r.RequestUri!.PathAndQuery, Encoding.UTF8.GetBytes(body), "https://api.example.com", t, m.Groups[3].Value);
        if (!Keyholes.Verify(pub, text, m.Groups[4].Value)) return "key_invalid";
        return Math.Abs(t - nowMs) <= 120000 ? null : "time_off";
    }
    HttpResponseMessage Json(int status, string body) => new((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    var serverNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    var skew = 0L; // the fake server's clock = ours + skew
    var calls = 0;
    var nonces = new List<string>();
    var fake = new FakeHttp((r, body) =>
    {
        calls++;
        var verdict = Judge(r, body, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + skew);
        seen.Add((r.RequestUri!.AbsolutePath, body, r.Headers.GetValues(Keyholes.HeaderName).Single()));
        nonces.Add(Regex.Match(seen[^1].Header, "n=(\\S+)").Groups[1].Value);
        Check(r.Method == HttpMethod.Post && r.Headers.Authorization is null && r.Content!.Headers.ContentType!.MediaType == "application/json", "keyholes client: a POST of JSON with no pass");
        if (verdict == "time_off") return Json(401, "{\"error\":\"time_off\",\"now\":" + (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + skew) + "}");
        if (verdict is not null) return Json(401, "{\"error\":\"key_invalid\"}");
        return r.RequestUri!.AbsolutePath switch
        {
            "/auth/v1/keys/start" => Json(200, "{\"entry\":\"E1\",\"role\":\"parent\"}"),
            "/auth/v1/keys/accept" => Json(200, "{\"entry\":\"E1\",\"role\":\"child\"}"),
            "/auth/v1/keys/others" => Json(200, "{\"removed\":2}"),
            "/auth/v1/keys/leave" => Json(200, "{}"),
            _ => Json(404, "{\"error\":\"bad_request\"}"),
        };
    });
    var client = new KeyholeClient(baseUri, appId, keys, fake);

    // 1.48 11.10: a product's own call refused for the time gives back the answer's "now"; the next header is signed with it
    var before = long.Parse(System.Text.RegularExpressions.Regex.Match(client.Header("GET", new Uri(baseUri, "x"), [])!, " t=(\\d+) ").Groups[1].Value);
    client.UseServerTime(before + 300_000);
    var after = long.Parse(System.Text.RegularExpressions.Regex.Match(client.Header("GET", new Uri(baseUri, "x"), [])!, " t=(\\d+) ").Groups[1].Value);
    Check(Math.Abs(after - before - 300_000) < 5_000, "1.48 11.10 keyholes client: UseServerTime sets the clock the next header is signed with");
    client.UseServerTime(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    var started = await client.StartAsync();
    Check(started == new KeyholeEntry("E1", "parent") && seen[0].Path == "/auth/v1/keys/start" && seen[0].Body == "{\"role\":\"parent\"}", "keyholes client: start posts the parent role and reads entry and role");
    Check(calls == 1, "keyholes client: a good signature is accepted by the server's checks (header fields, signature, origin, time)");
    var add = Keyholes.SignAdd(keys, appId, Keyholes.PublicKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)), "child", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    Check(Keyholes.VerifyAdd(appId, add) && add.Signer == pub, "keyholes client: SignAdd with the device's key verifies under its pub");
    var accepted = await client.SendAddAsync(add);
    Check(accepted == new KeyholeEntry("E1", "child") && JsonNode.Parse(seen[^1].Body)!["add"]!["s"]!.GetValue<string>() == add.S && seen[^1].Path == "/auth/v1/keys/accept", "keyholes client: accept posts the add");
    Check(await client.SignOutOthersAsync() == 2 && seen[^1].Body == "{}", "keyholes client: others says how many were removed");
    Check(nonces.Distinct().Count() == nonces.Count, "keyholes client: every call has a new nonce");

    // The product's own HTTP stack: the header for the configured origin only.
    var own = new Uri("https://api.example.com/api/v1/items?x=1&y=%20z");
    var hv = client.Header("post", own, Encoding.UTF8.GetBytes("{\"a\":1}"))!;
    var hm = Regex.Match(hv, "^v1 k=(\\S{87}) t=(\\d+) n=(\\S{22}) s=(\\S{86})$");
    Check(hm.Success && hm.Groups[1].Value == pub, "keyholes client: Header gives v1 k t n s in order");
    Check(Keyholes.Verify(pub, Keyholes.RequestText(appId, pub, "POST", "/api/v1/items?x=1&y=%20z", Encoding.UTF8.GetBytes("{\"a\":1}"), "https://api.example.com", long.Parse(hm.Groups[2].Value), hm.Groups[3].Value), hm.Groups[4].Value), "keyholes client: Header's signature covers method, path with query, body and origin");
    Check(client.Header("GET", new Uri("https://evil.example/api"), []) is null && client.Header("GET", new Uri("http://api.example.com/api"), []) is null && client.Header("GET", new Uri("https://api.example.com:8443/api"), []) is null && client.Header("GET", new Uri("/api", UriKind.Relative), []) is null, "keyholes client: Header is null for another origin");
    Check(client.Header("GET", new Uri("https://API.example.com:443/ws"), []) is not null, "keyholes client: Header is given for the same origin however it is written");
    Check(new KeyholeClient(baseUri, appId, new DeviceKeys(new MemoryDeviceKeyStore()), fake).Header("GET", own, []) is null, "keyholes client: Header is null while the device has no key");
    Check((await Fails(() => new KeyholeClient(baseUri, appId, new DeviceKeys(new MemoryDeviceKeyStore()), fake).StartAsync())).Code == "no_key", "keyholes client: a call without a key is no_key");

    // time_off: the server's clock is 10 minutes ahead; the client takes the offset and retries once with a new nonce.
    skew = 600_000;
    calls = 0; nonces.Clear();
    var again = await client.StartAsync();
    Check(again.Entry == "E1" && calls == 2 && nonces[0] != nonces[1], "keyholes client: time_off then 200, retried once with a new nonce");
    calls = 0;
    await client.SignOutOthersAsync();
    Check(calls == 1, "keyholes client: the offset is kept for the next call");
    // A server that says time_off every time: one retry, then the code.
    var always = new KeyholeClient(baseUri, appId, keys, new FakeHttp((r, b) => { calls++; return Json(401, "{\"error\":\"time_off\",\"now\":1}"); }));
    calls = 0;
    var off = await Fails(() => always.StartAsync());
    Check(off.Code == "time_off" && off.Status == 401 && calls == 2, "keyholes client: a second time_off gives up with time_off");
    // Errors carry the server's code and status; a redirect is not followed.
    var refusing = new KeyholeClient(baseUri, appId, keys, new FakeHttp((r, b) => Json(403, "{\"error\":\"not_parent\"}")));
    var np = await Fails(() => refusing.SignOutOthersAsync());
    Check(np.Code == "not_parent" && np.Status == 403, "keyholes client: an error answer is its code and status");
    var redirecting = new KeyholeClient(baseUri, appId, keys, new FakeHttp((r, b) => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://evil.example/") } }));
    Check((await Fails(() => redirecting.StartAsync())).Code == "bad_response", "keyholes client: a redirect is not followed");
    Check((await Fails(async () => _ = new KeyholeClient(new Uri("http://api.example.com/auth/v1"), appId, keys))).Code == "bad_request", "keyholes client: plain http is refused for a remote host");

    // leave: the server removes it, and the key is gone either way.
    calls = 0;
    Check(await client.LeaveAsync() == SignOutResult.Delivered && seen[^1].Path == "/auth/v1/keys/leave" && keys.Pub is null, "keyholes client: leave tells the server and deletes the key");
    Check(await client.LeaveAsync() == SignOutResult.NotDelivered && calls == 1, "keyholes client: leave with no key makes no call");

    var offline = new DeviceKeys(new MemoryDeviceKeyStore());
    await offline.ForAccountAsync("google", "sub-1");
    var down = new KeyholeClient(baseUri, appId, offline, new FakeTransport(null));
    Check(await down.LeaveAsync() == SignOutResult.NotDelivered && offline.Pub is null, "keyholes client: leave deletes the key even when the server cannot be reached");
    var broken = new DeviceKeys(new MemoryDeviceKeyStore());
    await broken.ForAccountAsync("google", "sub-1");
    var rejecting = new KeyholeClient(baseUri, appId, broken, new FakeHttp((r, b) => Json(500, "{\"error\":\"internal\"}")));
    Check(await rejecting.LeaveAsync() == SignOutResult.NotDelivered && broken.Pub is null, "keyholes client: leave deletes the key when the server answers with an error");
    var gone = new DeviceKeys(new MemoryDeviceKeyStore());
    await gone.ForAccountAsync("google", "sub-1");
    var notIn = new KeyholeClient(baseUri, appId, gone, new FakeHttp((r, b) => Json(401, "{\"error\":\"not_signed_in\"}")));
    Check(await notIn.LeaveAsync() == SignOutResult.Delivered && gone.Pub is null, "keyholes client: a server that no longer has the keyhole counts as told");
    using var cancelled = new CancellationTokenSource();
    var held = new DeviceKeys(new MemoryDeviceKeyStore());
    await held.ForAccountAsync("google", "sub-1");
    var slow = new KeyholeClient(baseUri, appId, held, new FakeHttp((r, b) => { cancelled.Cancel(); throw new OperationCanceledException(cancelled.Token); }));
    await Fails2<OperationCanceledException>(() => slow.LeaveAsync(cancelled.Token));
    Check(held.Pub is null, "keyholes client: leave cancelled still deletes the key");

    // Another account through the client's leave: the old key signs the leave, then a new key is made.
    var sw = new DeviceKeys(new MemoryDeviceKeyStore());
    var oldPub = await sw.ForAccountAsync("google", "sub-1");
    string? leaveSigner = null;
    var swClient = new KeyholeClient(baseUri, appId, sw, new FakeHttp((r, b) => { leaveSigner = Regex.Match(r.Headers.GetValues(Keyholes.HeaderName).Single(), "k=(\\S+)").Groups[1].Value; return Json(200, "{}"); }));
    var newPub = await sw.ForAccountAsync("apple", "sub-9", () => swClient.LeaveAsync());
    Check(leaveSigner == oldPub && newPub != oldPub && sw.Pub == newPub, "device keys: another account's sign-in leaves with the old key through the client, then has a new key");
}

Console.WriteLine("desktop checks: all passed");
return 0;

static async Task<LoginBillingException> Fails(Func<Task> f)
{
    try { await f(); } catch (LoginBillingException e) { return e; }
    throw new Exception("expected LoginBillingException");
}

static async Task<T> Fails2<T>(Func<Task> f) where T : Exception
{
    try { await f(); } catch (T e) { return e; }
    throw new Exception("expected " + typeof(T).Name);
}

static HttpRequestMessage Req(HttpMethod m, string url, string? bearer)
{
    var r = new HttpRequestMessage(m, url);
    if (bearer is not null) r.Headers.TryAddWithoutValidation("Authorization", bearer);
    return r;
}

static HttpResponseMessage Reply(int status, string body) => new((HttpStatusCode)status) { Content = new StringContent(body) };

static string? Header(HttpResponseMessage r, string name) => r.Headers.TryGetValues(name, out var v) ? v.FirstOrDefault() : null;

static async Task<byte[]> ReadToEnd(Stream s) { var m = new MemoryStream(); await s.CopyToAsync(m); return m.ToArray(); }

// A reset already received makes the next send fail; after a plain close it is accepted (the peer answers that one with a reset).
static bool SendsAfterClose(System.Net.Sockets.TcpClient c)
{
    try { c.Client.Send([0x78]); return true; } catch (System.Net.Sockets.SocketException) { return false; }
}

static bool Refused(Action make)
{
    try { make(); return false; } catch (InvalidOperationException e) { return e.Message == "store_in_use"; }
}

static void Check(bool ok, string what)
{
    if (!ok) { Console.Error.WriteLine("FAILED: " + what); Environment.Exit(1); }
    Console.WriteLine("ok: " + what);
}

// Answers every request through one function (status 200 or what it says); the answer carries its request, as a real handler's does.
sealed class FakeHttp(Func<HttpRequestMessage, string, HttpResponseMessage> answer) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var r = answer(request, request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
        r.RequestMessage = request;
        return r;
    }
}

sealed class MemoryHomeStore : IHomeStore
{
    public string? Record { get; set; }
    public string? Read() => Record;
    public void Write(string record) => Record = record;
    public void Delete() => Record = null;
}

// Answers every request with one prepared response; null: the connection fails.
sealed class FakeTransport(HttpResponseMessage? answer) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        answer is null ? throw new HttpRequestException("connection refused") : Task.FromResult(Final(answer, request));

    // A real handler sets the final request on its answer, and 1.34 refuses an answer without it.
    private static HttpResponseMessage Final(HttpResponseMessage answer, HttpRequestMessage request) { answer.RequestMessage = request; return answer; }
}

// Answers by the wire path (the part after the base); an answer with no RequestMessage is taken as the request's own.
sealed class ByPath(Func<string, HttpResponseMessage> answer) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        var r = answer(path[(path.IndexOf("/v1/", StringComparison.Ordinal) + 4)..]);
        r.RequestMessage ??= request;
        return Task.FromResult(r);
    }
}

// Passes every request on to the real server and remembers the paths.
sealed class Counting(List<string> paths) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false })
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        paths.Add(request.RequestUri!.AbsolutePath);
        return base.SendAsync(request, cancellationToken);
    }
}

// Contract 1.31 tests: the signout call answers [status] (0: no connection); before it answers, Meanwhile runs once (a sign-in on this device). Everything else goes to the real server.
sealed class SignOutAnswer(int status) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false })
{
    public Func<Task>? Meanwhile { get; set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (!request.RequestUri!.AbsolutePath.EndsWith("/signout")) return await base.SendAsync(request, cancellationToken);
        if (Meanwhile is { } m) { Meanwhile = null; await m(); }
        if (status == 0) throw new HttpRequestException("connection refused");
        return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent("{\"error\":\"internal\"}"), RequestMessage = request };
    }
}

// 1.44 F2: a store whose write takes a while, so that the request's own end can come while the accept is writing.
sealed class SlowWriteStore(IPassStore inner, int ms) : IPassStore
{
    public StoredPass? Read() => inner.Read();
    public void Write(StoredPass p) { Thread.Sleep(ms); inner.Write(p); }
    public void Delete() => inner.Delete();
}

// A record that exists and cannot be removed (contract 1.22, 1.23).
sealed class StuckStore(StoredPass pass) : IPassStore
{
    public StoredPass? Read() => pass;
    public void Write(StoredPass p) => pass = p;
    public void Delete() => throw new LoginBillingException("pass_store_unavailable");
}

// A key store that cannot be read or written (1.48: the switch then leaves no key, never another account's).
sealed class BrokenKeyStore : IDeviceKeyStore
{
    public StoredKey? Read() => throw new LoginBillingException("key_store_unavailable");
    public StoredKey Create(string account) => throw new LoginBillingException("key_store_unavailable");
    public void Delete() => throw new LoginBillingException("key_store_unavailable");
}
