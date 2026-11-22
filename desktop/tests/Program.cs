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

Console.WriteLine("desktop checks: all passed");
return 0;

static async Task<LoginBillingException> Fails(Func<Task> f)
{
    try { await f(); } catch (LoginBillingException e) { return e; }
    throw new Exception("expected LoginBillingException");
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
        answer is null ? throw new HttpRequestException("connection refused") : Task.FromResult(answer);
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
        return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent("{\"error\":\"internal\"}") };
    }
}

// A record that exists and cannot be removed (contract 1.22, 1.23).
sealed class StuckStore(StoredPass pass) : IPassStore
{
    public StoredPass? Read() => pass;
    public void Write(StoredPass p) => pass = p;
    public void Delete() => throw new LoginBillingException("pass_store_unavailable");
}
