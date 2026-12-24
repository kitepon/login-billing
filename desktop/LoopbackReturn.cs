using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// The desktop return of a web sign-in (contract 1.20): a raw socket on the literal 127.0.0.1, a free port and a random path made for this
/// login. One matching GET is answered with a page that loads nothing from outside (no referrer, no cache, its icon inline), then the socket closes;
/// other requests get 404, and a connection that has not sent its whole request (head, and for a POST its body) within 5 s (in all, not per byte) is dropped while the wait goes on. Nothing can be typed in.
/// 1.46: besides the GET, a POST of application/x-www-form-urlencoded (at most 16 KiB, a Content-Length required) to the same path is the return too: its fields are the parameters
/// (the static page of Apple's web sign-in passes id_token, state and error on this way). A GET or POST whose state is not the awaited one (or has none) is 404; a missing, oversized or other-typed body is 400.
/// </summary>
internal sealed class LoopbackReturn : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly string path;
    private readonly byte[] pathBytes;
    private const int MaxForm = 16384;
    public string Address { get; }

    public LoopbackReturn()
    {
        if (OperatingSystem.IsWindows()) listener.ExclusiveAddressUse = true; // no other local process can bind this port with SO_REUSEADDR
        listener.Start(1);
        path = "/" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        pathBytes = Encoding.ASCII.GetBytes(path);
        Address = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + path;
    }

    /// <summary>The return's query parameters (a POST's form fields, 1.46), or null when nothing came within <paramref name="timeout"/>. A return, GET or POST, that does not carry exactly <paramref name="state"/> (1.38, 1.46, 1.48) is not the return: it gets 404 and the wait goes on.</summary>
    public async Task<Dictionary<string, string>?> AwaitAsync(TimeSpan timeout, CancellationToken ct, string state)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        try
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync(deadline.Token).ConfigureAwait(false);
                var stream = client.GetStream();
                stream.ReadTimeout = 5000;
                Request? req;
                // A connection that sends no request in time or goes away (a browser's spare socket) is not the return: drop it and wait on.
                try { req = await ReadRequest(stream, path, deadline.Token).ConfigureAwait(false); }
                catch (Exception e) when ((e is OperationCanceledException or IOException) && !deadline.IsCancellationRequested) { continue; }
                if (req is null || req.Status != 0)
                {
                    await Respond(stream, req?.Status ?? 404, req?.Status == 400 ? Page.BadRequest : Page.NotFound, req?.Languages).ConfigureAwait(false);
                    continue;
                }
                var p = Parse(req.Query);
                if (p.GetValueOrDefault("state") != state) // 1.48: every return needs its own state, GET and POST alike
                {
                    await Respond(stream, 404, Page.NotFound, req.Languages).ConfigureAwait(false);
                    continue;
                }
                var signedIn = (!string.IsNullOrEmpty(p.GetValueOrDefault("code")) || !string.IsNullOrEmpty(p.GetValueOrDefault("id_token"))) && string.IsNullOrEmpty(p.GetValueOrDefault("error"));
                // 1.46: Apple's error code is shown on the screen at that moment, and kept nowhere.
                var apple = req.Post && p.TryGetValue("error", out var code) && code.Length > 0 ? code[..Math.Min(code.Length, 64)] : null;
                await Respond(stream, 200, signedIn ? Page.SignedIn : Page.Ended, req.Languages, apple).ConfigureAwait(false);
                return p;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        finally { listener.Stop(); }
    }

    public void Dispose() => listener.Stop();

    /// <summary>What <see cref="ReadRequest"/> found: a Status other than 0 is the answer to give (404 or 400); otherwise the request is for our path and Query holds its query string (GET) or its form body (POST).</summary>
    private sealed record Request(int Status, bool Post, string Query, string Languages);

    /// <summary>The texts of the return page, in the order of GeneratedWords.ReturnPage after the title.</summary>
    private enum Page { SignedIn, Ended, NotFound, BadRequest }

    /// <summary>Reads "GET target HTTP/1.x" or "POST target HTTP/1.x" with its form body. The whole head is read, to its empty line (at most 8 KB): a close with unread bytes resets
    /// the connection, and a browser that has not read the page yet then shows an error instead of it. Null: not a GET or POST. A POST is read to its Content-Length (at most 16 KiB) before it is judged.</summary>
    private static async Task<Request?> ReadRequest(NetworkStream stream, string path, CancellationToken ct)
    {
        var line = new List<byte>();
        var headers = new List<string>();
        var one = new byte[1];
        int lines = 0, length = 0;
        // 1.34: one deadline for the whole request, not per read, so a peer that sends a byte now and then cannot hold the wait.
        using var t = CancellationTokenSource.CreateLinkedTokenSource(ct);
        t.CancelAfter(5000);
        for (var n = 0; n < 8192; n++)
        {
            if (await stream.ReadAsync(one, t.Token).ConfigureAwait(false) == 0) break;
            if (one[0] == '\r') continue;
            if (one[0] != '\n') { line.Add(one[0]); length++; continue; }
            if (length == 0 && lines > 0) break;
            headers.Add(Encoding.ASCII.GetString(line.ToArray()));
            line.Clear();
            lines++;
            length = 0;
        }
        var parts = headers.Count > 0 ? headers[0].Split(' ') : [];
        // the header may come on several lines (RFC 9110 5.3); it only picks the page's language
        var languages = string.Join(",", headers.Skip(1).Select(h => h.Split(':', 2)).Where(kv => kv.Length == 2 && kv[0].Trim().Equals("Accept-Language", StringComparison.OrdinalIgnoreCase)).Select(kv => kv[1].Trim()));
        if (parts.Length != 3 || !parts[2].StartsWith("HTTP/", StringComparison.Ordinal) || parts[0] is not ("GET" or "POST")) return new Request(404, false, "", languages);
        var target = parts[1].Split('?', 2);
        var ours = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(target[0]), Encoding.ASCII.GetBytes(path));
        if (parts[0] == "GET") return ours ? new Request(0, false, target.Length > 1 ? target[1] : "", languages) : new Request(404, false, "", languages);
        string? type = null, size = null;
        foreach (var h in headers.Skip(1))
        {
            var kv = h.Split(':', 2);
            if (kv.Length != 2) continue;
            if (kv[0].Trim().Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) type = kv[1].Trim();
            else if (kv[0].Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) size = kv[1].Trim();
        }
        if (!int.TryParse(size, System.Globalization.NumberStyles.None, null, out var count) || count > MaxForm) return new Request(ours ? 400 : 404, true, "", languages);
        // The body is read before a refusal too: Windows resets a close with unread bytes, and the sender then never sees the answer.
        var body = new byte[count];
        await stream.ReadExactlyAsync(body, t.Token).ConfigureAwait(false);
        if (!ours) return new Request(404, true, "", languages);
        if (!"application/x-www-form-urlencoded".Equals(type?.Split(';')[0].Trim(), StringComparison.OrdinalIgnoreCase)) return new Request(400, true, "", languages);
        return new Request(0, true, Encoding.UTF8.GetString(body), languages);
    }

    private static Dictionary<string, string> Parse(string query)
    {
        var d = new Dictionary<string, string>();
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = pair.Split('=', 2);
            d[Uri.UnescapeDataString(kv[0].Replace('+', ' '))] = kv.Length > 1 ? Uri.UnescapeDataString(kv[1].Replace('+', ' ')) : "";
        }
        return d;
    }

    private static async Task Respond(NetworkStream stream, int status, Page page, string? languages, string? apple = null)
    {
        var id = Locales.Match(languages);
        var words = GeneratedWords.ReturnPage[id];
        var extra = apple is null ? "" : "<p>Apple: " + WebUtility.HtmlEncode(apple) + "</p>";
        var body = Encoding.UTF8.GetBytes("<!doctype html><html lang=\"" + id + "\" dir=\"ltr\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><link rel=\"icon\" href=\"data:,\"><title>" + words[0] + "</title>" +
            "<style>body{margin:0;padding:24px;font:18px/1.6 system-ui,sans-serif;background:#F8F5EF;color:#111B35;overflow-wrap:anywhere}p{max-width:30em;margin:0 auto 12px}</style><p>" + words[1 + (int)page] + "</p>" + extra);
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + (status == 200 ? " OK" : status == 400 ? " Bad Request" : " Not Found") + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + body.Length +
            "\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        try
        {
            await stream.WriteAsync(head).ConfigureAwait(false);
            await stream.WriteAsync(body).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }
        catch (IOException) { } // the browser left; what it sent is still the answer
    }
}
