using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// The desktop return of a web sign-in (contract 1.20): a raw socket on the literal 127.0.0.1, a free port and a random path made for this
/// login. One matching GET is answered with a page that loads nothing from outside (no referrer, no cache), then the socket closes; other
/// requests get 404. Nothing can be typed in.
/// </summary>
internal sealed class LoopbackReturn : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly string path;
    public string Address { get; }

    public LoopbackReturn()
    {
        listener.Start(1);
        path = "/" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Address = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + path;
    }

    /// <summary>The return's query parameters, or null when nothing came within <paramref name="timeout"/>.</summary>
    public async Task<Dictionary<string, string>?> AwaitAsync(TimeSpan timeout, CancellationToken ct)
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
                var target = await RequestTarget(stream, deadline.Token).ConfigureAwait(false);
                var q = target?.Split('?', 2);
                if (q is null || q[0] != path)
                {
                    await Respond(stream, 404, "Not found.").ConfigureAwait(false);
                    continue;
                }
                var p = Parse(q.Length > 1 ? q[1] : "");
                await Respond(stream, 200, p.ContainsKey("result") ? "You are signed in. You can close this window and return to the app." : "The sign-in ended. Return to the app.").ConfigureAwait(false);
                return p;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        finally { listener.Stop(); }
    }

    public void Dispose() => listener.Stop();

    /// <summary>The target of "GET target HTTP/1.x"; at most 8 KB is read.</summary>
    private static async Task<string?> RequestTarget(NetworkStream stream, CancellationToken ct)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (line.Count < 8192)
        {
            using var t = CancellationTokenSource.CreateLinkedTokenSource(ct);
            t.CancelAfter(5000);
            if (await stream.ReadAsync(one, t.Token).ConfigureAwait(false) == 0 || one[0] == '\n') break;
            if (one[0] != '\r') line.Add(one[0]);
        }
        var parts = Encoding.ASCII.GetString(line.ToArray()).Split(' ');
        return parts.Length == 3 && parts[0] == "GET" && parts[2].StartsWith("HTTP/", StringComparison.Ordinal) ? parts[1] : null;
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

    private static async Task Respond(NetworkStream stream, int status, string text)
    {
        var body = Encoding.UTF8.GetBytes("<!doctype html><meta charset=\"utf-8\"><title>Sign-in</title><p>" + text + "</p>");
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + (status == 200 ? " OK" : " Not Found") + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + body.Length +
            "\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(head).ConfigureAwait(false);
        await stream.WriteAsync(body).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }
}
