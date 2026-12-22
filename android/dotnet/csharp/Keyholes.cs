using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Android.Content;
using Dev.Kitepon.Loginbilling.Dotnet;

namespace Kitepon.LoginBilling;

// Contract 1.47, keyholes: the device's own key and its signed calls to a product server's keys routes (docs/keyholes.md). Every rule runs in the Kotlin part; this only translates.

/// <summary>The entry a key is in on the product's server, and its role ("parent" or "child").</summary>
public sealed record KeyholeEntry(string Entry, string Role);
/// <summary>A parent's signed add of a device's key (the reply's "add"): Key, Role, Issued (ms), Signer and S are sent as they are. The signature is never printed.</summary>
public sealed record KeyholeAdd(string Key, string Role, long Issued, string Signer, string S)
{
    public override string ToString() => "KeyholeAdd(" + Role + ")";
}
internal sealed record RemovedAnswer(int Removed);

/// <summary>
/// This device's key and its calls to a product server (contract 1.47). The key is an EC P-256 key in the Android Keystore that never leaves it.
/// One per deployment, under the same storage name as the local form. Answers arrive on the main thread.
/// </summary>
public sealed class Keyholes
{
    private readonly DotnetKeyholes kh;

    /// <summary>Uses the library’s default JVM sender.</summary>
    /// <param name="baseUrl">The product's keys prefix: the routes are baseUrl/keys/start, /accept, /others and /leave.</param>
    /// <param name="appId">The product's app id, as the server is configured with it (at most 128 characters, no new line).</param>
    public Keyholes(Context context, string baseUrl, string appId, string? storageName = null)
    {
        kh = Calls.Make(() => new DotnetKeyholes(context.ApplicationContext ?? context, baseUrl, appId, storageName));
    }

    /// <summary>Uses the product's existing cookie jar on the configured origin (https, or plain http on a loopback or private-LAN host, where the cookie and Authorization value are readable on the LAN). The optional authorization callback supplies that origin's current credential.</summary>
    public Keyholes(Context context, string baseUrl, string appId, string? storageName, CookieContainer sessionCookies,
        Func<Uri, AuthenticationHeaderValue?>? authorization = null)
    {
        var session = new SessionBridge(new KeyholeSessionTransport(baseUrl, sessionCookies, authorization));
        kh = Calls.Make(() => new DotnetKeyholes(context.ApplicationContext ?? context, baseUrl, appId, storageName, session));
    }

    private sealed class SessionBridge(KeyholeSessionTransport transport) : Java.Lang.Object, IHttpsTransport
    {
        public void Send(string url, string method, byte[]? body, string keyHeader, IHttpsReply reply) =>
            _ = SendAsync(url, method, body, keyHeader, reply);

        private async Task SendAsync(string url, string method, byte[]? body, string keyHeader, IHttpsReply reply)
        {
            (int Status, string Body) result;
            try { result = await transport.SendAsync(url, method, body, keyHeader).ConfigureAwait(false); }
            catch (LoginBillingException error) { reply.Fail(error.Code, error.Status); return; }
            catch (Exception) { reply.Fail("request_failed", 0); return; }
            reply.Complete(result.Status, result.Body);
        }
    }

    internal static KeyholeEntry Entry(string? json) => JsonSerializer.Deserialize(json!, Wire.Default.KeyholeEntry)!;

    internal DotnetKeyholes Native => kh;

    /// <summary>The entry and current server-side role of the original device key.</summary>
    public async Task<KeyholeEntry> MeAsync() => Entry(await Calls.Call(kh.Me));

    /// <summary>For the product's own HTTP stack: the value of the Login-Billing-Key header for a request to <paramref name="url"/>, signed now. Null for any other origin than baseUrl's, and while no key is kept. Blocking (the Keystore): call it off the UI thread.</summary>
    public string? Header(string method, string url, byte[]? body = null) => kh.Header(method, url, body);

    /// <summary>1.48 11.10: when the product's own call is refused with 401 time_off, give the answer's "now" (the server's ms, from the JSON body { "error": "time_off", "now": ... }); every later <see cref="Header"/> is signed with that clock. Then sign the call again, once.</summary>
    public void UseServerTime(long nowMs) => kh.UseServerTime(nowMs);

    /// <summary>keys/start: this device becomes the first keyhole of a new entry, its one parent. 1.49: call it only when the person chooses "start here" on the first device; the library never calls it.</summary>
    public async Task<KeyholeEntry> StartAsync() => Entry(await Calls.Call(kh.Start));

    /// <summary>keys/accept: the parent's add (the reply's "add") puts this device's key into the parent's entry.</summary>
    public async Task<KeyholeEntry> SendAddAsync(KeyholeAdd add) =>
        Entry(await Calls.Call(cb => kh.SendAdd(JsonSerializer.Serialize(add, Wire.Default.KeyholeAdd), cb)));

    /// <summary>keys/others (a parent only): removes every other keyhole of this device's entry; how many.</summary>
    public async Task<int> SignOutOthersAsync() =>
        JsonSerializer.Deserialize((await Calls.Call(kh.SignOutOthers))!, Wire.Default.RemovedAnswer)!.Removed;

    /// <summary>keys/leave, then this device's key is deleted, also when the server cannot be reached. True when the server took the keyhole out.</summary>
    public async Task<bool> LeaveAsync() => await Calls.Call(kh.Leave) == "removed";

    /// <summary>The kept key's public point (87 characters), or null when none is kept.</summary>
    public string? PublicKey() => kh.PublicKey();

    /// <summary>The public key for this account (provider and subject). When another account's key is kept it leaves first (keys/leave), the key is deleted and a new one made.</summary>
    public async Task<string> SwitchToAsync(string provider, string subject) => (await Calls.Call(cb => kh.SwitchTo(provider, subject, cb)))!;

    /// <summary>1.73 (11.2): the key of a parent that has not signed in yet, made with no Apple or Google sign-in (the kept key when there is one); its public point. <c>StartAsync</c> and the signed calls use it at once; the first sign-in (<see cref="SwitchToAsync"/>, or the local form's sign-in under the same storage name) binds this same key to its account in place: no new key, no leave.</summary>
    public string EnsureUnboundKey() => kh.EnsureUnboundKey();

    /// <summary>The product's account deletion calls this after <see cref="LeaveAsync"/>.</summary>
    public void DeleteKey() => kh.DeleteKey();
}
