using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// An open request of the local form (contract 1.36): the QR to show and the wait for the phone's reply. It listens on this device's private
/// addresses only, takes the first reply that opens under its key (one that does not parse or names another request is dropped and the wait goes on), answers it with a sealed "taken" (a "none" reply too: 1.38) and closes; an error accepting one connection ends that connection only; a connection whose open frame (the phone's first, sealed) does not arrive within 5 seconds or does not
/// open is dropped and the wait goes on; at most 8 connections at once; it closes after 10 minutes anyway (<see cref="AwaitPaidAsync"/> then fails with request_expired).
/// </summary>
public sealed class LocalRequest : IDisposable
{
    private const int MaxConnections = 8;
    private readonly string id;
    private readonly byte[] key;
    private readonly string token;
    private readonly List<TcpListener> listeners = [];
    private readonly HashSet<IPAddress> allowed = [];

    // One spelling per address: an IPv4-mapped IPv6 address as IPv4, no IPv6 scope.
    private static IPAddress Plain(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a.AddressFamily == AddressFamily.InterNetworkV6 ? new IPAddress(a.GetAddressBytes()) : a;
    private readonly CancellationTokenSource life = new();
    private readonly CancellationToken stop; // taken once: the source is disposed with the request
    private readonly TimeSpan lifetime, openTimeout;
    private readonly Func<LocalReply, CancellationToken, Task<LocalPaid>> take;
    private readonly Action<string> release;
    private readonly Func<TcpListener, CancellationToken, ValueTask<TcpClient>> accept;
    private readonly TaskCompletionSource<LocalPaid> result = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int active, claimed, settled;

    /// <summary>The text to show as a QR code ("lbq4:..."): the request id, the one-time key, this device's private addresses, the port, and the hash of the device's own token (Google's, or from 1.46 Apple's).</summary>
    public string Qr { get; internal set; }

    /// <summary>1.60: the join code (the join link to the parent app that carries the QR's fields and the hello) to show as text beside the QR; null when there is no app id to address it to.</summary>
    public string? Code { get; }
    private readonly Func<string, string?> buildCode;
    internal Func<string, CancellationToken, Task<string>>? IdentifyCode { get; set; }

    /// <summary>Produces a join code with a fresh identity proof bound to this request's device key and role.</summary>
    public async Task<string> BoundCodeAsync(CancellationToken ct = default)
    {
        if (IsSettled) throw new LoginBillingException("request_gone");
        if (Code is not null) return Code;
        var identify = IdentifyCode ?? throw new LoginBillingException("bad_request");
        if (KeyPub is not { } pub || KeyRole is not { } role || buildCode("") is null) throw new LoginBillingException("bad_request");
        var proof = await identify(LocalWire.CodeIdentityNonce(id, pub, role), ct).ConfigureAwait(false);
        if (IsSettled) throw new LoginBillingException("request_gone");
        return buildCode(proof) ?? throw new LoginBillingException("bad_request");
    }

    /// <summary>When this request closes by itself (10 minutes after it was made).</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>The subject of this device's own token (1.46: every request carries one, Google's or Apple's); what a reply's pt must equal.</summary>
    internal string OwnSub { get; }

    /// <summary>The provider of this device's own token ("google" or "apple"); the provider a reply's pt must be of.</summary>
    internal string Provider { get; }

    internal string Id => id;

    /// <summary>1.47: this device's pub and role as the hello carried them (null: the part has no keyholes or the device has no key); what a reply's add must name.</summary>
    internal string? KeyPub { get; }
    internal string? KeyRole { get; }

    /// <summary>
    /// 1.47 (docs/keyholes.md section 10): the parent phone's add for this device's key, checked (signature, this key, this role), or null. Readable once <see cref="AwaitPaidAsync"/> ended, as paid and also as not_paid for a "none" reply;
    /// the product sends it with <see cref="KeyholeClient.SendAddAsync"/>, this part does not.
    /// </summary>
    public Add? Add { get; internal set; }

    /// <summary>1.63: set before the wait ends: the reply was "none" (its not_paid is no refusal) / the code the store proof was refused with.</summary>
    internal volatile bool NoneReply;
    internal volatile string? RefusedCode;

    /// <summary>True once the request ended (taken, refused, closed or expired).</summary>
    internal bool IsSettled => Volatile.Read(ref settled) == 1;

    internal LocalRequest(string id, byte[] key, string provider, string token, string hash, string ownSub, IReadOnlyList<IPAddress> addresses, DateTimeOffset expiresAt, TimeSpan lifetime, TimeSpan openTimeout,
        Func<LocalReply, CancellationToken, Task<LocalPaid>> take, Action<string> release, Func<TcpListener, CancellationToken, ValueTask<TcpClient>> accept, string? keyPub = null, string? keyRole = null, string? parentAppId = null, string? ownAppId = null, string? wantingAppId = null)
    {
        stop = life.Token;
        KeyPub = keyPub; KeyRole = keyRole;
        this.id = id; this.key = key; Provider = provider; this.token = token; this.lifetime = lifetime; this.openTimeout = openTimeout; this.take = take; this.release = release; this.accept = accept;
        OwnSub = ownSub;
        ExpiresAt = expiresAt;
        // 0.22.1 (contract 1.50): one listener on one port for every interface (per-address listeners on one port can be refused, and the QR lost the address silently).
        // A connection is taken only when its local address is one of these private addresses (see Listen); any other is closed before anything is read or written.
        if (addresses.Count == 0) throw new LoginBillingException("unreachable_same_wifi");
        foreach (var a in addresses) allowed.Add(Plain(a));
        var l = new TcpListener(IPAddress.IPv6Any, 0);
        try
        {
            l.Server.DualMode = true;
            if (OperatingSystem.IsWindows()) l.ExclusiveAddressUse = true; // no other local process can take this port over
            l.Start(MaxConnections);
        }
        catch (SocketException) { l.Dispose(); throw new LoginBillingException("unreachable_same_wifi"); }
        listeners.Add(l);
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        Qr = LocalWire.MakeQr(id, key, addresses, port, hash);
        buildCode = proof => LocalWire.MakeCode(parentAppId ?? ownAppId, id, key, addresses, port, proof, keyPub, keyRole, wantingAppId ?? ownAppId);
        Code = keyPub is null ? buildCode(token) : null; // 1.60: addressed to the answering app, naming this one (1.62: or wantingAppId) for the return
    }

    /// <summary>Starts taking connections and the 10-minute clock; called once, after the request is registered.</summary>
    internal void Begin()
    {
        stop.Register(() => Settle(null, new LoginBillingException("request_expired")));
        life.CancelAfter(lifetime);
        foreach (var l in listeners) _ = Listen(l);
    }

    /// <summary>Waits for the phone's reply and answers what it proves. Fails with the accept code of the reply (other_account, product_unknown, ended ..., not_paid for a "none" reply, sent after its taken), request_gone when a sign-out or a sign-in of another subject ended it, request_expired after the 10 minutes, or an ObjectDisposedException when the request was disposed.</summary>
    public Task<LocalPaid> AwaitPaidAsync(CancellationToken ct = default) => result.Task.WaitAsync(ct);

    /// <summary>
    /// 1.63: once a reply was taken, answers what it came to (<see cref="LocalOutcome"/>): the add, the purchase, the code the store proof was refused with. Fails only when no reply was taken
    /// (request_gone, request_expired, an ObjectDisposedException) or the reply failed before its add was taken (request_invalid, proof_invalid, other_account ...), as <see cref="AwaitPaidAsync"/> does.
    /// </summary>
    public Task<LocalOutcome> AwaitOutcomeAsync(CancellationToken ct = default) => OutcomeOf(result.Task.WaitAsync(ct));

    private async Task<LocalOutcome> OutcomeOf(Task<LocalPaid> ended)
    {
        try { var paid = await ended.ConfigureAwait(false); return new(Add, paid, null); } // Add is read after the end: it is set before
        catch (LoginBillingException e) when (NoneReply && e.Code == "not_paid") { return new(Add, null, null); }
        catch (LoginBillingException e) when (RefusedCode is not null && e.Code == RefusedCode) { return new(Add, null, RefusedCode); }
    }

    /// <summary>Closes the listeners and the wait (nothing is left listening).</summary>
    /// <summary>The part's keep path for <see cref="KeepSignIn"/>, set by <see cref="DesktopLocal"/>.</summary>
    internal Action<LocalRequest>? Keep { get; set; }

    /// <summary>
    /// 1.52 (11.12, one sign-in on the first-use path): keeps this request's own checked sign-in (provider and subject) as SignInLocalAsync keeps one, with no browser
    /// (the key was switched when the request was made), then ends the request. Call it when the person chooses "start here", then start. request_gone once the request is no longer open.
    /// </summary>
    public void KeepSignIn() => (Keep ?? throw new LoginBillingException("request_gone"))(this);

    public void Dispose()
    {
        Settle(null, new ObjectDisposedException(nameof(LocalRequest)));
        life.Dispose();
    }

    /// <summary>Ends the request once: stops listening, forgets the id and answers the wait.</summary>
    internal void Settle(LocalPaid? paid, Exception? error)
    {
        if (TryClaim()) Finish(paid, error);
    }

    /// <summary>F2: takes the end of the request without completing it: true for the one caller that wins. The caller then writes what it must and calls <see cref="Complete"/> or <see cref="Fail"/>; a later Settle finds it taken.</summary>
    internal bool TryClaim() => Interlocked.CompareExchange(ref settled, 1, 0) == 0;

    /// <summary>Completes a request this caller claimed, as paid.</summary>
    internal void Complete(LocalPaid paid) => Finish(paid, null);

    /// <summary>Completes a request this caller claimed, with the error.</summary>
    internal void Fail(Exception error) => Finish(null, error);

    private void Finish(LocalPaid? paid, Exception? error)
    {
        foreach (var l in listeners) l.Stop();
        release(id);
        if (paid is not null) result.TrySetResult(paid); else result.TrySetException(error!);
        try { life.Cancel(); } catch (ObjectDisposedException) { }
    }

    private async Task Listen(TcpListener l)
    {
        while (true)
        {
            TcpClient c;
            try { c = await accept(l, stop).ConfigureAwait(false); }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { return; } // the request ended
            catch (Exception)
            {
                // 1.38 (L2): an error accepting one connection (a reset, a full table ...) ends that connection only; the request's own end stops the loop. The pause keeps a persistent error from spinning.
                if (IsSettled) return;
                try { await Task.Delay(50, stop).ConfigureAwait(false); } catch (OperationCanceledException) { return; }
                continue;
            }
            if (c.Client.LocalEndPoint is not IPEndPoint local || !allowed.Contains(Plain(local.Address))) { c.Dispose(); continue; } // 1.50: not one of the QR's addresses: closed before anything
            if (Interlocked.Increment(ref active) > MaxConnections) { Interlocked.Decrement(ref active); c.Dispose(); continue; }
            _ = Serve(c);
        }
    }

    private async Task Serve(TcpClient client)
    {
        try
        {
            using var c = client;
            var stream = c.GetStream();
            LocalReply reply;
            try
            {
                // 1.36 step 3b: the phone's sealed open comes first, within the time; a device without the key cannot hold a slot, and gets no hello.
                using (var due = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    due.CancelAfter(openTimeout);
                    if (JsonNode.Parse(await LocalWire.ReadFrameAsync(stream, key, id, "open", due.Token).ConfigureAwait(false))!["v"]!.GetValue<int>() != 1) return;
                }
                var hello = new JsonObject { ["v"] = 1, ["t"] = token };
                if (KeyPub is not null && KeyRole is not null) { hello["k"] = KeyPub; hello["r"] = KeyRole; } // 1.47 section 10
                await stream.WriteAsync(LocalWire.Seal(key, id, "hello", hello.ToJsonString()), stop).ConfigureAwait(false);
                reply = LocalReply.Parse(await LocalWire.ReadFrameAsync(stream, key, id, "reply", stop).ConfigureAwait(false));
                if (reply.Id != id) return;
            }
            catch (Exception) { return; } // no open or no reply under this key in time (or the phone left): drop it and wait on
            await Claim(reply, stream).ConfigureAwait(false);
        }
        finally { Interlocked.Decrement(ref active); }
    }

    /// <summary>
    /// The one claim of a reply, for a connection (<paramref name="stream"/>: taken goes back on it) and for <see cref="TakeSealedAsync"/> (null: no phone to tell). One reply only: false when another has the claim.
    /// </summary>
    private async Task<bool> Claim(LocalReply reply, NetworkStream? stream)
    {
        if (Interlocked.Exchange(ref claimed, 1) == 1) return false;
        async Task Told() { if (stream is not null) await Taken(stream).ConfigureAwait(false); }
        var none = reply.Store == "none";
        if (none) await Told().ConfigureAwait(false); // 1.38: "none" (no purchase) is taken too: the phone is answered first, then the wait reports not_paid
        try { await take(reply, stop).ConfigureAwait(false); }
        catch (Exception e)
        {
            if (!none && Add is not null) await Told().ConfigureAwait(false); // 1.57: a refused proof after the add was taken: the phone still hears taken (its add stands); a refusal before the add sends nothing
            Settle(null, e);
            return true;
        }
        if (!none) await Told().ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// 1.60: a reply that came in a return link (nonce, ciphertext, tag), opened under this request's key (sealed_invalid) and claimed like one from a connection: not a version 1 reply with an s: request_invalid;
    /// another request's id, a second reply or past the lifetime: request_gone. Answers what <see cref="AwaitOutcomeAsync"/> answers, with the same refusals.
    /// </summary>
    internal async Task<LocalOutcome> TakeSealedAsync(byte[] sealedBody)
    {
        LocalReply reply;
        try { reply = LocalReply.Parse(LocalWire.Open(key, id, "reply", sealedBody)); }
        catch (Exception e) when (LocalProofs.IsBadInput(e)) { throw new LoginBillingException("request_invalid"); }
        if (reply.Id != id || stop.IsCancellationRequested || !await Claim(reply, null).ConfigureAwait(false)) throw new LoginBillingException("request_gone");
        return await OutcomeOf(result.Task).ConfigureAwait(false);
    }

    private async Task Taken(NetworkStream stream)
    {
        using var t = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try { await stream.WriteAsync(LocalWire.Seal(key, id, "taken", "{\"v\":1,\"taken\":true}"), t.Token).ConfigureAwait(false); }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { } // the phone left; the reply stands
    }
}
