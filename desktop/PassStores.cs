using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>
/// What the device keeps: the opaque pass, its kind ("signed", "handoff", "store") and K when a sign-in gave it. <paramref name="Origin"/>
/// (contract 1.29): the base origin of the instance that wrote it; null in a record from before 0.18.6, which is read as the instance's own.
/// </summary>
public sealed record StoredPass(string Pass, string Kind, string? K, string? Origin = null)
{
    // Neither the pass nor K is ever printed.
    public override string ToString() => "StoredPass(" + Kind + ")";
}

/// <summary>Where the pass lives. A read error throws; it is never read as "no pass". A store that does not exist yet is "no pass" (contract 1.23).</summary>
public interface IPassStore
{
    StoredPass? Read();
    void Write(StoredPass pass);
    void Delete();
}

public sealed class MemoryPassStore : IPassStore
{
    private StoredPass? stored;
    public StoredPass? Read() => stored;
    public void Write(StoredPass pass) => stored = pass;
    public void Delete() => stored = null;
}

/// <summary>
/// The pass in one file (contract section 7): on Windows sealed with DPAPI for the current user; elsewhere a file only its owner can read
/// (0600 in a 0700 folder). Written to a temporary file and moved into place, so a crash never leaves half a pass.
/// </summary>
public sealed class FilePassStore(string path) : IPassStore
{
    /// <summary>Contract 1.29: two stores on one file are one store (StoreClaims).</summary>
    internal string FullPath => Path.GetFullPath(path);

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("kitepon-login-billing");

    /// <summary>The usual place: %LOCALAPPDATA%\app\login-billing\pass, or $XDG_DATA_HOME (~/.local/share)/app/login-billing/pass.</summary>
    public static FilePassStore ForApp(string app)
    {
        var root = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Environment.GetEnvironmentVariable("XDG_DATA_HOME") is { Length: > 0 } x ? x : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        return new FilePassStore(Path.Combine(root, app, "login-billing", "pass"));
    }

    public StoredPass? Read()
    {
        if (!File.Exists(path)) return null;
        try
        {
            var bytes = File.ReadAllBytes(path);
            if (OperatingSystem.IsWindows()) bytes = ProtectedData.Unprotect(bytes, Entropy, DataProtectionScope.CurrentUser);
            var o = JsonNode.Parse(bytes)!.AsObject();
            return new StoredPass(o["pass"]!.GetValue<string>(), o["kind"]!.GetValue<string>(), o["k"]?.GetValue<string>(), o["origin"]?.GetValue<string>());
        }
        catch (Exception) { throw new LoginBillingException("pass_store_unavailable"); }
    }

    public void Write(StoredPass pass)
    {
        var json = new JsonObject { ["pass"] = pass.Pass, ["kind"] = pass.Kind };
        if (pass.K is not null) json["k"] = pass.K;
        if (pass.Origin is not null) json["origin"] = pass.Origin;
        var bytes = Encoding.UTF8.GetBytes(json.ToJsonString());
        try
        {
            var dir = Path.GetDirectoryName(path)!;
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
                bytes = ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser);
            }
            else
            {
                Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            var tmp = path + ".tmp";
            var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var f = new FileStream(tmp, options)) { f.Write(bytes); f.Flush(true); }
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception) { throw new LoginBillingException("pass_store_unavailable"); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Delete()
    {
        // Contract 1.23: a folder not made yet (a fresh install) has nothing to remove; File.Delete already ignores a missing file.
        try { File.Delete(path); }
        catch (DirectoryNotFoundException) { }
        catch (Exception) { throw new LoginBillingException("pass_store_unavailable"); }
    }
}

/// <summary>
/// Contract 1.29: an instance uses a kept record only when its origin is the instance's own. Another origin's record is neither sent nor
/// overwritten nor removed: pass_store_unavailable (detail other_origin). A record from before 0.18.6 has no origin: it is read as before
/// and gets the origin at its next write. An unreadable record may still be replaced as contract 1.22 says.
/// </summary>
internal sealed class OriginStore(IPassStore inner, string origin) : IPassStore
{
    internal const string OtherOrigin = "other_origin";

    public StoredPass? Read()
    {
        var p = inner.Read();
        if (p?.Origin is { } o && o != origin) throw new LoginBillingException("pass_store_unavailable", 0, OtherOrigin);
        return p;
    }

    public void Write(StoredPass pass) { OwnOrUnreadable(); inner.Write(pass with { Origin = origin }); }
    public void Delete() { OwnOrUnreadable(); inner.Delete(); }

    private void OwnOrUnreadable()
    {
        try { Read(); }
        catch (LoginBillingException e) when (e.Detail != OtherOrigin) { }
    }
}

/// <summary>
/// Contract 1.29: in one process, an instance on a store that a live instance of another origin uses is refused when it is made (store_in_use,
/// a programming error). The same origin may make it again. A FilePassStore is told apart by its full path, a store of the product's by its
/// reference; two objects of the product's over one place cannot be told apart (the record's origin still keeps the pass from the wrong server).
/// </summary>
internal static class StoreClaims
{
    private sealed record Claim(object Key, string Origin, WeakReference Owner);
    private static readonly List<Claim> claims = [];

    public static void Take(IPassStore store, string origin, object owner)
    {
        object key = store is FilePassStore f ? f.FullPath : new WeakReference(store);
        bool Same(Claim c) => key is string path ? c.Key is string p && p == path : c.Key is WeakReference w && ReferenceEquals(w.Target, store);
        lock (claims)
        {
            claims.RemoveAll(c => !c.Owner.IsAlive || (c.Key is WeakReference w && !w.IsAlive));
            if (claims.Any(c => Same(c) && c.Origin != origin)) throw new InvalidOperationException("store_in_use");
            claims.Add(new Claim(key, origin, new WeakReference(owner)));
        }
    }
}
