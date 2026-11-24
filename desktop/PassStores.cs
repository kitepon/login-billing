using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>What the device keeps: the local form's record (Pass holds its JSON, Kind is "local").</summary>
public sealed record StoredPass(string Pass, string Kind, string? K)
{
    // Neither the record nor K is ever printed.
    public override string ToString() => "StoredPass(" + Kind + ")";
}

/// <summary>Where the record lives. A read error throws; it is never read as "no record". A store that does not exist yet is "no record" (contract 1.23).</summary>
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
/// The record in one file (contract section 7): on Windows sealed with DPAPI for the current user; elsewhere a file only its owner can read
/// (0600 in a 0700 folder). Written to a temporary file and moved into place, so a crash never leaves half a record.
/// </summary>
public sealed class FilePassStore(string path) : IPassStore
{
    internal string FullPath => Path.GetFullPath(path);

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("kitepon-login-billing");

    /// <summary>The usual place of the app's store file: %LOCALAPPDATA%\app\login-billing\pass, or $XDG_DATA_HOME (~/.local/share)/app/login-billing/pass; the local form keeps its record beside it (<see cref="LocalStore.ForApp"/>).</summary>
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
            return new StoredPass(o["pass"]!.GetValue<string>(), o["kind"]!.GetValue<string>(), o["k"]?.GetValue<string>());
        }
        catch (Exception) { throw new LoginBillingException("pass_store_unavailable"); }
    }

    public void Write(StoredPass pass)
    {
        var json = new JsonObject { ["pass"] = pass.Pass, ["kind"] = pass.Kind };
        if (pass.K is not null) json["k"] = pass.K;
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
