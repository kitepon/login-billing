using System.Buffers.Text;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>The device's one key and the account it belongs to (account = hex SHA-256 of provider + ":" + subject).</summary>
public sealed record StoredKey(string Account, ECDsa Key)
{
    public override string ToString() => "StoredKey";
}

/// <summary>Where the device's key lives (docs/keyholes.md). A read error throws key_store_unavailable; it is never read as "no key". Nothing here is ever logged.</summary>
public interface IDeviceKeyStore
{
    StoredKey? Read();
    /// <summary>Makes a new key for <paramref name="account"/>, replacing whatever was kept.</summary>
    StoredKey Create(string account);
    void Delete();
}

public sealed class MemoryDeviceKeyStore : IDeviceKeyStore
{
    private StoredKey? stored;
    public StoredKey? Read() => stored;
    public StoredKey Create(string account) { stored?.Key.Dispose(); return stored = new StoredKey(account, ECDsa.Create(ECCurve.NamedCurves.nistP256)); }
    public void Delete() { stored?.Key.Dispose(); stored = null; }
}

/// <summary>
/// Linux (and any non-Windows OS): the key as PKCS8 in one file only its user can read (0600 in a 0700 folder), written to a temporary file and
/// moved into place, as the local record is.
/// </summary>
[UnsupportedOSPlatform("windows")]
public sealed class FileDeviceKeyStore(string path) : IDeviceKeyStore
{
    /// <summary>The usual place: $XDG_DATA_HOME (~/.local/share)/app/login-billing/key.</summary>
    public static FileDeviceKeyStore ForApp(string app)
    {
        var root = Environment.GetEnvironmentVariable("XDG_DATA_HOME") is { Length: > 0 } x ? x : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        return new FileDeviceKeyStore(Path.Combine(root, app, "login-billing", "key"));
    }

    public StoredKey? Read()
    {
        if (!File.Exists(path)) return null;
        try
        {
            var o = JsonNode.Parse(File.ReadAllBytes(path))!.AsObject();
            var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(Base64Url.DecodeFromChars(o["key"]!.GetValue<string>()), out _);
            return new StoredKey(o["account"]!.GetValue<string>(), key);
        }
        catch (Exception) { throw new LoginBillingException("key_store_unavailable"); }
    }

    public StoredKey Create(string account)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = key.ExportPkcs8PrivateKey();
        var bytes = Encoding.UTF8.GetBytes(new JsonObject { ["account"] = account, ["key"] = Base64Url.EncodeToString(pkcs8) }.ToJsonString());
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var tmp = path + ".tmp";
            using (var f = new FileStream(tmp, new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite }))
            {
                f.Write(bytes);
                f.Flush(true);
            }
            File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(tmp, path, overwrite: true);
            return new StoredKey(account, key);
        }
        catch (Exception) { key.Dispose(); throw new LoginBillingException("key_store_unavailable"); }
        finally { CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(pkcs8); }
    }

    public void Delete()
    {
        try { File.Delete(path); }
        catch (DirectoryNotFoundException) { }
        catch (Exception) { throw new LoginBillingException("key_store_unavailable"); }
    }
}

/// <summary>Where a Windows key is kept: one persisted CNG key per app, which holds only the key (1.56: the software KSP refuses a custom property for a user who is not elevated).</summary>
internal interface ICngKeys
{
    ECDsa? Open();
    /// <summary>Makes the key, replacing any kept.</summary>
    ECDsa Create();
    void Delete();
}

[SupportedOSPlatform("windows")]
internal sealed class CngKeys(string name) : ICngKeys
{
    private static CngProvider Provider => CngProvider.MicrosoftSoftwareKeyStorageProvider;

    public ECDsa? Open()
    {
        if (!CngKey.Exists(name, Provider)) return null;
        using var cng = CngKey.Open(name, Provider);
        return new ECDsaCng(cng);
    }

    public ECDsa Create()
    {
        Delete();
        using var cng = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters { Provider = Provider, ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing });
        return new ECDsaCng(cng);
    }

    public void Delete()
    {
        if (!CngKey.Exists(name, Provider)) return;
        using var cng = CngKey.Open(name, Provider);
        cng.Delete();
    }
}

/// <summary>
/// Windows: a persisted CNG key in the Microsoft Software Key Storage Provider, export policy none, named per app, and beside it one small file of the
/// library's app folder (the user's only) with the account hash. The file is written after the key is made; a key without its file, or a file without
/// its key, is no key: Read answers null and deletes the orphan, and the next sign-in makes both again. A failure is key_store_unavailable with the OS
/// error number (HResult, "0x80090029") in Detail and one line (that code and number only) to <c>log</c>.
/// </summary>
public sealed class CngDeviceKeyStore : IDeviceKeyStore
{
    private readonly ICngKeys keys;
    private readonly string accountPath;
    private readonly Action<string>? log;

    /// <summary>The usual place: the key "Kitepon.LoginBilling/app", the file %LOCALAPPDATA%\app\login-billing\account.</summary>
    [SupportedOSPlatform("windows")]
    public CngDeviceKeyStore(string app, Action<string>? log = null)
        : this(new CngKeys("Kitepon.LoginBilling/" + app), Path.Combine(FilePassStore.AppFolder(app), "account"), log) { }

    internal CngDeviceKeyStore(ICngKeys keys, string accountPath, Action<string>? log = null) { this.keys = keys; this.accountPath = accountPath; this.log = log; }

    public StoredKey? Read()
    {
        try
        {
            var key = keys.Open();
            var account = File.Exists(accountPath) ? File.ReadAllText(accountPath).Trim() : "";
            if (key is not null && account.Length > 0) return new StoredKey(account, key);
            key?.Dispose();
            if (key is not null || File.Exists(accountPath)) Remove();
            return null;
        }
        catch (Exception e) { throw Failed(e); }
    }

    public StoredKey Create(string account)
    {
        ECDsa? key = null;
        try
        {
            Remove();
            key = keys.Create();
            Directory.CreateDirectory(Path.GetDirectoryName(accountPath)!);
            var tmp = accountPath + ".tmp";
            File.WriteAllText(tmp, account);
            File.Move(tmp, accountPath, overwrite: true);
            return new StoredKey(account, key);
        }
        catch (Exception e)
        {
            key?.Dispose();
            try { Remove(); } catch (Exception) { }
            throw Failed(e);
        }
    }

    public void Delete()
    {
        try { Remove(); }
        catch (Exception e) { throw Failed(e); }
    }

    private void Remove()
    {
        keys.Delete();
        if (File.Exists(accountPath)) File.Delete(accountPath);
    }

    private LoginBillingException Failed(Exception e)
    {
        var number = "0x" + e.HResult.ToString("X8");
        try { log?.Invoke("login-billing key store: key_store_unavailable " + number); } catch (Exception) { }
        return new LoginBillingException("key_store_unavailable", 0, number);
    }
}

/// <summary>
/// The device's key of contract 1.47: one per account. The same account goes on with the same key; another account runs the caller's leave with
/// the old key first, then the old key is deleted and a new one made. A sign-out keeps the key (nothing here is called). The product's account
/// deletion calls <see cref="DeleteKey"/> (after leave).
/// </summary>
public sealed class DeviceKeys(IDeviceKeyStore store)
{
    private readonly object gate = new();
    private readonly SemaphoreSlim switching = new(1, 1);
    private StoredKey? current;
    private bool loaded;
    /// <summary>True only inside the leave of an account switch: <see cref="KeyholeClient.LeaveAsync"/> there signs with the old key and does not wait for the server.</summary>
    internal static readonly AsyncLocal<bool> InSwitch = new();

    /// <summary>The usual store of the OS: a CNG key on Windows, a 0600 file elsewhere.</summary>
    public static DeviceKeys ForApp(string app, Action<string>? log = null) =>
        new(OperatingSystem.IsWindows() ? new CngDeviceKeyStore(app, log) : FileDeviceKeyStore.ForApp(app));

    public static string AccountHash(string provider, string subject) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(provider + ":" + subject)));

    /// <summary>The public key (65-byte point, b64u) of the kept key, or null when there is none.</summary>
    public string? Pub => With((_, pub) => pub);

    /// <summary>
    /// Sign-in of <paramref name="provider"/>:<paramref name="subject"/> on this device: returns the public key of that account's key, made now when
    /// there is none. When another account's key is kept, <paramref name="leave"/> runs first (the old key is still the signer, normally
    /// <see cref="KeyholeClient.LeaveAsync"/>, which here only signs and sends in the background, 10 s at most); a library failure of it never holds the switch back, then the old key is deleted.
    /// </summary>
    public async Task<string> ForAccountAsync(string provider, string subject, Func<Task>? leave = null, CancellationToken ct = default)
    {
        var account = AccountHash(provider, subject);
        await switching.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var kept = Load();
            if (kept is not null && kept.Account == account) return Keyholes.PublicKey(kept.Key);
            if (kept is not null)
            {
                if (leave is not null)
                {
                    InSwitch.Value = true;
                    try { await leave().ConfigureAwait(false); }
                    catch (LoginBillingException) { }
                    finally { InSwitch.Value = false; }
                }
                DeleteKey();
            }
            lock (gate) { current = store.Create(account); loaded = true; return Keyholes.PublicKey(current.Key); }
        }
        finally { switching.Release(); }
    }

    /// <summary>Removes the key (also one that is not there). The server is told by leave, not here.</summary>
    public void DeleteKey()
    {
        lock (gate)
        {
            current?.Key.Dispose();
            current = null;
            loaded = false;
            store.Delete();
        }
    }

    /// <summary>Runs <paramref name="use"/> with the key and its public key under the lock; null when there is no key.</summary>
    internal T? With<T>(Func<ECDsa, string, T?> use, string? account = null) where T : class
    {
        lock (gate)
        {
            var kept = Load();
            return kept is null || (account is not null && account != kept.Account) ? null : use(kept.Key, Keyholes.PublicKey(kept.Key));
        }
    }

    private StoredKey? Load()
    {
        lock (gate)
        {
            if (!loaded) { current = store.Read(); loaded = true; }
            return current;
        }
    }
}
