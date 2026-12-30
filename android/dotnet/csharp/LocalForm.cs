using System.Text.Json;
using Android.App;
using Android.Content;
using Dev.Kitepon.Loginbilling.Dotnet;

namespace Kitepon.LoginBilling;

// Contract 1.36 section 10, the local form: two devices and no server. Every rule runs in the Kotlin part (AndroidLocal); this only translates.

/// <summary>Apple's store rules for a reply's signed transaction. <paramref name="Sandbox"/>: accept Sandbox transactions (a test build only).</summary>
public sealed record LocalAppleRules(IReadOnlyList<string> BundleIds, IReadOnlyList<string> Products, bool Sandbox = false);
/// <summary>Play's rules for a reply's signed purchase: the app's package, the products, and its Base64 public key from Play Console.</summary>
public sealed record LocalPlayRules(string PackageName, IReadOnlyList<string> Products, string PublicKey);
/// <summary>Apple's web sign-in for a device that is not Apple's (1.46): the product's Services ID (it must be in the config's audiences) and the https Return URL registered on it, where the library's static return page runs.</summary>
public sealed record LocalAppleWeb(string ServicesId, string ReturnUrl);
/// <summary>What the product names: its Google client ids (the web client id given to <see cref="LocalForm"/> must be one), the store rules it uses, the days a Play proof counts from its token (31), and the accounts outside billing (1.43): each the lowercase hex SHA-256 of "provider:subject" (hashes, never raw subjects); a signed-in account listed counts as paid with no purchase (store "free"); and the Apple web sign-in (1.46) that lets "apple" be chosen here.</summary>
/// <param name="AppId">1.49: the product's app id for the QR's join link (https://login-billing.kitepon.dev/join/&lt;AppId&gt;); null takes the keyholes' app id.</param>
public sealed record LocalConfig(IReadOnlyList<string> Audiences, LocalAppleRules? Apple = null, LocalPlayRules? Play = null, int GoogleDays = 31, IReadOnlyList<string>? FreeAccounts = null, LocalAppleWeb? AppleWeb = null, string? AppId = null);
/// <summary>The keyholes of the QR exchange (contract 1.47): the product's app id (as its server is configured with it); it takes no role (0.22.0: the hello asks for child, and a hand-over is asked per request). The device key is the one <see cref="Keyholes"/> keeps under the same storage name.</summary>
public sealed record LocalKeyholes(string AppId);

/// <summary>Paid until <paramref name="Until"/> (null for a one-time purchase), in <paramref name="Store"/> ("apple" or "google"; "free" with an empty product id for a listed account, 1.43).</summary>
public sealed record LocalPaid(string ProductId, DateTimeOffset? Until, string Store);

/// <summary>
/// 1.63: how a taken reply ended, from <see cref="LocalRequest.AwaitOutcomeAsync"/> and <see cref="LocalForm.TakeAsync"/>. <see cref="Joined"/> is true exactly when the parent's add for this device's key was taken (<see cref="Add"/>): read it, never an error code, to know the device joined.
/// <see cref="Paid"/> is the counted purchase (null for a none reply or a refused proof). <see cref="Refused"/> is the store proof's own code when this device's rules refused it (not_this_app, product_unknown, sandbox_refused ...), else null: a refused proof is an answer here, never a throw.
/// </summary>
public sealed record LocalOutcome(bool Joined, KeyholeAdd? Add, LocalPaid? Paid, string? Refused);

/// <summary>1.48 11.10: the kept sign-in: its provider ("google" or "apple") and the account's hash (lowercase hex SHA-256 of "provider:subject", as FreeAccounts), never the subject.</summary>
public sealed record LocalSignIn(string Provider, string Account);
/// <summary>A paid purchase this phone holds; the token and signature stay in the library.</summary>
public sealed record OwnPurchase(IReadOnlyList<string> Products);
/// <summary>1.61: the library's texts of the codes a phone gives when it cannot reach the wanting device: <c>local_network_denied</c>, <c>not_answering</c> and <c>unreachable_same_wifi</c>. A product shows them as they are.</summary>
public static class LocalWords
{
    /// <summary>The Japanese text of <paramref name="code"/>; null for any other code.</summary>
    public static string? Ja(string code) => DotnetWords.Ja(code);
    /// <summary>The text of <paramref name="code"/> in the best of the 43 locales for <paramref name="locale"/> (a BCP-47 tag, e.g. CultureInfo.CurrentUICulture.Name), else English; null for any other code.</summary>
    public static string? Text(string code, string locale) => DotnetWords.Text(code, locale);
}

/// <summary>What the phone did with a QR: Taken (reply accepted), NoPurchase (it holds none; said so), Declined (the person said no; nothing sent), ReturnLink (1.60, a join code the LAN did not take: <see cref="LocalAnswerResult.ReturnLink"/> is the link).</summary>
public enum LocalAnswered { Taken, NoPurchase, Declined, ReturnLink }

/// <summary>
/// The answer of <c>AnswerAsync</c>: <see cref="Answered"/>, and for <see cref="LocalAnswered.ReturnLink"/> the return link (1.60) the product shows as a button that opens the wanting app and as a copy button, with <see cref="Cause"/> (1.61): why the LAN did not end in taken, a code of <see cref="LocalWords"/> (null when none): log it and leave its text out, since the link works while the text asks for a new QR.
/// It converts to <see cref="LocalAnswered"/> and compares with it, so code written for the enum keeps working.
/// </summary>
public readonly record struct LocalAnswerResult(LocalAnswered Answered, string? ReturnLink = null, string? Cause = null)
{
    public static implicit operator LocalAnswered(LocalAnswerResult r) => r.Answered;
    public static bool operator ==(LocalAnswerResult r, LocalAnswered a) => r.Answered == a;
    public static bool operator !=(LocalAnswerResult r, LocalAnswered a) => r.Answered != a;
}

internal sealed record MadeRequest(string Handle, string Qr, string? Code, DateTimeOffset ExpiresAt);

/// <summary>One request on the wanting device: show <see cref="Qr"/>, then <see cref="AwaitPaidAsync"/>. <see cref="Dispose"/> ends it (the wait then fails with request_gone).</summary>
public sealed class LocalRequest : IDisposable
{
    private readonly DotnetLocalForm form;
    private readonly string handle;

    internal LocalRequest(DotnetLocalForm form, MadeRequest made)
    {
        this.form = form; handle = made.Handle; Qr = made.Qr; Code = made.Code; ExpiresAt = made.ExpiresAt;
    }

    public string Qr { get; }

    /// <summary>1.60: the join code: a join link to the parent app that carries the QR's fields and this device's hello; show it as text beside the QR with a copy button (and an "open" button). Null when there is no app id to address it to. It holds an identity token: pasted, not typed.</summary>
    public string? Code { get; }
    /// <summary>Gets a fresh proof bound to this request's device key and role, and returns its join code.</summary>
    public async Task<string> BoundCodeAsync(Activity activity) => (await Calls.Call(cb => form.BoundCode(activity, handle, cb)))!;

    public DateTimeOffset ExpiresAt { get; }

    /// <summary>
    /// The parent's signed add of this device's key (contract 1.47), when the phone's reply carried one that verifies and names this device's own key and role. Set when <see cref="AwaitPaidAsync"/>
    /// ends, also when it ends not_paid; null before, and when there is none. The product sends it (<see cref="Keyholes.SendAddAsync"/>); the library does not.
    /// </summary>
    public KeyholeAdd? Add { get; private set; }

    /// <summary>Waits until the phone's reply is accepted (unreachable_same_wifi, request_expired after 10 minutes, or the reply's refusal).</summary>
    /// <summary>1.52 (11.12): keeps this request's own checked sign-in with no second sheet, then ends the request. Call it when the person chooses "start here", then start. request_gone once the request is no longer open.</summary>
    public async Task KeepSignInAsync() => await Calls.Call(cb => form.KeepSignIn(handle, cb));

    /// <summary>
    /// 1.63: waits for a reply and answers its <see cref="LocalOutcome"/>; also sets <see cref="Add"/>. A refused store proof is <see cref="LocalOutcome.Refused"/>, not an exception: it throws only when no reply was taken
    /// (request_gone, request_expired, the checks before the add is taken, other_account, device_refused ...), as <see cref="AwaitPaidAsync"/> does. <see cref="AwaitPaidAsync"/> is unchanged: it still ends with the proof's own code.
    /// </summary>
    public async Task<LocalOutcome> AwaitOutcomeAsync()
    {
        var o = JsonSerializer.Deserialize((await Calls.Call(cb => form.AwaitOutcome(handle, cb)))!, Wire.Default.LocalOutcome)!;
        Add = o.Add;
        return o;
    }

    public async Task<LocalPaid> AwaitPaidAsync()
    {
        try { return JsonSerializer.Deserialize((await Calls.Call(cb => form.AwaitPaid(handle, cb)))!, Wire.Default.LocalPaid)!; }
        finally { Add = form.AddOf(handle) is { } json ? JsonSerializer.Deserialize(json, Wire.Default.KeyholeAdd) : null; }
    }

    public void Dispose() => form.CloseRequest(handle);
}

/// <summary>
/// The local form for a .NET Android app: this device as the wanting device (sign in, show a QR, take the phone's reply) and as the authenticating
/// phone (answer a QR), with its own Play purchases. Answers arrive on the main thread. Apple sign-in needs <see cref="LocalConfig.AppleWeb"/> (1.46); as the authenticating phone it answers by the provider of its own sign-in (0.31.7): Google with the Play proof and a Google token, Apple with none and an Apple web token.
/// </summary>
/// <param name="serverClientId">The Google web client id the tokens are made for; it must be in <paramref name="config"/>'s audiences.</param>
/// <param name="storageName">The folder and key alias of what the device keeps ([a-z0-9_]{1,40}); null for the default.</param>
/// <param name="log">The app's own log (1.46): one line per Apple return (time, which fields arrived, Apple's error code), never a token, a code or a subject; called from any thread. Nothing is sent anywhere.</param>
/// <param name="keyholes">Contract 1.47: a wanting device puts its key and role in the hello and gets the parent's add on <see cref="LocalRequest.Add"/>; a parent phone signs one into its reply. The key is the Android Keystore key of <see cref="Keyholes"/> under the same <paramref name="storageName"/>, one store for both (1.48). The library binds it to each sign-in this form makes (SignInLocalAsync, MakeRequestAsync): another account's key leaves through the <see cref="Keyholes"/> of that name when there is one (else it is deleted with no server call) and a new one is made, so the product need not call <see cref="Keyholes.SwitchToAsync"/> first. Null for none.</param>
public sealed class LocalForm(Context context, string serverClientId, LocalConfig config, string? storageName = null, Action<string>? log = null, LocalKeyholes? keyholes = null)
{
    private readonly DotnetLocalForm lf = Calls.Make(() => new DotnetLocalForm(context.ApplicationContext ?? context, serverClientId, JsonSerializer.Serialize(config, Wire.Default.LocalConfig), storageName,
        log is null ? null : new LogBridge(log), keyholes?.AppId));

    /// <summary>1.53 (11.12): true for exactly the local-form payloads (the lbq4 text, bare or as a join link, and the join links of lbw1 and lbc1, which <c>AnswerAsync</c> takes, and the lbr1 return link, which goes to <c>TakeAsync</c>; the older lbq1 and lbq2 texts and the team texts lbt1 and lbi1 are refused). An in-app reader hands every scanned text here first and, when true, to <see cref="AnswerAsync(Activity, string, Func{Task{bool}})"/>; it never matches the library's forms itself.</summary>
    public static bool IsLibraryQR(string text) => DotnetQr.IsLibraryQR(text);

    /// <summary>A product duty: call in the activity's OnCreate (before it starts), so the library can ask for local network access where Android requires it.</summary>
    public void RegisterLocalNetwork(Activity activity) => lf.RegisterLocalNetwork(activity);

    /// <summary>Google sign-in by Credential Manager, or Apple's web sign-in when <see cref="LocalConfig.AppleWeb"/> is given (1.76: Chrome's Auth Tab first, the Custom Tab only where there is no Auth Tab) (else "apple" is provider_unsupported); keeps provider and subject.</summary>
    public Task SignInLocalAsync(Activity activity, string provider = "google") => Calls.Call(cb => lf.SignInLocal(activity, provider, cb));

    /// <summary>Recovers the same entry after checking the account bound to the original device key.</summary>
    public async Task<KeyholeEntry> RecoverParentAsync(Activity activity, string provider, Keyholes keys) =>
        Keyholes.Entry(await Calls.Call(cb => lf.RecoverParent(activity, provider, keys.Native, cb)));

    /// <summary>Answers a pasted replacement code with a sealed key-only return link after confirmation.</summary>
    public Task<string?> AnswerReplacementCodeAsync(Activity activity, string text, Func<string?, Task<bool>> confirm) =>
        Calls.Call(cb => lf.AnswerReplacementCode(activity, text, new RoleConfirmBridge(confirm), cb));

    /// <summary>
    /// Listens on this device's private addresses and returns the request to show. "google" (or "apple", 1.46) signs in itself (a fresh token made for this request, also with
    /// nothing kept: never signin_required) and a subject other than the kept one replaces it when the reply is accepted (1.38). No private address: unreachable_same_wifi.
    /// </summary>
    public async Task<LocalRequest> MakeRequestAsync(Activity activity, string provider = "google", bool handOver = false, string? parentAppId = null, string? wantingAppId = null) =>
        new(lf, JsonSerializer.Deserialize((await Calls.Call(cb => lf.MakeRequest(activity, provider, handOver, parentAppId, wantingAppId, cb)))!, Wire.Default.MadeRequest)!);

    /// <summary>
    /// 1.60: takes the phone's reply from a return link (the join link whose fragment is lbr1:, opened in this app or pasted): qr_invalid, request_gone (no open request of that id, or it ended), sealed_invalid, then
    /// every check of the reply over the LAN; the request ends as if taken. Answers what <see cref="LocalRequest.AwaitOutcomeAsync"/> answers (1.63: a refused store proof is <see cref="LocalOutcome.Refused"/>, not an exception) and throws the checks before the reply was taken.
    /// </summary>
    public async Task<LocalOutcome> TakeAsync(string text) =>
        JsonSerializer.Deserialize((await Calls.Call(cb => lf.Take(text, cb)))!, Wire.Default.LocalOutcome)!;

    /// <summary>The kept reply checked again against now (call at every app opening); null when none or ended: make a new request. Blocking (the Keystore): call it off the UI thread.</summary>
    public LocalPaid? PaidUntil() => lf.PaidUntilJson() is { } json ? JsonSerializer.Deserialize(json, Wire.Default.LocalPaid) : null;

    /// <summary>1.48 11.10: whether this device is signed in, with which provider, and the account's hash; null when no sign-in is kept.</summary>
    public LocalSignIn? KeptSignIn() => lf.KeptSignInJson() is { } json ? JsonSerializer.Deserialize(json, Wire.Default.LocalSignIn) : null;

    /// <summary>The phone's role: reads <paramref name="qr"/>, checks it is this phone's own account (other_account), asks <paramref name="confirm"/>, sends this phone's purchase. A browser's join link (lbw1, 1.57) is answered with no purchase and no local network: the browser's key is admitted as a child through the <see cref="Keyholes"/> of the same storage name (admit_missing when there is none; no_key when this phone has no key for its account): Taken when admitted, Declined when the person says no.</summary>
    public async Task<LocalAnswerResult> AnswerAsync(Activity activity, string qr, Func<Task<bool>> confirm) =>
        Answered(await Calls.Call(cb => lf.Answer(activity, qr, new ConfirmBridge(confirm), cb)));

    /// <summary>1.54: <see cref="AnswerAsync(Activity, string, Func{Task{bool}})"/> whose <paramref name="confirm"/> is told the role the wanting device asks for as its hello says it: "parent" (a hand-over of the parent role), "child" (a child's add), or null when the hello carried none.</summary>
    public async Task<LocalAnswerResult> AnswerAsync(Activity activity, string qr, Func<string?, Task<bool>> confirm) =>
        Answered(await Calls.Call(cb => lf.AnswerWithRole(activity, qr, new RoleConfirmBridge(confirm), cb)));

    private static LocalAnswerResult Answered(string? r) => r switch
    {
        "taken" => new(LocalAnswered.Taken),
        "no_purchase" => new(LocalAnswered.NoPurchase),
        _ when r?.StartsWith("return_link:", StringComparison.Ordinal) == true && r.Split(':', 3) is [_, var cause, var link] => new(LocalAnswered.ReturnLink, link, cause.Length == 0 ? null : cause),
        _ => new(LocalAnswered.Declined),
    };

    /// <summary>Every paid purchase Play holds for this device.</summary>
    public async Task<IReadOnlyList<OwnPurchase>> OwnPurchasesAsync() =>
        JsonSerializer.Deserialize((await Calls.Call(lf.OwnPurchases))!, Wire.Default.OwnPurchaseArray)!;

    /// <summary>What Play knows of these products. Call it before <see cref="PurchaseAsync"/>, which buys by product id.</summary>
    public async Task<ProductInfo[]> ProductDetailsAsync(IEnumerable<string> productIds, bool subscription)
    {
        var ids = JsonSerializer.Serialize(productIds.ToArray(), Wire.Default.StringArray);
        return JsonSerializer.Deserialize((await Calls.Call(cb => lf.ProductDetails(ids, subscription, cb)))!, Wire.Default.ProductInfoArray)!;
    }

    /// <summary>The Play purchase screen with no account mark; the paid purchase, acknowledged, or null when cancelled or pending.</summary>
    public async Task<OwnPurchase?> PurchaseAsync(Activity activity, string productId, string? offerToken = null) =>
        await Calls.Call(cb => lf.Purchase(activity, productId, offerToken, cb)) is { } json ? JsonSerializer.Deserialize(json, Wire.Default.OwnPurchase) : null;

    /// <summary>Removes provider, subject and the accepted reply; nothing to tell anyone.</summary>
    public void SignOutLocal() => lf.SignOutLocal();

    private sealed class LogBridge(Action<string> log) : Java.Lang.Object, ILocalLog
    {
        public void Line(string text) { try { log(text); } catch (Exception) { } } // a failing log never breaks a sign-in
    }

    private sealed class RoleConfirmBridge(Func<string?, Task<bool>> confirm) : Java.Lang.Object, ILocalRoleConfirm
    {
        public void Confirm(string? role, ConfirmAnswer answer) => _ = Run(role, answer);

        private async Task Run(string? role, ConfirmAnswer answer)
        {
            var yes = false;
            try { yes = await confirm(role); }
            catch (Exception) { yes = false; }
            finally { answer.Answer(yes); }
        }
    }

    private sealed class ConfirmBridge(Func<Task<bool>> confirm) : Java.Lang.Object, ILocalConfirm
    {
        public void Confirm(ConfirmAnswer answer) => _ = Run(answer);

        // The library waits for exactly one answer; a failing screen counts as "no".
        private async Task Run(ConfirmAnswer answer)
        {
            var yes = false;
            try { yes = await confirm(); }
            catch (Exception) { yes = false; }
            finally { answer.Answer(yes); }
        }
    }
}
