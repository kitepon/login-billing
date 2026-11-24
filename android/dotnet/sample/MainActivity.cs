using Android.App;
using Kitepon.LoginBilling;

namespace Sample;

// What a product writes; never run here (no device), built so R8 traces every call the C# layer makes.
[Activity(Label = "login-billing sample", MainLauncher = true)]
public class MainActivity : Activity
{
    private static LoginBilling? lb;

    protected override async void OnCreate(Android.OS.Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        lb ??= new LoginBilling(this, "web-client-id.apps.googleusercontent.com", "https://app.example/auth/v1");
        try
        {
            await lb.StartAsync();
            if (lb.PassKind == PassKind.None) await lb.SignInAsync(this);
            if (lb.PassKind == PassKind.None) await lb.SignInForTestingAsync("google", nonce => Task.FromResult("dev-id-token-for-" + nonce)); // 1.25: a dev server only
            await lb.AttachReceiptForTestingAsync("monthly", "dev-purchase-token"); // 1.25: a dev server only
            await lb.SignInForTestingAsync("google", nonce => Task.FromResult("dev-id-token-for-" + nonce), stopOthers: true); // 1.25: a dev server only
            var products = await lb.ProductDetailsAsync(["pro"], subscription: true);
            if (products.Length > 0 && await lb.PurchaseAsync(this, products[0].ProductId, products[0].Offers.FirstOrDefault()?.OfferToken) == ReceiptOutcome.OtherAccount) { }
            using var http = new HttpClient(lb.CreateHttpHandler());
            var check = await lb.CheckAsync(); // 1.39: K and PassId, as Desktop's PassCheck
            var header = lb.PassHeader("wss://app.example/pc/v1/signal"); // 1.39: for a WebSocket upgrade; null for another origin
            await http.GetAsync("https://app.example/api/me");
            await lb.AuthorizedRequestAsync("https://app.example/api/me");
            _ = lb.Entitlements.Count + lb.OtherAccountProducts.Count;
            await lb.RefreshAsync();
            await lb.StopAllOthersAsync(this);
            // 1.20 and the handoff
            if (await lb.StartLoginAsync() is { } start) { Android.Util.Log.Info("sample", start.CheckNumber); await lb.WaitForPassAsync(); }
            var approved = await lb.ApproveAsync("lbq1:AAAAAAAAAAAAAAAAAAAAAA", (label, number) => Task.FromResult(true));
            if (approved.Outcome == ApproveOutcome.NotNeeded) { }
            foreach (var d in lb.LinkedDevices) await lb.StopAsync(d.PassId);
            _ = await lb.ProveStartAsync("https://home.example", "nonce-123");
            _ = (await lb.CheckAsync()).Kind == PassKind.Signed;
            _ = await lb.SignInWebAsync(this);
            _ = lb.OnWebReturn(Intent);
            await lb.SignOutAsync();
            // 1.36, the local form
            var local = new LocalForm(this, "web-client-id.apps.googleusercontent.com", new LocalConfig(["web-client-id.apps.googleusercontent.com"], new LocalAppleRules(["dev.example.app"], ["monthly"]), new LocalPlayRules("dev.example.app", ["monthly"], "MIIB")));
            local.RegisterLocalNetwork(this);
            await local.SignInLocalAsync(this);
            using (var request = await local.MakeRequestAsync(this)) { Android.Util.Log.Info("sample", request.Qr + request.ExpiresAt); _ = (await request.AwaitPaidAsync()).Until; }
            _ = local.PaidUntil()?.Store;
            _ = local.KeptSignIn()?.Account; // 1.48 11.10
            _ = LocalForm.IsLibraryQR("https://login-billing.kitepon.dev/join/dev.example.app#lbq4:x"); // 1.53: a reader asks the library first
            using (var handOver = await local.MakeRequestAsync(this, "google", handOver: true)) { }
            using (var first = await local.MakeRequestAsync(this)) { await first.KeepSignInAsync(); } // 1.52: "start here" keeps the request's sign-in, then start
            var keyholes = new Keyholes(this, "https://api.example.com/auth/v1/", "dev.example.app");
            keyholes.UseServerTime(1_795_000_000_000); // 1.48 11.10: the "now" of a time_off answer to the product's own call
            _ = keyholes.Header("GET", "https://api.example.com/auth/v1/x");
            _ = await local.AnswerAsync(this, "lbq4:AAAA", () => Task.FromResult(true)) == LocalAnswered.Taken;
            _ = await local.AnswerAsync(this, "lbq4:AAAA", role => Task.FromResult(role == "child")) == LocalAnswered.Taken; // 1.54: the confirm is told "parent" for a hand-over
            _ = (await local.OwnPurchasesAsync()).Count;
            var lp = await local.ProductDetailsAsync(["monthly"], subscription: true);
            _ = await local.PurchaseAsync(this, lp[0].ProductId, lp[0].Offers.FirstOrDefault()?.OfferToken);
            local.SignOutLocal();
        }
        catch (LoginBillingException e)
        {
            Android.Util.Log.Info("sample", e.Code);
        }
    }
}
