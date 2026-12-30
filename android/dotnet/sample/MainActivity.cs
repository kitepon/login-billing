using Android.App;
using Kitepon.LoginBilling;

namespace Sample;

// What a product writes; never run here (no device), built so R8 traces every call the C# layer makes.
[Activity(Label = "login-billing sample", MainLauncher = true)]
public class MainActivity : Activity
{
    protected override async void OnCreate(Android.OS.Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        try
        {
            var local = new LocalForm(this, "web-client-id.apps.googleusercontent.com", new LocalConfig(["web-client-id.apps.googleusercontent.com"], new LocalAppleRules(["dev.example.app"], ["monthly"]), new LocalPlayRules("dev.example.app", ["monthly"], "MIIB")));
            local.RegisterLocalNetwork(this);
            await local.SignInLocalAsync(this);
            using (var request = await local.MakeRequestAsync(this)) { Android.Util.Log.Info("sample", request.Qr + request.ExpiresAt); _ = (await request.AwaitOutcomeAsync()).Joined; _ = (await request.AwaitPaidAsync()).Until; } // 1.63: a product reads Joined, never an error code
            _ = local.PaidUntil()?.Store;
            _ = local.KeptSignIn()?.Account; // 1.48 11.10
            _ = LocalForm.IsLibraryQR("https://login-billing.kitepon.dev/join/dev.example.app#lbq4:x"); // 1.53: a reader asks the library first
            using (var handOver = await local.MakeRequestAsync(this, "google", handOver: true)) { }
            using (var withCode = await local.MakeRequestAsync(this, "google", parentAppId: "dev.example.parent")) { _ = withCode.Code; _ = await local.TakeAsync("https://login-billing.kitepon.dev/join/dev.example.app#lbr1:x"); } // 1.60: the join code beside the QR; a return link is taken
            using (var first = await local.MakeRequestAsync(this)) { await first.KeepSignInAsync(); } // 1.52: "start here" keeps the request's sign-in, then start
            var keyholes = new Keyholes(this, "https://api.example.com/auth/v1/", "dev.example.app");
            var sessionCookies = new System.Net.CookieContainer(); // the product populates this through its sign-in
            var sessionKeys = new Keyholes(this, "https://api.example.com/auth/v1/", "dev.example.app", storageName: "https_session", sessionCookies: sessionCookies);
            var sessionLocal = new LocalForm(this, "web-client-id.apps.googleusercontent.com",
                new LocalConfig(["web-client-id.apps.googleusercontent.com"]), storageName: "https_session", keyholes: new LocalKeyholes("dev.example.app"));
            await sessionLocal.SignInLocalAsync(this);
            try
            {
                if ((await sessionKeys.MeAsync()).Role == "child")
                    _ = await sessionLocal.RecoverParentAsync(this, "google", sessionKeys);
            }
            catch (LoginBillingException e) when (e.Code == "not_signed_in")
            {
                _ = await sessionKeys.StartAsync();
            }
            _ = await sessionKeys.LeaveAsync();
            keyholes.UseServerTime(1_795_000_000_000); // 1.48 11.10: the "now" of a time_off answer to the product's own call
            _ = keyholes.Header("GET", "https://api.example.com/auth/v1/x");
            _ = await local.AnswerAsync(this, "lbq4:AAAA", () => Task.FromResult(true)) == LocalAnswered.Taken;
            var answered = await local.AnswerAsync(this, "https://login-billing.kitepon.dev/join/dev.example.app#lbc1:x", role => Task.FromResult(true)); // 1.60: a join code
            if (answered.Answered == LocalAnswered.ReturnLink) Android.Util.Log.Info("sample", $"{answered.Cause}"); // 1.61: show the link without the cause's text; log the code
            _ = LocalWords.Ja("not_answering"); // no return link: the error's code, its text shown as it is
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