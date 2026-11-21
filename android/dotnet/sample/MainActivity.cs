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
            var products = await lb.ProductDetailsAsync(["pro"], subscription: true);
            if (products.Length > 0 && await lb.PurchaseAsync(this, products[0].ProductId, products[0].Offers.FirstOrDefault()?.OfferToken) == ReceiptOutcome.OtherAccount) { }
            using var http = new HttpClient(lb.CreateHttpHandler());
            await http.GetAsync("https://app.example/api/me");
            await lb.AuthorizedRequestAsync("https://app.example/api/me");
            _ = lb.Entitlements.Count + lb.OtherAccountProducts.Count;
            await lb.RefreshAsync();
            await lb.StopAllOthersAsync(this);
            await lb.SignOutAsync();
        }
        catch (LoginBillingException e)
        {
            Android.Util.Log.Info("sample", e.Code);
        }
    }
}
