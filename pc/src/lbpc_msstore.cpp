// The msstore channel (contract 1.72 13.2): Windows.Services.Store.StoreContext through C++/WinRT, bound to the caller's HWND. MIT.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "lbpc_internal.h"
#include "../include/login_billing_pc.h"
#include <ctime>
#include <thread>

#ifdef LBPC_NO_WINRT // a compile check on a host without the Windows SDK's C++/WinRT: the channel is then unavailable
LbpcMs lbpc_ms_check(void *) { return {LB_PC_STORE_UNAVAILABLE, 0, 0, 0}; }
LbpcMs lbpc_ms_purchase(void *, const std::string &) { return {LB_PC_STORE_UNAVAILABLE, 0, 0, 0}; }
#else
#include <windows.h>
#include <shobjidl.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Services.Store.h>

using namespace winrt;
using namespace winrt::Windows::Services::Store;

namespace {
template <class F> LbpcMs on_worker(F f) {
  LbpcMs r{LB_PC_STORE_UNAVAILABLE, 0, 0, 0};
  std::thread t([&] {
    try { winrt::init_apartment(winrt::apartment_type::multi_threaded); r = f(); } catch (...) { r = {LB_PC_STORE_UNAVAILABLE, 0, 0, 0}; }
  });
  t.join();
  return r;
}

StoreContext open_context(void *hwnd) {
  StoreContext ctx = StoreContext::GetDefault();
  if (hwnd) { auto init = ctx.as<IInitializeWithWindow>(); check_hresult(init->Initialize(static_cast<HWND>(hwnd))); }
  return ctx;
}

LbpcMs read_license(StoreContext &ctx) {
  StoreAppLicense lic = ctx.GetAppLicenseAsync().get();
  if (!lic.IsActive()) return {LB_PC_OK, LB_ENT_EXPIRED, 0, 0};
  if (!lic.IsTrial()) return {LB_PC_OK, LB_ENT_OWNED, 0, 0};
  const int64_t left = std::chrono::duration_cast<std::chrono::seconds>(lic.TrialTimeRemaining()).count();
  if (left <= 0) return {LB_PC_OK, LB_ENT_EXPIRED, 0, 0};
  return {LB_PC_OK, LB_ENT_TRIAL, static_cast<int64_t>(std::time(nullptr)) + left, static_cast<int>((left + 86399) / 86400)};
}
} // namespace

LbpcMs lbpc_ms_check(void *hwnd) {
  return on_worker([&] { StoreContext ctx = open_context(hwnd); return read_license(ctx); });
}

LbpcMs lbpc_ms_purchase(void *hwnd, const std::string &product_id) {
  return on_worker([&] {
    StoreContext ctx = open_context(hwnd);
    hstring id = to_hstring(product_id);
    if (id.empty()) {
      auto p = ctx.GetStoreProductForCurrentAppAsync().get();
      if (p.ExtendedError().value != 0 || !p.Product()) return LbpcMs{LB_PC_STORE_UNAVAILABLE, 0, 0, 0};
      id = p.Product().StoreId();
    }
    auto r = ctx.RequestPurchaseAsync(id).get();
    switch (r.Status()) {
      case StorePurchaseStatus::Succeeded:
      case StorePurchaseStatus::AlreadyPurchased: return read_license(ctx);
      case StorePurchaseStatus::NotPurchased: return LbpcMs{LB_PC_PURCHASE_CANCELLED, 0, 0, 0};
      case StorePurchaseStatus::NetworkError: return LbpcMs{LB_PC_NETWORK_ERROR, 0, 0, 0};
      default: return LbpcMs{LB_PC_PURCHASE_FAILED, 0, 0, 0}; // ServerError and anything the SDK adds later
    }
  });
}
#endif
