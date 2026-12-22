# login_billing_pc (Pattern 5: a standalone PC app sold once)

Contract 1.72 section 13. Windows x64, MIT, Windows SDK only. It answers one question for an app that keeps no account: *is this PC allowed to run the full app?* (`owned`, `trial`, `expired`).

| Channel | Where it is sold | How it answers |
|---|---|---|
| `LB_CH_DIRECT = 1` | the product's own page, DLsite, BOOTH | a 14-day trial counted on the PC (DPAPI file, never a network call on `check`), then a signed `lbp5` license entered as text or fetched with a serial / order code |
| `LB_CH_STEAM = 2` | Steam (full app + free demo app) | `steam_api64.dll` (already loaded, or beside the program) is loaded at run time; no Valve file is in this repository or in the zip |
| `LB_CH_MSSTORE = 3` | Microsoft Store | `Windows.Services.Store` (C++/WinRT), the dialogs bound to your window |

Files: `include/login_billing_pc.h` (C99 ABI), `include/login_billing_pc.hpp` (C++ RAII), `python/login_billing_pc.py` (Python 3.12+, ctypes, stdlib only), `login_billing_pc.dll` + `.lib`, `vectors/pc-standalone/*.json` (test vectors with a test-only public key and tokens, never a shipping key), this `README.md` and `LICENSE`. Check the zip's SHA-256 (release notes) before you use it; never copy its logic into the product.

```cpp
login_billing_pc::Client lb(cfg);          // cfg: app_id, channel, trial_days (0 = 14), public keys, activate_url …
lb_pc_state_t st; int r = lb.check(hwnd, st);   // r is 0 or a fixed code: lb_pc_error_code(r) -> "store_unavailable" …
```

Rules the product keeps (contract 13.6): steam and msstore builds have no self-updater and no external purchase link or serial field; direct builds say before purchase and in settings that we hold no personal data and that the order number restores the license on a new PC; a failed `activate` never erases a trial or a license; an expired trial never destroys the user's data.

Limits, stated: the trial is a soft gate (a user can delete the state file; that is accepted); msstore is meant for a packaged app with a Store identity: the Store API answered `owned` to an unpackaged test program on a CI runner, so never judge the msstore channel from an unpackaged build (test it in the packaged, Store-signed build); `activate` and the msstore calls block until the network answers, so call them off the UI thread; the activate request names its channel `direct`.

Build and test (Windows, Visual Studio C++ tools): `pwsh pc/build.ps1; pwsh pc/tests/run.ps1; pwsh pc/package.ps1 -Version <X.Y.Z>`, which makes `pc/out/login-billing-pc-win64-<X.Y.Z>.zip` (the release asset `login-billing-pc-win64-X.Y.Z.zip`). The portable core also builds anywhere: `gcc -shared -fPIC -o libpc_core.so pc/src/lbpc_core.c && python pc/tests/core_vectors.py ./libpc_core.so`.
