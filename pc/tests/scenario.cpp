// The same scenario as scenario.py, through the C++ wrapper (login_billing_pc.hpp). Prints the same lines; the CI compares them.
// usage: scenario.exe <mock steam_api64.dll> <activate url> <pub hex> <valid token>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include "../include/login_billing_pc.hpp"

using login_billing_pc::Client;
static const char *kApp = "dev.kitepon.testapp";
static lb_pc_public_key_t g_key;

static lb_pc_config_t base(int channel) {
  lb_pc_config_t c{}; c.abi_version = LB_PC_ABI_VERSION; c.app_id = kApp; c.channel = channel; return c;
}
static void line(const char *name, int status, const lb_pc_state_t *st) {
  if (status != 0) { std::printf("%s: %s\n", name, lb_pc_error_code(status)); return; }
  if (!st) { std::printf("%s: ok\n", name); return; }
  static const char *ent[] = {"", "owned", "trial", "expired"};
  std::printf("%s: ok ent=%s days=%d cached=%d\n", name, ent[st->entitlement], st->trial_days_left, st->is_offline_cached);
}
static void with_state(const char *name, const std::function<int(lb_pc_state_t &)> &f) { lb_pc_state_t s{}; int r = f(s); line(name, r, &s); }
static lb_pc_config_t direct_cfg(const char *url, bool keys) {
  lb_pc_config_t c = base(LB_CH_DIRECT); c.activate_url = url; if (keys) { c.public_keys = &g_key; c.public_key_count = 1; } return c;
}

int main(int argc, char **argv) {
  if (argc < 5) return 2;
  const char *mock = argv[1], *url = argv[2], *hex = argv[3], *token = argv[4];
  static char kid[] = "k1"; g_key.kid = kid;
  for (int i = 0; i < 32; i++) { char b[3] = {hex[2 * i], hex[2 * i + 1], 0}; g_key.pub[i] = (uint8_t)std::strtoul(b, nullptr, 16); }

  { lb_pc_config_t c = base(LB_CH_DIRECT); c.app_id = "../x"; Client x(c); line("create bad app_id", x.create_status(), nullptr); }
  { Client x(base(9)); line("create bad channel", x.create_status(), nullptr); }
  { Client x(base(LB_CH_STEAM)); line("create steam without app id", x.create_status(), nullptr); }

  {
    Client lb(direct_cfg(url, true));
    with_state("direct check fresh", [&](lb_pc_state_t &s) { return lb.check(nullptr, s); });
    with_state("direct check again", [&](lb_pc_state_t &s) { return lb.check(nullptr, s); });
    with_state("direct purchase", [&](lb_pc_state_t &s) { return lb.purchase(nullptr, s); });
    with_state("activate junk lbp5", [&](lb_pc_state_t &s) { return lb.activate("lbp5.bad.bad", s); });
    with_state("activate valid lbp5", [&](lb_pc_state_t &s) { return lb.activate(token, s); });
    with_state("check owned", [&](lb_pc_state_t &s) { return lb.check(nullptr, s); });
    line("clear license", lb.clear_license(), nullptr);
    with_state("check back to trial", [&](lb_pc_state_t &s) { return lb.check(nullptr, s); });
    with_state("activate GOOD-CODE", [&](lb_pc_state_t &s) { return lb.activate("GOOD-CODE", s); });
    for (const char *code : {"NOPE", "GONE", "SLOW", "DOWN", "BAD", "FORGED", "NONE", "NOLICENSE"}) {
      std::string name = std::string("activate ") + code;
      with_state(name.c_str(), [&](lb_pc_state_t &s) { return lb.activate(code, s); });
    }
    with_state("check still owned", [&](lb_pc_state_t &s) { return lb.check(nullptr, s); });
    with_state("activate empty", [&](lb_pc_state_t &s) { return lb.activate("", s); });
  }
  { Client x(direct_cfg("http://127.0.0.1:1/v1/activate", true)); with_state("activate unreachable", [&](lb_pc_state_t &s) { return x.activate("GOOD-CODE", s); }); }
  { Client x(direct_cfg("http://example.com/v1/activate", true)); with_state("activate http to a remote host", [&](lb_pc_state_t &s) { return x.activate("GOOD-CODE", s); }); }
  { Client x(direct_cfg(nullptr, true)); with_state("activate with no url", [&](lb_pc_state_t &s) { return x.activate("X", s); }); }
  { Client x(direct_cfg(url, false)); with_state("activate with no keys", [&](lb_pc_state_t &s) { return x.activate(token, s); }); }

  { // SEC-292: the Steam DLL comes from the program's own folder, never from the current directory
    lb_pc_config_t c = base(LB_CH_STEAM); c.steam_app_id = 480;
    Client st(c);
    char exe[MAX_PATH], cwd[MAX_PATH];
    GetModuleFileNameA(nullptr, exe, MAX_PATH); GetCurrentDirectoryA(MAX_PATH, cwd);
    std::string dll = mock, app = exe, beside = app.substr(0, app.find_last_of("\\/")) + "\\steam_api64.dll";
    lb_pc_state_t s{};
    SetCurrentDirectoryA(dll.substr(0, dll.find_last_of("\\/")).c_str());
    if (st.check(nullptr, s) != LB_PC_STORE_UNAVAILABLE) { std::fprintf(stderr, "steam dll loaded from the current directory\n"); return 1; }
    SetCurrentDirectoryA(cwd);
    if (!CopyFileA(mock, beside.c_str(), TRUE) || st.check(nullptr, s) != LB_PC_OK) { std::fprintf(stderr, "steam dll beside the program not used\n"); return 1; }
    FreeLibrary(GetModuleHandleA("steam_api64.dll")); DeleteFileA(beside.c_str());
  }

  SetEnvironmentVariableA("LB_MOCK_STEAM", "init_fail");
  LoadLibraryA(mock); // the host app's own steam_api64.dll, already loaded
  {
    lb_pc_config_t c = base(LB_CH_STEAM); c.steam_app_id = 480; c.steam_demo_app_id = 481;
    Client st(c);
    with_state("steam init fails", [&](lb_pc_state_t &s) { return st.check(nullptr, s); });
    SetEnvironmentVariableA("LB_MOCK_STEAM", nullptr);
    SetEnvironmentVariableA("LB_MOCK_STEAM_OWNED", "480");
    with_state("steam owned", [&](lb_pc_state_t &s) { return st.check(nullptr, s); });
    SetEnvironmentVariableA("LB_MOCK_STEAM_OWNED", "481");
    with_state("steam demo", [&](lb_pc_state_t &s) { return st.check(nullptr, s); });
    SetEnvironmentVariableA("LB_MOCK_STEAM_OWNED", "");
    with_state("steam neither", [&](lb_pc_state_t &s) { return st.check(nullptr, s); });
    with_state("steam purchase", [&](lb_pc_state_t &s) { return st.purchase(nullptr, s); });
    with_state("steam activate", [&](lb_pc_state_t &s) { return st.activate("GOOD-CODE", s); });
  }
  { Client ms(base(LB_CH_MSSTORE)); with_state("msstore check (this host)", [&](lb_pc_state_t &s) { return ms.check(nullptr, s); }); }
  for (int s : {0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23, 24, 25, 30, 999}) std::printf("error_code %d: %s\n", s, login_billing_pc::error_code(s));
  return 0;
}
