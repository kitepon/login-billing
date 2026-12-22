// login_billing_pc for Windows x64 (contract 1.72 section 13): the public lb_pc_* functions, the direct channel (DPAPI state, lbp5, activate), the steam channel.
// Windows standard SDK only. No Valve header or binary: Steam is reached through steam_api64.dll's flat C exports at run time. MIT.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <cstdio>
#include <ctime>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <string>
#include <vector>

#include "../include/login_billing_pc.h"
#include "lbpc_internal.h"
extern "C" {
#include "lbpc_core.h"
}

struct lb_pc_handle_s {
  std::string app_id, msstore_id, activate_url;
  int channel = 0, trial_days = 14;
  uint32_t steam_app = 0, steam_demo = 0;
  std::vector<lbpc_key> keys;
  std::mutex mu; // one call at a time per handle: the state file is read, changed and replaced as a unit
  uint64_t seq = 0, applied = 0; // under mu: activate calls go to the server outside it, so one that a later clear or activation overtook must not save
};

namespace {

bool app_id_ok(const char *s) {
  if (!s) return false;
  size_t n = std::strlen(s);
  if (n < 1 || n > 64) return false;
  for (size_t i = 0; i < n; i++) { char c = s[i]; if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return false; }
  return std::strcmp(s, ".") != 0 && std::strcmp(s, "..") != 0 && s[0] != '.'; // it names a folder: no traversal, no hidden name
}

std::wstring widen(const std::string &s) {
  if (s.empty()) return L"";
  int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
  std::wstring w((size_t)n, L'\0'); MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
  return w;
}

int64_t now_utc() { return (int64_t)std::time(nullptr); }

// ---- the direct channel's state file ----
std::wstring state_dir(const std::string &app_id) {
  std::wstring base;
  wchar_t buf[MAX_PATH * 2];
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, (DWORD)(sizeof buf / sizeof buf[0]));
  if (n > 0 && n < sizeof buf / sizeof buf[0]) base.assign(buf, n);
  else { PWSTR p = nullptr; if (SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p) == S_OK) { base = p; CoTaskMemFree(p); } else return L""; }
  return base + L"\\" + widen(app_id) + L"\\login-billing";
}

bool make_dirs(const std::wstring &dir) {
  if (dir.empty()) return false;
  if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
  size_t cut = dir.find_last_of(L'\\');
  if (cut == std::wstring::npos || cut < 3) return false;
  if (!make_dirs(dir.substr(0, cut))) return false;
  return CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

const char kEntropy[] = "login-billing-pc/1";

// 0 found and read, 1 no file or an unreadable one (it counts as none), 2 storage error (the folder cannot be reached)
int load_state(const std::wstring &dir, lbpc_state *s) {
  HANDLE f = CreateFileW((dir + L"\\state.dpapi").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (f == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? 1 : 2; }
  std::vector<BYTE> raw(65536); DWORD got = 0;
  BOOL ok = ReadFile(f, raw.data(), (DWORD)raw.size(), &got, nullptr); CloseHandle(f);
  if (!ok || got == 0 || got == raw.size()) return 1;
  DATA_BLOB in{got, raw.data()}, ent{(DWORD)(sizeof kEntropy - 1), (BYTE *)kEntropy}, out{0, nullptr};
  if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return 1;
  int r = lbpc_state_decode((const char *)out.pbData, out.cbData, s);
  SecureZeroMemory(out.pbData, out.cbData); LocalFree(out.pbData);
  return r == 0 ? 0 : 1;
}

bool save_state(const std::wstring &dir, const lbpc_state &s) {
  if (!make_dirs(dir)) return false;
  char js[1500]; int n = lbpc_state_encode(&s, js, sizeof js); if (n < 0) return false;
  DATA_BLOB in{(DWORD)n, (BYTE *)js}, ent{(DWORD)(sizeof kEntropy - 1), (BYTE *)kEntropy}, out{0, nullptr};
  if (!CryptProtectData(&in, L"login-billing", &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
  std::wstring tmp = dir + L"\\state.dpapi.tmp", fin = dir + L"\\state.dpapi";
  HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  bool ok = f != INVALID_HANDLE_VALUE; DWORD w = 0;
  if (ok) { ok = WriteFile(f, out.pbData, out.cbData, &w, nullptr) && w == out.cbData && FlushFileBuffers(f); CloseHandle(f); }
  LocalFree(out.pbData);
  if (ok) ok = MoveFileExW(tmp.c_str(), fin.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
  if (!ok) DeleteFileW(tmp.c_str()); // the old state file is untouched
  return ok;
}

void fill(lb_pc_state_t *o, int ent, int ch, int64_t ends, int left, int cached) { o->entitlement = ent; o->channel = ch; o->trial_ends_at = ends; o->trial_days_left = left; o->is_offline_cached = cached; }

// The state in force and its decision. Creating the very first state is the only write a check may fail on.
lb_pc_status_t direct_eval(lb_pc_handle_s *h, bool save_seen, lbpc_state *st, lbpc_eval *ev, bool *license_valid) {
  std::wstring dir = state_dir(h->app_id);
  if (dir.empty()) return LB_PC_STORAGE_ERROR;
  int64_t now = now_utc();
  int r = load_state(dir, st);
  if (r == 2) return LB_PC_STORAGE_ERROR;
  bool fresh = r == 1;
  if (fresh) { std::memset(st, 0, sizeof *st); st->trial_started_at = now; st->last_seen_at = now; }
  *license_valid = st->license[0] && lbpc_license_verify(st->license, h->app_id.c_str(), h->keys.data(), h->keys.size()) == 0;
  lbpc_trial_eval(st, now, h->trial_days, *license_valid ? 1 : 0, ev);
  if (fresh || (save_seen && ev->last_seen_at > st->last_seen_at + 60)) {
    lbpc_state next = *st; next.last_seen_at = ev->last_seen_at;
    if (!save_state(dir, next) && fresh) return LB_PC_STORAGE_ERROR;
  }
  return LB_PC_OK;
}

// ---- activate: one HTTPS POST (13.4) ----
std::string json_escape(const char *s) {
  std::string o;
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
    else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
    else o += (char)c;
  }
  return o;
}

lb_pc_status_t post_activate(const std::string &url, const std::string &app_id, const char *code, std::string *license) {
  std::wstring wurl = widen(url);
  URL_COMPONENTS uc{}; uc.dwStructSize = sizeof uc;
  wchar_t host[256], path[1024]; uc.lpszHostName = host; uc.dwHostNameLength = 256; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1024;
  if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) return LB_PC_BAD_CONFIG;
  bool tls = uc.nScheme == INTERNET_SCHEME_HTTPS;
  std::wstring hn(host, uc.dwHostNameLength);
  bool loopback = hn == L"127.0.0.1" || hn == L"localhost" || hn == L"[::1]";
  if (!tls && !(uc.nScheme == INTERNET_SCHEME_HTTP && loopback)) return LB_PC_BAD_CONFIG; // plain http only to this machine (the tests' mock)
  HINTERNET ses = WinHttpOpen(L"login-billing-pc/0.31", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!ses) return LB_PC_NETWORK_ERROR;
  WinHttpSetTimeouts(ses, 10000, 10000, 10000, 10000);
  HINTERNET con = WinHttpConnect(ses, hn.c_str(), uc.nPort, 0);
  HINTERNET req = con ? WinHttpOpenRequest(con, L"POST", std::wstring(path, uc.dwUrlPathLength).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, tls ? WINHTTP_FLAG_SECURE : 0) : nullptr;
  lb_pc_status_t res = LB_PC_NETWORK_ERROR;
  if (req) {
    DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_NEVER; WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof pol);
    std::string body = "{\"app_id\":\"" + json_escape(app_id.c_str()) + "\",\"channel\":\"direct\",\"code\":\"" + json_escape(code) + "\"}";
    static const wchar_t hdr[] = L"Content-Type: application/json\r\nAccept: application/json";
    if (WinHttpSendRequest(req, hdr, (DWORD)-1, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) && WinHttpReceiveResponse(req, nullptr)) {
      DWORD status = 0, sz = sizeof status;
      WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
      std::string resp; bool toobig = false, readfail = false;
      for (;;) {
        char buf[1024]; DWORD got = 0;
        if (!WinHttpReadData(req, buf, sizeof buf, &got)) { readfail = true; break; }
        if (got == 0) break;
        if (resp.size() + got > 8192) { toobig = true; break; }
        resp.append(buf, got);
      }
      if (status == 200) {
        if (readfail) res = LB_PC_NETWORK_ERROR;
        else if (toobig) res = LB_PC_SERVER_UNAVAILABLE;
        else { char tok[1100]; if (lbpc_json_string(resp.data(), resp.size(), "license", tok, sizeof tok) == 0) { *license = tok; res = LB_PC_OK; } else res = LB_PC_LICENSE_INVALID; }
      } else if (status == 400) res = LB_PC_INVALID_ARG;
      else if (status == 404) res = LB_PC_CODE_INVALID;
      else if (status == 409) res = LB_PC_CODE_REVOKED;
      else if (status == 429) res = LB_PC_RATE_LIMITED;
      else res = LB_PC_SERVER_UNAVAILABLE; // 503, any other 5xx, a redirect we refused
    }
    WinHttpCloseHandle(req);
  }
  if (con) WinHttpCloseHandle(con);
  WinHttpCloseHandle(ses);
  return res;
}

// ---- the steam channel: the flat C API of steam_api64.dll, found at run time ----
typedef void *(__cdecl *PApps)();
typedef bool(__cdecl *PSubscribed)(void *, uint32_t);
typedef bool(__cdecl *PInit)();
typedef int(__cdecl *PInitFlat)(char *);

lb_pc_status_t steam_check(lb_pc_handle_s *h, lb_pc_state_t *out) {
  HMODULE m = GetModuleHandleW(L"steam_api64.dll"); // the game's own copy, when it is already loaded
  if (!m) { // only <exe folder>\steam_api64.dll (its imports from that folder or System32): never the current directory or PATH
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, &path[0], (DWORD)path.size()));
    path.erase(path.find_last_of(L'\\') + 1);
    m = LoadLibraryExW((path + L"steam_api64.dll").c_str(), nullptr, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  }
  if (!m) return LB_PC_STORE_UNAVAILABLE;
  PSubscribed sub = (PSubscribed)GetProcAddress(m, "SteamAPI_ISteamApps_BIsSubscribedApp");
  PApps apps_of = nullptr;
  for (const char *name : {"SteamAPI_SteamApps_v008", "SteamAPI_SteamApps_v007", "SteamAPI_SteamApps_v006", "SteamAPI_SteamApps_v005"})
    if ((apps_of = (PApps)GetProcAddress(m, name))) break;
  if (!sub || !apps_of) return LB_PC_STORE_UNAVAILABLE;
  void *apps = apps_of();
  if (!apps) { // not initialised by the host: do it here (Steam must be running and know this app)
    PInitFlat initflat = (PInitFlat)GetProcAddress(m, "SteamAPI_InitFlat");
    PInit init = (PInit)GetProcAddress(m, "SteamAPI_Init");
    char msg[1024] = {0};
    bool up = initflat ? initflat(msg) == 0 : (init ? init() : false);
    if (!up) return LB_PC_STORE_UNAVAILABLE;
    apps = apps_of();
    if (!apps) return LB_PC_STORE_UNAVAILABLE;
  }
  if (sub(apps, h->steam_app)) fill(out, LB_ENT_OWNED, LB_CH_STEAM, 0, 0, 0);
  else if (h->steam_demo && sub(apps, h->steam_demo)) fill(out, LB_ENT_TRIAL, LB_CH_STEAM, 0, 0, 0); // the demo is the trial: Steam gives no end date
  else fill(out, LB_ENT_EXPIRED, LB_CH_STEAM, 0, 0, 0);
  return LB_PC_OK;
}

lb_pc_status_t from_ms(const LbpcMs &r, lb_pc_state_t *out) {
  if (r.status != LB_PC_OK) return (lb_pc_status_t)r.status;
  fill(out, r.entitlement, LB_CH_MSSTORE, r.trial_ends_at, r.trial_days_left, 0);
  return LB_PC_OK;
}

} // namespace

extern "C" {

LB_PC_API lb_pc_status_t lb_pc_create(const lb_pc_config_t *cfg, lb_pc_handle_t *out) {
  if (!out) return LB_PC_INVALID_ARG;
  *out = nullptr;
  if (!cfg) return LB_PC_INVALID_ARG;
  try {
    if (cfg->abi_version != LB_PC_ABI_VERSION || !app_id_ok(cfg->app_id)) return LB_PC_BAD_CONFIG;
    if (cfg->channel < LB_CH_DIRECT || cfg->channel > LB_CH_MSSTORE) return LB_PC_UNSUPPORTED_CHANNEL;
    if (cfg->trial_days < 0 || cfg->trial_days > 3650 || cfg->public_key_count > 8 || (cfg->public_key_count && !cfg->public_keys)) return LB_PC_BAD_CONFIG;
    if (cfg->channel == LB_CH_STEAM && cfg->steam_app_id == 0) return LB_PC_BAD_CONFIG;
    auto h = new lb_pc_handle_s;
    h->app_id = cfg->app_id; h->channel = cfg->channel; h->trial_days = cfg->trial_days ? cfg->trial_days : 14;
    h->steam_app = cfg->steam_app_id; h->steam_demo = cfg->steam_demo_app_id;
    if (cfg->msstore_product_id) h->msstore_id = cfg->msstore_product_id;
    if (cfg->activate_url) h->activate_url = cfg->activate_url;
    for (uint32_t i = 0; i < cfg->public_key_count; i++) {
      const char *kid = cfg->public_keys[i].kid;
      if (!kid || !*kid || std::strlen(kid) > 31) { delete h; return LB_PC_BAD_CONFIG; }
      lbpc_key k{}; std::strcpy(k.kid, kid); std::memcpy(k.pub, cfg->public_keys[i].pub, 32); h->keys.push_back(k);
    }
    *out = h;
    return LB_PC_OK;
  } catch (...) { return LB_PC_BAD_CONFIG; }
}

LB_PC_API void lb_pc_destroy(lb_pc_handle_t h) { delete h; }

LB_PC_API lb_pc_status_t lb_pc_check(lb_pc_handle_t h, void *hwnd, lb_pc_state_t *out) {
  if (!h || !out) return LB_PC_INVALID_ARG;
  try {
    std::lock_guard<std::mutex> g(h->mu);
    if (h->channel == LB_CH_STEAM) return steam_check(h, out);
    if (h->channel == LB_CH_MSSTORE) return from_ms(lbpc_ms_check(hwnd), out);
    lbpc_state st; lbpc_eval ev; bool lv = false;
    lb_pc_status_t r = direct_eval(h, true, &st, &ev, &lv);
    if (r != LB_PC_OK) return r;
    fill(out, ev.entitlement, LB_CH_DIRECT, ev.trial_ends_at, ev.trial_days_left, 1);
    return LB_PC_OK;
  } catch (...) { return h->channel == LB_CH_DIRECT ? LB_PC_STORAGE_ERROR : LB_PC_STORE_UNAVAILABLE; }
}

LB_PC_API lb_pc_status_t lb_pc_purchase(lb_pc_handle_t h, void *hwnd, lb_pc_state_t *out) {
  if (!h || !out) return LB_PC_INVALID_ARG;
  if (h->channel != LB_CH_MSSTORE) return LB_PC_UNSUPPORTED_CHANNEL;
  try { std::lock_guard<std::mutex> g(h->mu); return from_ms(lbpc_ms_purchase(hwnd, h->msstore_id), out); }
  catch (...) { return LB_PC_STORE_UNAVAILABLE; }
}

LB_PC_API lb_pc_status_t lb_pc_activate(lb_pc_handle_t h, const char *code, lb_pc_state_t *out) {
  if (!h || !out || !code || !*code || std::strlen(code) > 512) return LB_PC_INVALID_ARG;
  if (h->channel != LB_CH_DIRECT) return LB_PC_UNSUPPORTED_CHANNEL;
  try {
    std::string license; bool online = false; uint64_t mine;
    { std::lock_guard<std::mutex> g(h->mu); mine = ++h->seq; }
    if (std::strncmp(code, "lbp5.", 5) == 0) license = code;
    else {
      if (h->activate_url.empty()) return LB_PC_BAD_CONFIG;
      lb_pc_status_t r = post_activate(h->activate_url, h->app_id, code, &license);
      if (r != LB_PC_OK) return r; // the saved state is not touched
      online = true;
    }
    if (license.size() >= sizeof(lbpc_state::license) || lbpc_license_verify(license.c_str(), h->app_id.c_str(), h->keys.data(), h->keys.size()) != 0) return LB_PC_LICENSE_INVALID;
    std::wstring dir = state_dir(h->app_id);
    if (dir.empty()) return LB_PC_STORAGE_ERROR;
    std::lock_guard<std::mutex> g(h->mu); // the network is behind: check is never held up by it
    lbpc_state st; int lr = load_state(dir, &st);
    if (lr == 2) return LB_PC_STORAGE_ERROR;
    if (lr == 1) { std::memset(&st, 0, sizeof st); st.trial_started_at = now_utc(); st.last_seen_at = st.trial_started_at; }
    std::strcpy(st.license, license.c_str());
    if (mine > h->applied) {
      if (!save_state(dir, st)) return LB_PC_STORAGE_ERROR;
      h->applied = mine;
    }
    lbpc_eval ev; lbpc_trial_eval(&st, now_utc(), h->trial_days, 1, &ev);
    fill(out, LB_ENT_OWNED, LB_CH_DIRECT, ev.trial_ends_at, 0, online ? 0 : 1);
    return LB_PC_OK;
  } catch (...) { return LB_PC_STORAGE_ERROR; }
}

LB_PC_API lb_pc_status_t lb_pc_clear_license(lb_pc_handle_t h) {
  if (!h) return LB_PC_INVALID_ARG;
  if (h->channel != LB_CH_DIRECT) return LB_PC_UNSUPPORTED_CHANNEL;
  try {
    std::lock_guard<std::mutex> g(h->mu);
    h->applied = ++h->seq; // an activation still on its way started before this clear: it saves nothing
    std::wstring dir = state_dir(h->app_id);
    if (dir.empty()) return LB_PC_STORAGE_ERROR;
    lbpc_state st; int lr = load_state(dir, &st);
    if (lr == 2) return LB_PC_STORAGE_ERROR;
    if (lr == 1 || !st.license[0]) return LB_PC_OK; // nothing saved: nothing to forget
    st.license[0] = 0;
    return save_state(dir, st) ? LB_PC_OK : LB_PC_STORAGE_ERROR;
  } catch (...) { return LB_PC_STORAGE_ERROR; }
}

LB_PC_API const char *lb_pc_error_code(int32_t status) {
  switch (status) {
    case 0: return "ok"; case 1: return "bad_config"; case 2: return "invalid_arg"; case 3: return "unsupported_channel";
    case 10: return "store_unavailable"; case 11: return "purchase_cancelled"; case 12: return "purchase_failed"; case 13: return "purchase_pending";
    case 20: return "code_invalid"; case 21: return "code_revoked"; case 22: return "license_invalid"; case 23: return "rate_limited";
    case 24: return "network_error"; case 25: return "server_unavailable"; case 30: return "storage_error";
    default: return "unknown_error";
  }
}

} // extern "C"
