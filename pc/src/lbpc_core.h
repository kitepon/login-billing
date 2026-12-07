/* login_billing_pc portable core (contract 1.72 section 13): no OS calls, so it is tested on any host. MIT. */
#ifndef LBPC_CORE_H
#define LBPC_CORE_H
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32) && defined(LBPC_CORE_DLL)
#define LBPC_X __declspec(dllexport) /* only the test build of the core exports it; the release DLL exports lb_pc_* alone */
#else
#define LBPC_X
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* Ed25519 (RFC 8032) verification; the public-domain TweetNaCl design. 0 = valid. */
LBPC_X int lbpc_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t n, const uint8_t pk[32]);

/* canonical unpadded base64url. decode returns the length, or -1 when not canonical or too long for cap. */
LBPC_X int lbpc_b64u_decode(const char *s, size_t n, uint8_t *out, size_t cap);

typedef struct { char kid[32]; uint8_t pub[32]; } lbpc_key;

/* 0 = ok; else 22 (license_invalid). The token is lbp5.<b64u(payload)>.<b64u(sig)>; app and keys come from the config. */
LBPC_X int lbpc_license_verify(const char *token, const char *app_id, const lbpc_key *keys, size_t nkeys);

typedef struct {
  int64_t trial_started_at, last_seen_at;
  char license[1024]; /* "" = none */
} lbpc_state;

/* The string member `key` of a flat JSON object (the activate response), copied into out; 0 or -1. */
LBPC_X int lbpc_json_string(const char *json, size_t n, const char *key, char *out, size_t cap);

/* DPAPI state JSON (13.3), before CryptProtectData. encode returns the length or -1; decode returns 0 or -1. */
LBPC_X int lbpc_state_encode(const lbpc_state *s, char *out, size_t cap);
LBPC_X int lbpc_state_decode(const char *json, size_t n, lbpc_state *s);

typedef struct { int entitlement; int64_t trial_ends_at; int trial_days_left; int64_t last_seen_at; } lbpc_eval;
/* The direct channel's decision (13.2): owned beats everything; a clock before last_seen_at counts as last_seen_at; never fails. */
LBPC_X void lbpc_trial_eval(const lbpc_state *s, int64_t now, int trial_days, int license_valid, lbpc_eval *out);

#ifdef __cplusplus
}
#endif
#endif
