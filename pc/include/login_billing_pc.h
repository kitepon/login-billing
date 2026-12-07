/* login_billing_pc: Pattern 5 (standalone PC one-time purchase), contract 1.72 section 13. C99 ABI, Windows x64. MIT.
 * One library for the three channels: direct (LB_CH_DIRECT, local 14-day trial + signed lbp5 license), steam, msstore.
 * Errors are the fixed codes below and nothing else: no OS or SDK message, key, signature or code is ever returned or logged.
 * Calls block until the channel answers (msstore and activate use the network): call them off the UI thread when the window must stay live. */
#ifndef LOGIN_BILLING_PC_H
#define LOGIN_BILLING_PC_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#if defined(_WIN32) && !defined(LB_PC_STATIC)
#  ifdef LB_PC_BUILD
#    define LB_PC_API __declspec(dllexport)
#  else
#    define LB_PC_API __declspec(dllimport)
#  endif
#else
#  define LB_PC_API
#endif

#define LB_PC_ABI_VERSION 1

typedef enum { LB_CH_DIRECT = 1, LB_CH_STEAM = 2, LB_CH_MSSTORE = 3 } lb_pc_channel_t;
typedef enum { LB_ENT_OWNED = 1, LB_ENT_TRIAL = 2, LB_ENT_EXPIRED = 3 } lb_pc_entitlement_t;

typedef enum {
  LB_PC_OK = 0, LB_PC_BAD_CONFIG = 1, LB_PC_INVALID_ARG = 2, LB_PC_UNSUPPORTED_CHANNEL = 3,
  LB_PC_STORE_UNAVAILABLE = 10, LB_PC_PURCHASE_CANCELLED = 11, LB_PC_PURCHASE_FAILED = 12, LB_PC_PURCHASE_PENDING = 13,
  LB_PC_CODE_INVALID = 20, LB_PC_CODE_REVOKED = 21, LB_PC_LICENSE_INVALID = 22, LB_PC_RATE_LIMITED = 23, LB_PC_NETWORK_ERROR = 24, LB_PC_SERVER_UNAVAILABLE = 25,
  LB_PC_STORAGE_ERROR = 30
} lb_pc_status_t;

typedef struct { const char *kid; uint8_t pub[32]; } lb_pc_public_key_t; /* kid: ASCII, at most 31 bytes */

typedef struct {
  uint32_t abi_version;               /* = LB_PC_ABI_VERSION */
  const char *app_id;                 /* [A-Za-z0-9._-], 1..64 bytes; it names the state folder (direct) and must equal the license's "app" */
  int32_t channel;                    /* lb_pc_channel_t */
  int32_t trial_days;                 /* direct: 0 = 14 */
  uint32_t steam_app_id;              /* steam: the full app */
  uint32_t steam_demo_app_id;         /* steam: the free demo, 0 = none */
  const char *msstore_product_id;     /* msstore: optional Store ID; NULL or "" = this app's own product */
  const char *activate_url;           /* direct: https://<license-host>/v1/activate; NULL = serial codes unsupported (raw lbp5 still works) */
  const lb_pc_public_key_t *public_keys; /* direct: the Ed25519 keys a license may be signed with */
  uint32_t public_key_count;          /* at most 8 */
} lb_pc_config_t;

typedef struct {
  int32_t entitlement;      /* lb_pc_entitlement_t */
  int32_t channel;
  int64_t trial_ends_at;    /* UTC seconds; 0 when the channel gives no end (steam demo) */
  int32_t trial_days_left;  /* ceil; 0 unless trial */
  int32_t is_offline_cached;/* 1 when no network was used for this answer */
} lb_pc_state_t;

typedef struct lb_pc_handle_s *lb_pc_handle_t;

LB_PC_API lb_pc_status_t lb_pc_create(const lb_pc_config_t *cfg, lb_pc_handle_t *out);
LB_PC_API void lb_pc_destroy(lb_pc_handle_t h);
/* hwnd: the caller's top window (msstore binds its dialogs to it); may be NULL for the other channels. */
LB_PC_API lb_pc_status_t lb_pc_check(lb_pc_handle_t h, void *hwnd, lb_pc_state_t *out);
/* msstore only: the Store's purchase dialog. Other channels: LB_PC_UNSUPPORTED_CHANNEL (steam sells on Steam, direct on the product's page). */
LB_PC_API lb_pc_status_t lb_pc_purchase(lb_pc_handle_t h, void *hwnd, lb_pc_state_t *out);
/* direct only: code is a raw "lbp5.…" license (offline) or a DLsite serial / BOOTH order code (one HTTPS POST to activate_url). A failure keeps the state as it was. */
LB_PC_API lb_pc_status_t lb_pc_activate(lb_pc_handle_t h, const char *code, lb_pc_state_t *out);
/* direct only: forgets the saved license, keeps the trial dates. */
LB_PC_API lb_pc_status_t lb_pc_clear_license(lb_pc_handle_t h);
/* The fixed ASCII name of a status ("ok", "bad_config", …); a value outside the list gives "unknown_error". Never NULL. */
LB_PC_API const char *lb_pc_error_code(int32_t status);

#ifdef __cplusplus
}
#endif
#endif
