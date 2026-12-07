/* login_billing_pc portable core. Ed25519 verify follows TweetNaCl (public domain, D. J. Bernstein et al.). MIT for the rest. */
#include "lbpc_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- SHA-512 ---- */
typedef uint64_t u64; typedef int64_t i64; typedef uint8_t u8;
static const u64 K512[80] = {
0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};
#define ROR(x,n) (((x)>>(n))|((x)<<(64-(n))))
static void sha512_block(u64 h[8], const u8 *p) {
  u64 w[80], a, b, c, d, e, f, g, hh; int i;
  for (i = 0; i < 16; i++) { w[i] = 0; for (int j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[i * 8 + j]; }
  for (i = 16; i < 80; i++) {
    u64 s0 = ROR(w[i-15],1) ^ ROR(w[i-15],8) ^ (w[i-15] >> 7), s1 = ROR(w[i-2],19) ^ ROR(w[i-2],61) ^ (w[i-2] >> 6);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  a=h[0];b=h[1];c=h[2];d=h[3];e=h[4];f=h[5];g=h[6];hh=h[7];
  for (i = 0; i < 80; i++) {
    u64 S1 = ROR(e,14) ^ ROR(e,18) ^ ROR(e,41), ch = (e & f) ^ (~e & g), t1 = hh + S1 + ch + K512[i] + w[i];
    u64 S0 = ROR(a,28) ^ ROR(a,34) ^ ROR(a,39), mj = (a & b) ^ (a & c) ^ (b & c), t2 = S0 + mj;
    hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
  }
  h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
}
static void sha512(u8 out[64], const u8 *m, size_t n) {
  u64 h[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
  u8 buf[256]; size_t i, full = n / 128, rem = n % 128;
  for (i = 0; i < full; i++) sha512_block(h, m + i * 128);
  memset(buf, 0, sizeof buf); memcpy(buf, m + full * 128, rem); buf[rem] = 0x80;
  size_t len = (rem < 112) ? 128 : 256; u64 bits = (u64)n * 8;
  for (i = 0; i < 8; i++) buf[len - 1 - i] = (u8)(bits >> (8 * i)); /* the high 64 bits of the length stay 0 */
  sha512_block(h, buf); if (len == 256) sha512_block(h, buf + 128);
  for (i = 0; i < 8; i++) for (int j = 0; j < 8; j++) out[i * 8 + j] = (u8)(h[i] >> (56 - 8 * j));
}

/* ---- Ed25519 verify (TweetNaCl) ---- */
typedef i64 gf[16];
static const gf gf0 = {0}, gf1 = {1};
static const gf D = {0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
static const gf D2 = {0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406};
static const gf X = {0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169};
static const gf Y = {0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666};
static const gf I = {0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83};
static void set25519(gf r, const gf a) { for (int i = 0; i < 16; i++) r[i] = a[i]; }
static void car25519(gf o) { for (int i = 0; i < 16; i++) { o[i] += (1LL << 16); i64 c = o[i] >> 16; o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15); o[i] -= c << 16; } }
static void sel25519(gf p, gf q, int b) { i64 c = ~(b - 1); for (int i = 0; i < 16; i++) { i64 t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; } }
static void pack25519(u8 *o, const gf n) {
  int i, j, b; gf m, t; set25519(t, n); car25519(t); car25519(t); car25519(t);
  for (j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1); m[i-1] &= 0xffff; }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1); b = (m[15] >> 16) & 1; m[14] &= 0xffff; sel25519(t, m, 1 - b);
  }
  for (i = 0; i < 16; i++) { o[2*i] = (u8)(t[i] & 0xff); o[2*i+1] = (u8)(t[i] >> 8); }
}
static int ct32(const u8 *x, const u8 *y) { unsigned d = 0; for (int i = 0; i < 32; i++) d |= x[i] ^ y[i]; return (int)((1u & ((d - 1) >> 8)) - 1); }
static int neq25519(const gf a, const gf b) { u8 c[32], d[32]; pack25519(c, a); pack25519(d, b); return ct32(c, d); }
static u8 par25519(const gf a) { u8 d[32]; pack25519(d, a); return d[0] & 1; }
static void unpack25519(gf o, const u8 *n) { for (int i = 0; i < 16; i++) o[i] = n[2*i] + ((i64)n[2*i+1] << 8); o[15] &= 0x7fff; }
static void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
static void M(gf o, const gf a, const gf b) {
  i64 t[31]; int i, j; for (i = 0; i < 31; i++) t[i] = 0;
  for (i = 0; i < 16; i++) for (j = 0; j < 16; j++) t[i+j] += a[i] * b[j];
  for (i = 0; i < 15; i++) t[i] += 38 * t[i+16];
  for (i = 0; i < 16; i++) o[i] = t[i];
  car25519(o); car25519(o);
}
static void S(gf o, const gf a) { M(o, a, a); }
static void inv25519(gf o, const gf i) { gf c; int a; set25519(c, i); for (a = 253; a >= 0; a--) { S(c, c); if (a != 2 && a != 4) M(c, c, i); } set25519(o, c); }
static void pow2523(gf o, const gf i) { gf c; int a; set25519(c, i); for (a = 250; a >= 0; a--) { S(c, c); if (a != 1) M(c, c, i); } set25519(o, c); }
static void add(gf p[4], gf q[4]) {
  gf a, b, c, d, t, e, f, g, h;
  Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t); A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
  M(c, p[3], q[3]); M(c, c, D2); M(d, p[2], q[2]); A(d, d, d); Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
  M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
}
static void cswap(gf p[4], gf q[4], u8 b) { for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b); }
static void pack_pt(u8 *r, gf p[4]) { gf tx, ty, zi; inv25519(zi, p[2]); M(tx, p[0], zi); M(ty, p[1], zi); pack25519(r, ty); r[31] ^= (u8)(par25519(tx) << 7); }
static void scalarmult(gf p[4], gf q[4], const u8 *s) {
  set25519(p[0], gf0); set25519(p[1], gf1); set25519(p[2], gf1); set25519(p[3], gf0);
  for (int i = 255; i >= 0; --i) { u8 b = (s[i/8] >> (i & 7)) & 1; cswap(p, q, b); add(q, p); add(p, p); cswap(p, q, b); }
}
static void scalarbase(gf p[4], const u8 *s) { gf q[4]; set25519(q[0], X); set25519(q[1], Y); set25519(q[2], gf1); M(q[3], X, Y); scalarmult(p, q, s); }
static const u64 L[32] = {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
static void modL(u8 *r, i64 x[64]) {
  i64 carry; int i, j;
  for (i = 63; i >= 32; --i) {
    carry = 0;
    for (j = i - 32; j < i - 12; ++j) { x[j] += carry - 16 * x[i] * (i64)L[j - (i - 32)]; carry = (x[j] + 128) >> 8; x[j] -= carry << 8; }
    x[j] += carry; x[i] = 0;
  }
  carry = 0;
  for (j = 0; j < 32; j++) { x[j] += carry - (x[31] >> 4) * (i64)L[j]; carry = x[j] >> 8; x[j] &= 255; }
  for (j = 0; j < 32; j++) x[j] -= carry * (i64)L[j];
  for (i = 0; i < 32; i++) { x[i+1] += x[i] >> 8; r[i] = (u8)(x[i] & 255); }
}
static void reduce(u8 *r) { i64 x[64]; int i; for (i = 0; i < 64; i++) x[i] = (i64)r[i]; for (i = 0; i < 64; i++) r[i] = 0; modL(r, x); }
static int unpackneg(gf r[4], const u8 p[32]) {
  gf t, chk, num, den, den2, den4, den6;
  set25519(r[2], gf1); unpack25519(r[1], p); S(num, r[1]); M(den, num, D); Z(num, num, r[2]); A(den, r[2], den);
  S(den2, den); S(den4, den2); M(den6, den4, den2); M(t, den6, num); M(t, t, den); pow2523(t, t); M(t, t, num); M(t, t, den); M(t, t, den); M(r[0], t, den);
  S(chk, r[0]); M(chk, chk, den); if (neq25519(chk, num)) M(r[0], r[0], I);
  S(chk, r[0]); M(chk, chk, den); if (neq25519(chk, num)) return -1;
  if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], gf0, r[0]);
  M(r[3], r[0], r[1]); return 0;
}
int lbpc_ed25519_verify(const u8 sig[64], const u8 *msg, size_t n, const u8 pk[32]) {
  /* S must be below the group order L (no malleable twin) */
  { int i; for (i = 31; i >= 0; i--) { if (sig[32 + i] < L[i]) break; if (sig[32 + i] > L[i]) return -1; } if (i < 0) return -1; }
  u8 *t = (u8 *)malloc(n + 64); if (!t) return -1;
  u8 h[64], chk[32]; gf p[4], q[4];
  if (unpackneg(q, pk)) { free(t); return -1; }
  memcpy(t, sig, 32); memcpy(t + 32, pk, 32); memcpy(t + 64, msg, n);
  sha512(h, t, n + 64); reduce(h);
  scalarmult(p, q, h); scalarbase(q, sig + 32); add(p, q); pack_pt(chk, p);
  int bad = ct32(sig, chk); free(t);
  return bad ? -1 : 0;
}

/* ---- base64url ---- */
static int b64v(char c) { if (c >= 'A' && c <= 'Z') return c - 'A'; if (c >= 'a' && c <= 'z') return c - 'a' + 26; if (c >= '0' && c <= '9') return c - '0' + 52; if (c == '-') return 62; if (c == '_') return 63; return -1; }
int lbpc_b64u_decode(const char *s, size_t n, u8 *out, size_t cap) {
  if (n % 4 == 1) return -1;
  size_t o = 0, i = 0; uint32_t acc = 0; int bits = 0;
  for (; i < n; i++) { int v = b64v(s[i]); if (v < 0) return -1; acc = (acc << 6) | (uint32_t)v; bits += 6; if (bits >= 8) { bits -= 8; if (o >= cap) return -1; out[o++] = (u8)(acc >> bits); acc &= (1u << bits) - 1; } }
  if (acc != 0) return -1; /* the unused trailing bits must be zero: one text per value */
  return (int)o;
}

/* ---- a flat JSON object: string and integer members, no nesting, no duplicates ---- */
typedef struct { char k[24]; char sv[1100]; int64_t nv; int isnum, isnull; } jmem;
static const char *jws(const char *p, const char *e) { while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++; return p; }
static int jflat(const char *s, size_t n, jmem *m, int cap) {
  const char *p = s, *e = s + n; int c = 0;
  p = jws(p, e); if (p >= e || *p != '{') return -1; p = jws(p + 1, e);
  if (p < e && *p == '}') return jws(p + 1, e) == e ? 0 : -1;
  for (;;) {
    if (c >= cap || p >= e || *p != '"') return -1;
    jmem *x = &m[c]; memset(x, 0, sizeof *x); size_t l = 0; p++;
    while (p < e && *p != '"') { if (*p == '\\' || (u8)*p < 0x20 || l >= sizeof x->k - 1) return -1; x->k[l++] = *p++; }
    if (p >= e) return -1; p = jws(p + 1, e); if (p >= e || *p != ':') return -1; p = jws(p + 1, e);
    for (int i = 0; i < c; i++) if (!strcmp(m[i].k, x->k)) return -1;
    if (p < e && *p == '"') {
      p++; l = 0;
      while (p < e && *p != '"') { if (*p == '\\' || (u8)*p < 0x20 || l >= sizeof x->sv - 1) return -1; x->sv[l++] = *p++; }
      if (p >= e) return -1; p++;
    } else if (e - p >= 4 && !memcmp(p, "null", 4)) { x->isnull = 1; p += 4;
    } else {
      int neg = 0; int64_t v = 0; int dg = 0;
      if (p < e && *p == '-') { neg = 1; p++; }
      while (p < e && *p >= '0' && *p <= '9') { if (v > (INT64_MAX - 9) / 10) return -1; v = v * 10 + (*p - '0'); p++; dg++; }
      if (!dg || (dg > 1 && p[-dg] == '0')) return -1;
      x->nv = neg ? -v : v; x->isnum = 1;
    }
    c++; p = jws(p, e);
    if (p < e && *p == ',') { p = jws(p + 1, e); continue; }
    if (p < e && *p == '}') return jws(p + 1, e) == e ? c : -1;
    return -1;
  }
}
static const jmem *jfind(const jmem *m, int c, const char *k) { for (int i = 0; i < c; i++) if (!strcmp(m[i].k, k)) return &m[i]; return NULL; }

/* ---- lbp5 ---- */
int lbpc_license_verify(const char *token, const char *app_id, const lbpc_key *keys, size_t nkeys) {
  if (!token || !app_id) return 22;
  size_t n = strlen(token); if (n < 7 || n > 1000 || memcmp(token, "lbp5.", 5)) return 22;
  const char *a = token + 5, *dot = strchr(a, '.'); if (!dot) return 22;
  const char *b = dot + 1; if (strchr(b, '.')) return 22;
  size_t la = (size_t)(dot - a), lb = strlen(b);
  u8 payload[512], sig[64];
  int pl = lbpc_b64u_decode(a, la, payload, sizeof payload); if (pl <= 0) return 22;
  int sl = lbpc_b64u_decode(b, lb, sig, sizeof sig); if (sl != 64) return 22;
  jmem m[8]; int c = jflat((const char *)payload, (size_t)pl, m, 8); if (c < 0) return 22; /* a payload of an app or kid longer than the value size is refused: they are short ASCII ids */
  const jmem *v = jfind(m, c, "v"), *app = jfind(m, c, "app"), *kid = jfind(m, c, "kid");
  if (!v || !v->isnum || v->nv != 1 || !app || app->isnum || strcmp(app->sv, app_id) || !kid || kid->isnum) return 22;
  const lbpc_key *k = NULL; for (size_t i = 0; i < nkeys; i++) if (!strcmp(keys[i].kid, kid->sv)) { k = &keys[i]; break; }
  if (!k) return 22;
  u8 *msg = (u8 *)malloc(5 + la); if (!msg) return 22;
  memcpy(msg, "lbp5\n", 5); memcpy(msg + 5, a, la);
  int bad = lbpc_ed25519_verify(sig, msg, 5 + la, k->pub); free(msg);
  return bad ? 22 : 0;
}

int lbpc_json_string(const char *json, size_t n, const char *key, char *out, size_t cap) {
  jmem m[8]; int c = jflat(json, n, m, 8); if (c < 0) return -1;
  const jmem *v = jfind(m, c, key); if (!v || v->isnum || v->isnull || strlen(v->sv) >= cap) return -1;
  strcpy(out, v->sv); return 0;
}

/* ---- the DPAPI state JSON ---- */
int lbpc_state_encode(const lbpc_state *s, char *out, size_t cap) {
  int n;
  if (s->license[0]) n = snprintf(out, cap, "{\"v\":1,\"trial_started_at\":%lld,\"last_seen_at\":%lld,\"license\":\"%s\"}", (long long)s->trial_started_at, (long long)s->last_seen_at, s->license);
  else n = snprintf(out, cap, "{\"v\":1,\"trial_started_at\":%lld,\"last_seen_at\":%lld,\"license\":null}", (long long)s->trial_started_at, (long long)s->last_seen_at);
  return (n < 0 || (size_t)n >= cap) ? -1 : n;
}
int lbpc_state_decode(const char *json, size_t n, lbpc_state *s) {
  jmem m[8]; int c = jflat(json, n, m, 8); if (c < 0) return -1;
  const jmem *v = jfind(m, c, "v"), *t0 = jfind(m, c, "trial_started_at"), *ls = jfind(m, c, "last_seen_at"), *lic = jfind(m, c, "license");
  if (!v || !v->isnum || v->nv != 1 || !t0 || !t0->isnum || !ls || !ls->isnum || t0->nv < 0 || ls->nv < 0 || !lic) return -1;
  if (!lic->isnull && (lic->isnum || strlen(lic->sv) >= sizeof s->license)) return -1;
  memset(s, 0, sizeof *s); s->trial_started_at = t0->nv; s->last_seen_at = ls->nv;
  if (!lic->isnull) strcpy(s->license, lic->sv);
  return 0;
}

void lbpc_trial_eval(const lbpc_state *s, int64_t now, int trial_days, int license_valid, lbpc_eval *out) {
  int64_t eff = now < s->last_seen_at ? s->last_seen_at : now; /* a clock set back never gives time back */
  int64_t ends = s->trial_started_at + (int64_t)trial_days * 86400;
  out->last_seen_at = eff; out->trial_ends_at = ends;
  if (license_valid) { out->entitlement = 1; out->trial_days_left = 0; return; }
  if (eff < ends) { out->entitlement = 2; out->trial_days_left = (int)((ends - eff + 86399) / 86400); }
  else { out->entitlement = 3; out->trial_days_left = 0; }
}
