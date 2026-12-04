#ifndef WB_WAKE_PROTO_H
#define WB_WAKE_PROTO_H
/* Pure-C11, zero-PLT, zero-libc cryptographic protocol (WBWAKE1) for the
 * *main (SceShell) watchdog control plane on TCP port 2224.
 *
 * Security model:
 *  - Fail-closed if ux0:data/INAP00018/wake.key (64 hex chars = 32 bytes) is
 *    missing or malformed.
 *  - Per-connection fresh 128-bit challenge nonce (32 hex chars).
 *  - Mutual HMAC-SHA256 authentication (constant-time compare on request MAC;
 *    128-bit HMAC proof on response).
 *  - Fixed strict verb allowlist only (no arbitrary shell, no filesystem writes,
 *    no NPXS* / INAP00019 termination). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "wb_watchdog_core.h"

#define WB_WAKE_PORT     2224u
#define WB_WAKE_KEY_FILE "ux0:data/INAP00018/wake.key"
#define WB_WAKE_KEY_NEW  "ux0:data/INAP00018/wake.key.new"
#define WB_WAKE_KEY_PREV "ux0:data/INAP00018/wake.key.prev"

typedef enum {
    WB_WK_NONE = 0,
    WB_WK_OPEN,
    WB_WK_OPEN_FORCE,
    WB_WK_LAUNCH,
    WB_WK_LAUNCH_FORCE,
    WB_WK_CLOSE,
    WB_WK_CLOSE_ALL,
    WB_WK_PS,
    WB_WK_INFO,
    WB_WK_SCREEN_ON
} wb_wk_verb;

typedef struct {
    wb_wk_verb verb;
    char verb_raw[32];
    char title[12];
    uint8_t mac[32];
} wb_wk_req;

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
} wb_wk_sha_ctx;

static inline uint32_t wb_wk_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void wb_wk_sha_compress(wb_wk_sha_ctx *c, const uint8_t blk[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (unsigned i = 0; i < 16u; i++) {
        w[i] = ((uint32_t)blk[4u * i] << 24) | ((uint32_t)blk[4u * i + 1u] << 16) |
               ((uint32_t)blk[4u * i + 2u] << 8) | (uint32_t)blk[4u * i + 3u];
    }
    for (unsigned i = 16u; i < 64u; i++) {
        const uint32_t s0 = wb_wk_rotr32(w[i - 15u], 7u) ^ wb_wk_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        const uint32_t s1 = wb_wk_rotr32(w[i - 2u], 17u) ^ wb_wk_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], hh = c->h[7];
    for (unsigned i = 0; i < 64u; i++) {
        const uint32_t S1 = wb_wk_rotr32(e, 6u) ^ wb_wk_rotr32(e, 11u) ^ wb_wk_rotr32(e, 25u);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        const uint32_t S0 = wb_wk_rotr32(a, 2u) ^ wb_wk_rotr32(a, 13u) ^ wb_wk_rotr32(a, 22u);
        const uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        const uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += hh;
}

static inline void wb_wk_sha_init(wb_wk_sha_ctx *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u; c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu; c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total = 0;
    c->used = 0;
}

static inline void wb_wk_sha_update(wb_wk_sha_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->total += (uint64_t)len;
    for (size_t i = 0; i < len; i++) {
        c->buf[c->used++] = p[i];
        if (c->used == 64u) {
            wb_wk_sha_compress(c, c->buf);
            c->used = 0;
        }
    }
}

static inline void wb_wk_sha_final(wb_wk_sha_ctx *c, uint8_t out[32]) {
    const uint64_t bits = c->total * UINT64_C(8);
    c->buf[c->used++] = 0x80u;
    if (c->used > 56u) {
        while (c->used < 64u) c->buf[c->used++] = 0u;
        wb_wk_sha_compress(c, c->buf);
        c->used = 0;
    }
    while (c->used < 56u) c->buf[c->used++] = 0u;
    for (unsigned i = 0; i < 8u; i++) {
        c->buf[56u + i] = (uint8_t)(bits >> (56u - 8u * i));
    }
    wb_wk_sha_compress(c, c->buf);
    for (unsigned i = 0; i < 8u; i++) {
        out[4u * i]      = (uint8_t)(c->h[i] >> 24);
        out[4u * i + 1u] = (uint8_t)(c->h[i] >> 16);
        out[4u * i + 2u] = (uint8_t)(c->h[i] >> 8);
        out[4u * i + 3u] = (uint8_t)(c->h[i]);
    }
}

static inline void wb_wk_hmac_sha256(const uint8_t *key, size_t key_len,
                                     const void *msg, size_t msg_len,
                                     uint8_t out[32]) {
    uint8_t kblk[64];
    for (unsigned i = 0; i < 64u; i++) kblk[i] = 0u;
    if (key_len > 64u) {
        wb_wk_sha_ctx kc;
        wb_wk_sha_init(&kc);
        wb_wk_sha_update(&kc, key, key_len);
        wb_wk_sha_final(&kc, kblk);
    } else {
        for (size_t i = 0; i < key_len; i++) kblk[i] = key[i];
    }
    uint8_t pad[64];
    for (unsigned i = 0; i < 64u; i++) pad[i] = (uint8_t)(kblk[i] ^ 0x36u);
    uint8_t inner[32];
    wb_wk_sha_ctx c;
    wb_wk_sha_init(&c);
    wb_wk_sha_update(&c, pad, 64u);
    wb_wk_sha_update(&c, msg, msg_len);
    wb_wk_sha_final(&c, inner);

    for (unsigned i = 0; i < 64u; i++) pad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
    wb_wk_sha_init(&c);
    wb_wk_sha_update(&c, pad, 64u);
    wb_wk_sha_update(&c, inner, 32u);
    wb_wk_sha_final(&c, out);
}

static inline bool wb_wk_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static inline int wb_wk_hex_nib(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static inline void wb_wk_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2u * i]      = hx[in[i] >> 4];
        out[2u * i + 1u] = hx[in[i] & 0xFu];
    }
    out[2u * len] = '\0';
}

static inline bool wb_wk_hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t out_len) {
    if (!hex || !out || hex_len != out_len * 2u) return false;
    for (size_t i = 0; i < out_len; i++) {
        const int hi = wb_wk_hex_nib(hex[2u * i]);
        const int lo = wb_wk_hex_nib(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static inline bool wb_wk_parse_key_hex(const char *raw, size_t raw_len, uint8_t key_out[32]) {
    if (!raw || !key_out) return false;
    while (raw_len > 0u && (raw[raw_len - 1u] == '\n' || raw[raw_len - 1u] == '\r' || raw[raw_len - 1u] == ' '))
        raw_len--;
    if (raw_len != 64u) return false;
    uint8_t tmp[32];
    if (!wb_wk_hex_decode(raw, 64u, tmp, 32u)) return false;
    uint8_t any = 0u;
    for (unsigned i = 0; i < 32u; i++) {
        key_out[i] = tmp[i];
        any |= tmp[i];
    }
    return any != 0u;
}

static inline bool wb_wk_tid_control_ok(const char *t) {
    if (!t || wb_wd_strlen(t) != 9u) return false;
    for (unsigned i = 0; i < 9u; i++) {
        const char c = t[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    /* Never allow closing/launching Sony system titles (NPXS*) or updater (INAP00019). */
    if (wb_wd_starts_with(t, "NPXS") || wb_wd_streq(t, "INAP00019"))
        return false;
    return true;
}

static inline void wb_wk_make_nonce(const uint8_t key[32], uint64_t mono_us, uint32_t seq, char nonce_hex[33]) {
    uint8_t mix[12];
    for (unsigned i = 0; i < 8u; i++) mix[i] = (uint8_t)(mono_us >> (8u * i));
    for (unsigned i = 0; i < 4u; i++) mix[8u + i] = (uint8_t)(seq >> (8u * i));
    wb_wk_sha_ctx c;
    uint8_t dig[32];
    wb_wk_sha_init(&c);
    wb_wk_sha_update(&c, "WBWAKE1-NONCE|", 14u);
    wb_wk_sha_update(&c, key, 32u);
    wb_wk_sha_update(&c, mix, sizeof mix);
    wb_wk_sha_final(&c, dig);
    wb_wk_hex_encode(dig, 16u, nonce_hex);
}

static inline bool wb_wk_parse_auth_line(const char *line, size_t len, wb_wk_req *out) {
    if (!line || !out || len == 0 || len > 160u) return false;
    wb_wd_zero(out, sizeof *out);
    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) len--;
    if (len < 72u || !wb_wd_starts_with(line, "AUTH ")) return false;

    size_t p = 5u;
    size_t sp = p;
    while (sp < len && line[sp] != ' ') sp++;
    if (sp == p || sp >= len) return false;
    const size_t vlen = sp - p;
    if (vlen == 0u || vlen >= sizeof out->verb_raw) return false;
    const size_t mstart = sp + 1u;
    const size_t mlen = len - mstart;
    if (mlen != 64u) return false;

    wb_wd_copy(out->verb_raw, sizeof out->verb_raw, line + p, vlen);
    if (!wb_wk_hex_decode(line + mstart, 64u, out->mac, 32u)) return false;

    if (wb_wd_streq(out->verb_raw, "OPEN")) {
        out->verb = WB_WK_OPEN;
        wb_wd_copy(out->title, sizeof out->title, "INAP00018", 9u);
        return true;
    }
    if (wb_wd_streq(out->verb_raw, "OPEN_FORCE")) {
        out->verb = WB_WK_OPEN_FORCE;
        wb_wd_copy(out->title, sizeof out->title, "INAP00018", 9u);
        return true;
    }
    if (wb_wd_streq(out->verb_raw, "CLOSE_ALL")) {
        out->verb = WB_WK_CLOSE_ALL;
        return true;
    }
    if (wb_wd_streq(out->verb_raw, "PS")) {
        out->verb = WB_WK_PS;
        return true;
    }
    if (wb_wd_streq(out->verb_raw, "INFO")) {
        out->verb = WB_WK_INFO;
        return true;
    }
    if (wb_wd_streq(out->verb_raw, "SCREEN_ON")) {
        out->verb = WB_WK_SCREEN_ON;
        return true;
    }
    if (wb_wd_starts_with(out->verb_raw, "LAUNCH:") && vlen == 16u) {
        wb_wd_copy(out->title, sizeof out->title, out->verb_raw + 7u, 9u);
        if (!wb_wk_tid_control_ok(out->title)) return false;
        out->verb = WB_WK_LAUNCH;
        return true;
    }
    if (wb_wd_starts_with(out->verb_raw, "LAUNCH_FORCE:") && vlen == 22u) {
        wb_wd_copy(out->title, sizeof out->title, out->verb_raw + 13u, 9u);
        if (!wb_wk_tid_control_ok(out->title)) return false;
        out->verb = WB_WK_LAUNCH_FORCE;
        return true;
    }
    if (wb_wd_starts_with(out->verb_raw, "CLOSE:") && vlen == 15u) {
        wb_wd_copy(out->title, sizeof out->title, out->verb_raw + 6u, 9u);
        if (!wb_wk_tid_control_ok(out->title)) return false;
        out->verb = WB_WK_CLOSE;
        return true;
    }
    return false;
}

static inline size_t wb_wk_build_sig_input(char *dst, size_t cap, const char *tag,
                                           const char *nonce_hex, const char *verb_raw) {
    size_t pos = 0u;
    const char *parts[5] = { "WBWAKE1|", tag, "|", nonce_hex, "|" };
    for (unsigned k = 0; k < 5u; k++) {
        const char *s = parts[k];
        while (*s && pos + 1u < cap) dst[pos++] = *s++;
    }
    while (verb_raw && *verb_raw && pos + 1u < cap) dst[pos++] = *verb_raw++;
    if (cap > 0u) dst[pos] = '\0';
    return pos;
}

static inline bool wb_wk_verify_req(const uint8_t key[32], const char *nonce_hex, const wb_wk_req *req) {
    if (!key || !nonce_hex || !req || req->verb == WB_WK_NONE) return false;
    char msg[128];
    const size_t n = wb_wk_build_sig_input(msg, sizeof msg, "REQ", nonce_hex, req->verb_raw);
    uint8_t expect[32];
    wb_wk_hmac_sha256(key, 32u, msg, n, expect);
    return wb_wk_ct_eq(expect, req->mac, 32u);
}

static inline void wb_wk_make_proof(const uint8_t key[32], const char *nonce_hex,
                                    const char *verb_raw, char proof_hex[33]) {
    char msg[128];
    const size_t n = wb_wk_build_sig_input(msg, sizeof msg, "ACK", nonce_hex, verb_raw);
    uint8_t dig[32];
    wb_wk_hmac_sha256(key, 32u, msg, n, dig);
    wb_wk_hex_encode(dig, 16u, proof_hex);
}

#endif
