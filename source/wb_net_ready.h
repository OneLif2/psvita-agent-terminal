#ifndef WB_NET_READY_H
#define WB_NET_READY_H

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum {
    WB_NET_READY_STATE_CONNECTED = 3,
    WB_NET_READY_POLL_US = 250000,
    WB_NET_READY_MAX_ATTEMPTS = 41u /* attempt 1 @ 0ms + 40 * 250ms = 10.0s max */
};

typedef enum {
    WB_NET_READY_IMMEDIATE = 0,
    WB_NET_READY_RECOVERED = 1,
    WB_NET_READY_MISMATCH = 2,
    WB_NET_READY_LINK_TIMEOUT = 3,
    WB_NET_READY_INIT_ERROR = 4
} wb_net_ready_kind;

typedef struct {
    wb_net_ready_kind kind;
    bool ready;
    unsigned attempts;
    unsigned delays;
    uint64_t elapsed_ms;
    int last_state;
    int last_rc;
    bool ip_match;
    bool mask_match;
    const char *init_step;
    const char *stop_reason;
} wb_net_ready_result;

typedef struct {
    void *ctx;
    int (*get_state)(void *ctx, int *state_out);
    int (*get_ip)(void *ctx, char ip_out[16]);
    int (*get_mask)(void *ctx, char mask_out[16]);
    uint64_t (*now_ms)(void *ctx);
    void (*delay_us)(void *ctx, int us);
} wb_net_ready_ops;

static inline bool wb_net_addr_matches(const char *got_ip, const char *got_mask,
                                       const char *exp_ip, const char *exp_mask,
                                       bool *ip_match_out, bool *mask_match_out) {
    const bool exp_valid = exp_ip && exp_ip[0] != '\0' && exp_mask && exp_mask[0] != '\0';
    const bool ip_ok = exp_valid && got_ip && got_ip[0] != '\0' && strcmp(got_ip, exp_ip) == 0;
    const bool mask_ok = exp_valid && got_mask && got_mask[0] != '\0' && strcmp(got_mask, exp_mask) == 0;
    if (ip_match_out) *ip_match_out = ip_ok;
    if (mask_match_out) *mask_match_out = mask_ok;
    return ip_ok && mask_ok;
}

static inline void wb_net_ready_init_fail(wb_net_ready_result *out, const char *step, int rc) {
    if (!out) return;
    *out = (wb_net_ready_result){
        .kind = WB_NET_READY_INIT_ERROR,
        .ready = false,
        .attempts = 0,
        .delays = 0,
        .elapsed_ms = 0,
        .last_state = -1,
        .last_rc = rc,
        .ip_match = false,
        .mask_match = false,
        .init_step = step ? step : "unknown",
        .stop_reason = "NET INIT FAILED"
    };
}

static inline bool wb_net_wait_ready(const wb_net_ready_ops *ops,
                                     const char *exp_ip, const char *exp_mask,
                                     wb_net_ready_result *out) {
    wb_net_ready_result r = { .last_state = -1 };
    if (!ops || !ops->get_state || !ops->get_ip || !ops->get_mask || !ops->now_ms || !ops->delay_us) {
        wb_net_ready_init_fail(&r, "ops", -1);
        if (out) *out = r;
        return false;
    }
    if (!exp_ip || exp_ip[0] == '\0' || !exp_mask || exp_mask[0] == '\0') {
        wb_net_ready_init_fail(&r, "expected-addr", -1);
        if (out) *out = r;
        return false;
    }

    const uint64_t t0 = ops->now_ms(ops->ctx);
    bool saw_mismatch = false;
    bool mismatch_ip = false, mismatch_mask = false;
    int mismatch_state = -1;

    for (unsigned attempt = 1; attempt <= WB_NET_READY_MAX_ATTEMPTS; attempt++) {
        int s = -1;
        const int state_rc = ops->get_state(ops->ctx, &s);
        const uint64_t now = ops->now_ms(ops->ctx);
        r.attempts = attempt;
        r.elapsed_ms = now >= t0 ? now - t0 : 0;

        if (state_rc < 0) {
            r.kind = WB_NET_READY_INIT_ERROR;
            r.ready = false;
            r.last_state = -1;
            r.last_rc = state_rc;
            r.init_step = "netctl-state";
            r.stop_reason = "NET INIT FAILED";
            if (out) *out = r;
            return false;
        }

        r.last_state = s;
        r.last_rc = 0;

        if (s == WB_NET_READY_STATE_CONNECTED) {
            char ip[16] = {0}, mask[16] = {0};
            const int ip_rc = ops->get_ip(ops->ctx, ip);
            const int mask_rc = ip_rc == 0 ? ops->get_mask(ops->ctx, mask) : ip_rc;
            if (ip_rc == 0 && mask_rc == 0) {
                bool ip_ok = false, mask_ok = false;
                if (wb_net_addr_matches(ip, mask, exp_ip, exp_mask, &ip_ok, &mask_ok)) {
                    r.kind = (attempt == 1u) ? WB_NET_READY_IMMEDIATE : WB_NET_READY_RECOVERED;
                    r.ready = true;
                    r.ip_match = true;
                    r.mask_match = true;
                    r.stop_reason = NULL;
                    if (out) *out = r;
                    return true;
                }
                saw_mismatch = true;
                mismatch_ip = ip_ok;
                mismatch_mask = mask_ok;
                mismatch_state = s;
            } else {
                r.last_rc = ip_rc != 0 ? ip_rc : mask_rc;
            }
        }

        if (attempt < WB_NET_READY_MAX_ATTEMPTS) {
            ops->delay_us(ops->ctx, WB_NET_READY_POLL_US);
            r.delays++;
        }
    }

    {
        const uint64_t end_ms = ops->now_ms(ops->ctx);
        r.elapsed_ms = end_ms >= t0 ? end_ms - t0 : r.elapsed_ms;
    }
    if (saw_mismatch) {
        r.kind = WB_NET_READY_MISMATCH;
        r.ready = false;
        r.last_state = mismatch_state;
        r.ip_match = mismatch_ip;
        r.mask_match = mismatch_mask;
        r.stop_reason = "LAN ADDRESS MISMATCH";
    } else {
        r.kind = WB_NET_READY_LINK_TIMEOUT;
        r.ready = false;
        r.ip_match = false;
        r.mask_match = false;
        r.stop_reason = "LAN ADDRESS NOT READY";
    }
    if (out) *out = r;
    return false;
}

static inline int wb_net_format_log(const wb_net_ready_result *r, char *buf, size_t cap) {
    if (!r || !buf || cap == 0) return -1;
    switch (r->kind) {
        case WB_NET_READY_IMMEDIATE:
            return snprintf(buf, cap, "NET READY OK mode=immediate attempts=%u elapsed_ms=%" PRIu64,
                            r->attempts, r->elapsed_ms);
        case WB_NET_READY_RECOVERED:
            return snprintf(buf, cap, "NET READY OK mode=recovered attempts=%u elapsed_ms=%" PRIu64,
                            r->attempts, r->elapsed_ms);
        case WB_NET_READY_MISMATCH:
            return snprintf(buf, cap,
                            "NET READY FAIL kind=address-mismatch attempts=%u elapsed_ms=%" PRIu64
                            " state=%d ip_match=%d mask_match=%d",
                            r->attempts, r->elapsed_ms, r->last_state,
                            r->ip_match ? 1 : 0, r->mask_match ? 1 : 0);
        case WB_NET_READY_LINK_TIMEOUT:
            return snprintf(buf, cap,
                            "NET READY FAIL kind=link-timeout attempts=%u elapsed_ms=%" PRIu64 " state=%d",
                            r->attempts, r->elapsed_ms, r->last_state);
        case WB_NET_READY_INIT_ERROR:
        default:
            return snprintf(buf, cap, "NET READY FAIL kind=init step=%s rc=0x%08X",
                            r->init_step ? r->init_step : "unknown", (unsigned)r->last_rc);
    }
}

#endif
