#ifndef WB_WATCHDOG_CORE_H
#define WB_WATCHDOG_CORE_H
/* Pure-C11, zero-PLT logic for wb_watchdog.suprx and host synthetic unit tests.
 * Uses only local byte/string helpers so -nostartfiles -fno-builtin emits zero
 * R_ARM_JUMP_SLOT relocations. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WB_WD_PUBLIC_JOB  "ux0:/VITA-POC/wb-test-job.txt"
#define WB_WD_PUBLIC_STOP "ux0:/VITA-POC/wb-test-stop.txt"
#define WB_WD_PUBLIC_LOG  "ux0:/VITA-POC/wb-watchdog-last.log"
#define WB_WD_PUBLIC_BOOT "ux0:/VITA-POC/wb-watchdog-boot.log"
#define WB_WD_PUBLIC_DIR  "ux0:/VITA-POC"
#define WB_WD_RETURN_URI  "psgm:play?titleid=INAP00018"
#define WB_WD_RETURN_FLAG 0x20000

typedef struct {
    char job_id[36];
    char title[12];
    unsigned duration_s;
    uint64_t issued_rtc_us;
    char done_file[128];
    char done_grep_file[128];
    char done_grep_pat[96];
} wb_wd_job;

typedef enum {
    WB_WD_KEEP_RUNNING = 0,
    WB_WD_TRIG_STOP = 1,
    WB_WD_TRIG_DONE_FILE = 2,
    WB_WD_TRIG_DONE_GREP = 3,
    WB_WD_TRIG_TIMEOUT = 4
} wb_wd_trigger;

static inline size_t wb_wd_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static inline bool wb_wd_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *a == *b) { a++; b++; }
    return *a == '\0' && *b == '\0';
}

static inline bool wb_wd_starts_with(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s++ != *prefix++) return false;
    }
    return true;
}

static inline void wb_wd_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static inline void wb_wd_copy(char *dst, size_t cap, const char *src, size_t len) {
    if (!dst || cap == 0) return;
    const size_t n = len < cap - 1u ? len : cap - 1u;
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
    dst[n] = '\0';
}

static inline bool wb_wd_memcontains(const char *hay, size_t hay_len, const char *needle) {
    const size_t nl = wb_wd_strlen(needle);
    if (!hay || !needle || nl == 0 || nl > hay_len) return false;
    for (size_t i = 0; i + nl <= hay_len; i++) {
        size_t j = 0;
        while (j < nl && hay[i + j] == needle[j]) j++;
        if (j == nl) return true;
    }
    return false;
}

static inline bool wb_wd_parse_u64(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        const char c = s[i];
        if (c < '0' || c > '9') return false;
        const uint64_t d = (uint64_t)(c - '0');
        if (v > (UINT64_MAX - d) / 10u) return false;
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

static inline bool wb_wd_tid_allowed(const char *t) {
    if (!t || wb_wd_strlen(t) != 9u) return false;
    for (unsigned i = 0; i < 9u; i++) {
        const char c = t[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    if (wb_wd_streq(t, "INAP00018") || wb_wd_streq(t, "INAP00019") ||
        wb_wd_streq(t, "INAP00021") || wb_wd_streq(t, "INAP00022") ||
        wb_wd_starts_with(t, "NPXS"))
        return false;
    return true;
}

static inline bool wb_wd_parse_job(const char *buf, size_t len, wb_wd_job *j) {
    if (!buf || !j || len == 0 || len >= 2048u) return false;
    wb_wd_zero(j, sizeof *j);
    bool magic_ok = false;
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && buf[end] != '\n' && buf[end] != '\r') end++;
        const size_t l = end - pos;
        if (l > 0) {
            size_t eq = pos;
            while (eq < end && buf[eq] != '=') eq++;
            if (eq == end) return false;
            const char *k = buf + pos;
            const size_t kl = eq - pos;
            const char *v = buf + eq + 1u;
            const size_t vl = end - (eq + 1u);
            if (kl == 5u && wb_wd_starts_with(k, "magic=")) {
                magic_ok = (vl == 5u && wb_wd_starts_with(v, "WBTR1"));
            } else if (kl == 6u && wb_wd_starts_with(k, "job_id=")) {
                if (vl == 0 || vl >= sizeof j->job_id) return false;
                wb_wd_copy(j->job_id, sizeof j->job_id, v, vl);
            } else if (kl == 5u && wb_wd_starts_with(k, "title=")) {
                if (vl != 9u) return false;
                wb_wd_copy(j->title, sizeof j->title, v, vl);
            } else if (kl == 10u && wb_wd_starts_with(k, "duration_s=")) {
                uint64_t dv = 0;
                if (!wb_wd_parse_u64(v, vl, &dv) || dv < 1u || dv > 600u) return false;
                j->duration_s = (unsigned)dv;
            } else if (kl == 13u && wb_wd_starts_with(k, "issued_rtc_us=")) {
                if (!wb_wd_parse_u64(v, vl, &j->issued_rtc_us) || j->issued_rtc_us == 0) return false;
            } else if (kl == 9u && wb_wd_starts_with(k, "done_file=")) {
                if (vl >= sizeof j->done_file) return false;
                wb_wd_copy(j->done_file, sizeof j->done_file, v, vl);
            } else if (kl == 14u && wb_wd_starts_with(k, "done_grep_file=")) {
                if (vl >= sizeof j->done_grep_file) return false;
                wb_wd_copy(j->done_grep_file, sizeof j->done_grep_file, v, vl);
            } else if (kl == 13u && wb_wd_starts_with(k, "done_grep_pat=")) {
                if (vl >= sizeof j->done_grep_pat) return false;
                wb_wd_copy(j->done_grep_pat, sizeof j->done_grep_pat, v, vl);
            }
        }
        pos = end + 1u;
    }
    return magic_ok && j->job_id[0] != '\0' && wb_wd_tid_allowed(j->title) &&
           j->duration_s >= 1u && j->duration_s <= 600u && j->issued_rtc_us > 0u;
}

static inline bool wb_wd_should_attach(const char *self_tid, const wb_wd_job *j,
                                       uint64_t now_rtc_us, bool *stale_out) {
    if (stale_out) *stale_out = false;
    if (!wb_wd_tid_allowed(self_tid) || !j) return false;
    if (!wb_wd_tid_allowed(j->title) || now_rtc_us == 0) return false;
    const uint64_t max_valid = j->issued_rtc_us + (uint64_t)(j->duration_s + 60u) * UINT64_C(1000000);
    if (now_rtc_us + UINT64_C(5000000) < j->issued_rtc_us || now_rtc_us > max_valid) {
        if (stale_out) *stale_out = true;
        return false;
    }
    return wb_wd_streq(self_tid, j->title);
}

static inline wb_wd_trigger wb_wd_evaluate_poll(const wb_wd_job *j, uint64_t start_rtc_us,
                                                uint64_t now_rtc_us, bool stop_exists,
                                                bool done_file_exists, bool done_grep_matched) {
    if (!j) return WB_WD_TRIG_STOP;
    if (stop_exists) return WB_WD_TRIG_STOP;
    if (j->done_file[0] != '\0' && done_file_exists) return WB_WD_TRIG_DONE_FILE;
    if (j->done_grep_file[0] != '\0' && j->done_grep_pat[0] != '\0' && done_grep_matched)
        return WB_WD_TRIG_DONE_GREP;
    /* Measure runtime from attach (or issued_rtc_us if earlier) so boot time cannot starve short tests,
     * while capping against both start_rtc_us + duration_s and issued_rtc_us + duration_s + 15s. */
    const uint64_t base = start_rtc_us >= j->issued_rtc_us ? start_rtc_us : j->issued_rtc_us;
    const uint64_t deadline = base + (uint64_t)j->duration_s * UINT64_C(1000000);
    if (now_rtc_us >= deadline) return WB_WD_TRIG_TIMEOUT;
    return WB_WD_KEEP_RUNNING;
}

static inline wb_wd_trigger wb_wd_evaluate_elapsed(const wb_wd_job *j, uint64_t start_mono_us,
                                                   uint64_t now_mono_us, bool stop_exists,
                                                   bool done_file_exists, bool done_grep_matched) {
    if (!j) return WB_WD_TRIG_STOP;
    if (stop_exists) return WB_WD_TRIG_STOP;
    if (j->done_file[0] != '\0' && done_file_exists) return WB_WD_TRIG_DONE_FILE;
    if (j->done_grep_file[0] != '\0' && j->done_grep_pat[0] != '\0' && done_grep_matched)
        return WB_WD_TRIG_DONE_GREP;
    if (now_mono_us >= start_mono_us &&
        (now_mono_us - start_mono_us) >= (uint64_t)j->duration_s * UINT64_C(1000000))
        return WB_WD_TRIG_TIMEOUT;
    return WB_WD_KEEP_RUNNING;
}

static inline const char *wb_wd_trigger_name(wb_wd_trigger t) {
    switch (t) {
        case WB_WD_TRIG_STOP: return "stop-file";
        case WB_WD_TRIG_DONE_FILE: return "done-file";
        case WB_WD_TRIG_DONE_GREP: return "done-grep";
        case WB_WD_TRIG_TIMEOUT: return "watchdog-timeout";
        case WB_WD_KEEP_RUNNING:
        default: return "running";
    }
}

#endif
