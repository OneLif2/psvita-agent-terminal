#ifndef WB_RUNNER_PROTO_H
#define WB_RUNNER_PROTO_H
/* Shared job/result constants and parser for the Workbench 02.24+ autonomous
 * closed-loop app test workflow (direct cooperative launch + return). */

#include "wb_ver.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define WB_RUNNER_TITLE_ID    "INAP00021"
#define WB_RUNNER_BG_TITLE_ID "INAP00022"
#define WB_RUNNER_DIR         WB_ROOT "/test-runner"
#define WB_RUNNER_JOB         WB_RUNNER_DIR "/job.txt"
#define WB_RUNNER_RESULT      WB_RUNNER_DIR "/result.txt"
#define WB_RUNNER_DIAG        WB_RUNNER_DIR "/diag.log"
#define WB_RUNNER_REVOKE      WB_RUNNER_DIR "/revoke.txt"
#define WB_PUBLIC_TEST_JOB    WB_INCOMING "/wb-test-job.txt"

typedef struct {
    char job_id[36];
    char source_run[20];
    char wb_ver[8];
    char title[12];
    unsigned duration_s;
    uint64_t issued_rtc_us;
    char pre_crash_newest[128];
    char done_file[128];
    char done_grep_file[128];
    char done_grep_pat[96];
} wb_tr_job;

static inline bool wb_tr_parse_u64(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        const uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10u) return false;
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

static inline bool wb_tr_tid_valid(const char *t) {
    if (!t || strlen(t) != 9) return false;
    for (int i = 0; i < 9; i++) {
        char c = t[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    if (!strcmp(t, WB_TITLE_ID) || !strcmp(t, WB_UPDATER_TITLE_ID) ||
        !strcmp(t, WB_RUNNER_TITLE_ID) || !strcmp(t, WB_RUNNER_BG_TITLE_ID) ||
        !strncmp(t, "NPXS", 4))
        return false;
    return true;
}

static inline bool wb_tr_parse_job(const char *buf, size_t len, wb_tr_job *j) {
    if (!buf || !j || !len || len >= 2048) return false;
    memset(j, 0, sizeof *j);
    bool magic_ok = false;
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && buf[end] != '\n' && buf[end] != '\r') end++;
        const size_t l = end - pos;
        if (l > 0) {
            char line[256];
            if (l >= sizeof line) return false;
            memcpy(line, buf + pos, l);
            line[l] = 0;
            char *eq = strchr(line, '=');
            if (!eq) return false;
            *eq = 0;
            const char *k = line;
            const char *v = eq + 1;
            const size_t vl = strlen(v);
            if (!strcmp(k, "magic")) {
                magic_ok = !strcmp(v, "WBTR1");
            } else if (!strcmp(k, "job_id") && vl > 0 && vl < sizeof j->job_id) {
                memcpy(j->job_id, v, vl + 1);
            } else if (!strcmp(k, "source_run") && vl > 0 && vl < sizeof j->source_run) {
                memcpy(j->source_run, v, vl + 1);
            } else if (!strcmp(k, "wb_ver") && vl == 5) {
                memcpy(j->wb_ver, v, vl + 1);
            } else if (!strcmp(k, "title") && vl == 9) {
                memcpy(j->title, v, vl + 1);
            } else if (!strcmp(k, "duration_s")) {
                uint64_t dv = 0;
                if (!wb_tr_parse_u64(v, &dv) || dv < 1 || dv > 600) return false;
                j->duration_s = (unsigned)dv;
            } else if (!strcmp(k, "issued_rtc_us")) {
                if (!wb_tr_parse_u64(v, &j->issued_rtc_us) || !j->issued_rtc_us) return false;
            } else if (!strcmp(k, "pre_crash_newest") && vl < sizeof j->pre_crash_newest) {
                memcpy(j->pre_crash_newest, v, vl + 1);
            } else if (!strcmp(k, "done_file") && vl < sizeof j->done_file) {
                memcpy(j->done_file, v, vl + 1);
            } else if (!strcmp(k, "done_grep_file") && vl < sizeof j->done_grep_file) {
                memcpy(j->done_grep_file, v, vl + 1);
            } else if (!strcmp(k, "done_grep_pat") && vl < sizeof j->done_grep_pat) {
                memcpy(j->done_grep_pat, v, vl + 1);
            }
        }
        pos = end + 1;
    }
    return magic_ok && j->job_id[0] && j->wb_ver[0] && wb_tr_tid_valid(j->title) &&
           j->duration_s >= 1 && j->duration_s <= 600 && j->issued_rtc_us > 0;
}

#endif
