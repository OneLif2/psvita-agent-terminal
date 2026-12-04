/* Host-only synthetic unit tests for wb_tai_config.h (*main) and wb_watchdog_core.h. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "wb_tai_config.h"
#include "wb_watchdog_core.h"

static void test_tai_config(void) {
    char out[WB_TAI_CONFIG_MAX];
    char out2[WB_TAI_CONFIG_MAX];
    size_t n = 0, n2 = 0;
    bool ch = false;

    /* 1. Existing *main section (LF): inserted cleanly under *main, round-trips back on disable */
    const char cfg_with_main[] =
        "# taiHEN config\n"
        "*KERNEL\n"
        "ur0:tai/nonpdrm.skprx\n"
        "*main\n"
        "ur0:tai/henkaku.suprx\n"
        "*NPXS10015\n"
        "ur0:tai/henkaku.suprx\n";
    assert(wb_tai_cfg_enable(cfg_with_main, strlen(cfg_with_main), out, sizeof out, &n, &ch));
    assert(ch && strstr(out, "*main\nur0:tai/wb_watchdog.suprx\nur0:tai/henkaku.suprx\n") != NULL);
    assert(strstr(out, "*KERNEL\nur0:tai/nonpdrm.skprx\n") != NULL);

    /* Idempotent second enable */
    assert(wb_tai_cfg_enable(out, n, out2, sizeof out2, &n2, &ch));
    assert(!ch && n2 == n && memcmp(out, out2, n) == 0);

    /* Disable restores exact original bytes */
    assert(wb_tai_cfg_disable(out2, n2, out, sizeof out, &n, &ch));
    assert(ch && n == strlen(cfg_with_main) && memcmp(out, cfg_with_main, n) == 0);

    /* 2. Legacy *ALL entry migrates cleanly into *main and removes *ALL duplicate */
    const char cfg_legacy_all[] =
        "*main\n"
        "ur0:tai/henkaku.suprx\n"
        "*ALL\n"
        "ur0:tai/wb_watchdog.suprx\n";
    assert(wb_tai_cfg_enable(cfg_legacy_all, strlen(cfg_legacy_all), out, sizeof out, &n, &ch));
    assert(ch && strstr(out, "*main\nur0:tai/wb_watchdog.suprx\nur0:tai/henkaku.suprx\n") != NULL);
    assert(strstr(out, "*ALL\nur0:tai/wb_watchdog.suprx") == NULL);

    /* 3. Missing *main section + CRLF preservation */
    const char cfg_no_main_crlf[] =
        "# header\r\n"
        "*KERNEL\r\n"
        "ur0:tai/storagemgr.skprx\r\n";
    assert(wb_tai_cfg_enable(cfg_no_main_crlf, strlen(cfg_no_main_crlf), out, sizeof out, &n, &ch));
    assert(ch && strstr(out, "*main\r\nur0:tai/wb_watchdog.suprx\r\n") != NULL);
    bool crlf = false, has_main = false, en = false;
    assert(wb_tai_cfg_validate(out, n, &crlf, &has_main, &en) && crlf && has_main && en);

    /* 4. Fail-closed on empty, NUL-embedded, or sectionless input */
    assert(!wb_tai_cfg_enable("", 0, out, sizeof out, &n, &ch));
    assert(!wb_tai_cfg_enable("just comments\n# nothing\n", 24, out, sizeof out, &n, &ch));
    const char bad_nul[] = "*main\0evil\n";
    assert(!wb_tai_cfg_enable(bad_nul, sizeof bad_nul - 1u, out, sizeof out, &n, &ch));
}

static void test_watchdog_core(void) {
    const char raw_job[] =
        "magic=WBTR1\n"
        "job_id=0123456789abcdef\n"
        "title=SOTNPERF1\n"
        "duration_s=15\n"
        "issued_rtc_us=100000000\n"
        "done_file=ux0:/VITA-POC/done.txt\n"
        "done_grep_file=ux0:/VITA-POC/app.log\n"
        "done_grep_pat=BENCH_COMPLETE\n";
    wb_wd_job j;
    assert(wb_wd_parse_job(raw_job, strlen(raw_job), &j));
    assert(strcmp(j.job_id, "0123456789abcdef") == 0);
    assert(strcmp(j.title, "SOTNPERF1") == 0);
    assert(j.duration_s == 15u);

    const uint64_t attach_us = 102000000ULL;
    assert(wb_wd_evaluate_poll(&j, attach_us, attach_us + 14000000ULL, false, false, false) == WB_WD_KEEP_RUNNING);
    assert(wb_wd_evaluate_poll(&j, attach_us, attach_us + 15000000ULL, false, false, false) == WB_WD_TRIG_TIMEOUT);
    assert(wb_wd_evaluate_poll(&j, attach_us, attach_us + 2000000ULL, false, true, false) == WB_WD_TRIG_DONE_FILE);
    assert(wb_wd_evaluate_poll(&j, attach_us, attach_us + 2000000ULL, false, false, true) == WB_WD_TRIG_DONE_GREP);
    assert(wb_wd_evaluate_poll(&j, attach_us, attach_us + 1000000ULL, true, false, false) == WB_WD_TRIG_STOP);

    /* Monotonic elapsed evaluation (independent of RTC epoch) */
    const uint64_t mono_start = 5000000ULL;
    assert(wb_wd_evaluate_elapsed(&j, mono_start, mono_start + 14999999ULL, false, false, false) == WB_WD_KEEP_RUNNING);
    assert(wb_wd_evaluate_elapsed(&j, mono_start, mono_start + 15000000ULL, false, false, false) == WB_WD_TRIG_TIMEOUT);
    assert(wb_wd_evaluate_elapsed(&j, mono_start, mono_start + 1000000ULL, false, true, false) == WB_WD_TRIG_DONE_FILE);
    assert(wb_wd_evaluate_elapsed(&j, mono_start, mono_start + 1000000ULL, false, false, true) == WB_WD_TRIG_DONE_GREP);
    assert(wb_wd_evaluate_elapsed(&j, mono_start, mono_start + 1000000ULL, true, false, false) == WB_WD_TRIG_STOP);

    /* Protected title inside job file is rejected by parser */
    const char evil_job[] =
        "magic=WBTR1\njob_id=deadbeef00112233\ntitle=INAP00018\nduration_s=5\nissued_rtc_us=100\n";
    wb_wd_job bad;
    assert(!wb_wd_parse_job(evil_job, strlen(evil_job), &bad));
}

int main(void) {
    test_tai_config();
    test_watchdog_core();
    puts("PASS tai_watchdog: config.txt safe *main migration/enable/disable/CRLF + watchdog poll");
    return 0;
}
