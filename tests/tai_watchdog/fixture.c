/* Host-only synthetic unit tests for wb_tai_config.h (*main) and wb_watchdog_core.h. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "wb_tai_config.h"
#include "wb_wake_proto.h"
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

static void test_wake_proto(void) {
    /* 1. NIST SHA-256("abc") test vector */
    wb_wk_sha_ctx sc;
    uint8_t dig[32];
    char hex[65];
    wb_wk_sha_init(&sc);
    wb_wk_sha_update(&sc, "abc", 3u);
    wb_wk_sha_final(&sc, dig);
    wb_wk_hex_encode(dig, 32u, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* 2. RFC 4231 HMAC-SHA256 Test Case 1 & Test Case 2 */
    uint8_t k1[20];
    for (unsigned i = 0; i < 20u; i++) k1[i] = 0x0bu;
    wb_wk_hmac_sha256(k1, sizeof k1, "Hi There", 8u, dig);
    wb_wk_hex_encode(dig, 32u, hex);
    assert(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);

    wb_wk_hmac_sha256((const uint8_t *)"Jefe", 4u, "what do ya want for nothing?", 28u, dig);
    wb_wk_hex_encode(dig, 32u, hex);
    assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    /* 3. Key parser: accepts 64 nonzero hex chars (+ optional newline), rejects short/all-zero/bad hex */
    const char valid_key_hex[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    uint8_t key[32];
    assert(wb_wk_parse_key_hex(valid_key_hex, strlen(valid_key_hex), key));
    assert(key[0] == 0x01u && key[31] == 0xefu);
    assert(!wb_wk_parse_key_hex("0000000000000000000000000000000000000000000000000000000000000000", 64u, key));
    assert(!wb_wk_parse_key_hex("short", 5u, key));
    assert(!wb_wk_parse_key_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", 64u, key));

    /* 4. Nonce generation uniqueness */
    char n1[33], n2[33];
    wb_wk_make_nonce(key, 1000000ULL, 1u, n1);
    wb_wk_make_nonce(key, 1000000ULL, 2u, n2);
    assert(strlen(n1) == 32u && strcmp(n1, n2) != 0);

    /* 5. Authenticated challenge-response roundtrip across allowed verbs */
    const char *verbs[] = {
        "OPEN", "OPEN_FORCE", "LAUNCH:SOTNPERF1", "LAUNCH_FORCE:VITASHELL",
        "CLOSE:VITASHELL", "CLOSE:INAP00018", "CLOSE_ALL", "PS", "INFO", "SCREEN_ON"
    };
    for (unsigned i = 0; i < sizeof verbs / sizeof verbs[0]; i++) {
        char sig_in[128];
        const size_t sl = wb_wk_build_sig_input(sig_in, sizeof sig_in, "REQ", n1, verbs[i]);
        wb_wk_hmac_sha256(key, 32u, sig_in, sl, dig);
        wb_wk_hex_encode(dig, 32u, hex);
        char line[160];
        snprintf(line, sizeof line, "AUTH %s %s\n", verbs[i], hex);
        wb_wk_req req;
        assert(wb_wk_parse_auth_line(line, strlen(line), &req));
        assert(wb_wk_verify_req(key, n1, &req));
        /* Replay with different nonce must fail */
        assert(!wb_wk_verify_req(key, n2, &req));
        /* Tampered MAC must fail */
        req.mac[0] ^= 0x01u;
        assert(!wb_wk_verify_req(key, n1, &req));
        /* Proof generation */
        char proof[33];
        wb_wk_make_proof(key, n1, req.verb_raw, proof);
        assert(strlen(proof) == 32u);
    }

    /* 6. Disallowed verbs / protected titles rejected at parse time */
    const char *bad_verbs[] = {
        "LAUNCH:NPXS10000", "CLOSE:NPXS10000", "CLOSE:INAP00019", "LAUNCH:INAP00019",
        "LAUNCH:vitashell", "EXEC:sh", "REBOOT", "LAUNCH:SHORT"
    };
    for (unsigned i = 0; i < sizeof bad_verbs / sizeof bad_verbs[0]; i++) {
        char line[160];
        snprintf(line, sizeof line, "AUTH %s %s\n", bad_verbs[i], hex);
        wb_wk_req req;
        assert(!wb_wk_parse_auth_line(line, strlen(line), &req));
    }
}

int main(void) {
    test_tai_config();
    test_watchdog_core();
    test_wake_proto();
    puts("PASS tai_watchdog: config.txt safe *main migration/enable/disable/CRLF + watchdog poll + WBWAKE1 HMAC");
    return 0;
}
