#ifndef WB_TEST_RUNNER_H
#define WB_TEST_RUNNER_H
/* Universal & cooperative closed-loop app test orchestration for Workbench 02.25+.
 * Supports BOTH unmodified PS Vita apps (via fail-safe *ALL wb_watchdog.suprx)
 * and cooperative apps (via tools/wb_agent_sdk.h), launching directly via
 * WB_HANDOFF_APP_URI without auxiliary LiveArea bubbles or binary patching. */

#include "wb_runner_proto.h"
#include "wb_tai_watchdog_vita.h"

static int wb_runner_write_blob(const char *path, const uint8_t *data, size_t len) {
    const int fd = sceIoOpen(path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) return WB_E_IO;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        const int w = sceIoWrite(fd, data + off, (SceSize)(len - off));
        if (w <= 0) { ok = false; break; }
        off += (size_t)w;
    }
    if (ok && sceIoSyncByFd(fd, 0) < 0) ok = false;
    if (sceIoClose(fd) < 0) ok = false;
    return ok ? WB_OK : WB_E_IO;
}

static void wb_tr_scan_newest_crash(char out[128]) {
    out[0] = 0;
    const int dfd = sceIoDopen("ux0:data");
    if (dfd < 0) return;
    SceRtcTick best = {0};
    for (;;) {
        SceIoDirent ent;
        memset(&ent, 0, sizeof ent);
        if (sceIoDread(dfd, &ent) <= 0) break;
        const size_t nl = strlen(ent.d_name);
        if (nl < 18 || nl >= 127) continue;
        if (strncmp(ent.d_name, "psp2core-", 9) != 0) continue;
        if (strcmp(ent.d_name + nl - 8, ".psp2dmp") != 0) continue;
        SceRtcTick mt = {0};
        (void)sceRtcGetTick(&ent.d_stat.st_mtime, &mt);
        if (!out[0] || mt.tick > best.tick ||
            (mt.tick == best.tick && strcmp(ent.d_name, out) > 0)) {
            best = mt;
            memcpy(out, ent.d_name, nl + 1);
        }
    }
    (void)sceIoDclose(dfd);
}

static bool wb_tr_watch_path_ok(const char *canon, char native_out[128]) {
    native_out[0] = 0;
    if (!canon || !canon[0]) return true;
    if (strlen(canon) >= 124) return false;
    if (strncmp(canon, "ux0:/", 5) != 0) return false;
    if (!strncmp(canon, "ux0:/data/INAP00018", 19) || !strncmp(canon, "ux0:data/INAP00018", 18))
        return false;
    for (const char *p = canon; *p; p++) {
        if ((unsigned char)*p < 32 || (unsigned char)*p >= 127 || *p == '\r' || *p == '\n' || *p == '=')
            return false;
    }
    wb_lx_native(canon, native_out);
    return true;
}

static bool wb_tr_file_contains(const char *path, const char *needle) {
    if (!path || !path[0] || !needle || !needle[0]) return false;
    const int fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0) return false;
    enum { TAIL_CAP = 32768 };
    char *buf = (char *)malloc(TAIL_CAP + 1u);
    if (!buf) {
        (void)sceIoClose(fd);
        return false;
    }
    const SceOff sz = sceIoLseek(fd, 0, SCE_SEEK_END);
    if (sz > (SceOff)TAIL_CAP) (void)sceIoLseek(fd, sz - (SceOff)TAIL_CAP, SCE_SEEK_SET);
    else (void)sceIoLseek(fd, 0, SCE_SEEK_SET);
    size_t total = 0;
    while (total < TAIL_CAP) {
        const int r = sceIoRead(fd, buf + total, (SceSize)(TAIL_CAP - total));
        if (r <= 0) break;
        total += (size_t)r;
    }
    (void)sceIoClose(fd);
    for (size_t i = 0; i < total; i++) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    buf[total] = '\0';
    const bool found = strstr(buf, needle) != NULL;
    free(buf);
    return found;
}

static void wb_tr_finalize_pending_job(void) {
    char jraw[2048];
    size_t jn = 0;
    if (wb_vita_read_small(WB_RUNNER_JOB, jraw, sizeof jraw - 1u, &jn) != WB_OK || jn == 0)
        return;
    jraw[jn] = '\0';
    wb_tr_job j;
    if (!wb_tr_parse_job(jraw, jn, &j)) {
        (void)sceIoRemove(WB_RUNNER_JOB);
        (void)sceIoRemove(WB_PUBLIC_TEST_JOB);
        return;
    }
    if (j.source_run[0] && strcmp(j.source_run, a.run_hex) == 0)
        return;

    SceRtcTick now_tick = {0};
    (void)sceRtcGetCurrentTick(&now_tick);
    const uint64_t elapsed_s = (now_tick.tick > j.issued_rtc_us)
        ? (now_tick.tick - j.issued_rtc_us) / UINT64_C(1000000)
        : 0u;

    char wd_trace[1024];
    size_t wd_n = 0;
    if (wb_vita_read_small(WB_WD_PUBLIC_LOG, wd_trace, sizeof wd_trace - 1u, &wd_n) != WB_OK)
        wd_n = 0;
    wd_trace[wd_n] = '\0';
    const bool wd_timed_out = strstr(wd_trace, "reason=watchdog-timeout") != NULL;

    char post_crash[128];
    wb_tr_scan_newest_crash(post_crash);
    const bool crashed = post_crash[0] != '\0' && strcmp(post_crash, j.pre_crash_newest) != 0;

    bool done_file_ok = true;
    if (j.done_file[0]) {
        SceIoStat st;
        memset(&st, 0, sizeof st);
        done_file_ok = sceIoGetstat(j.done_file, &st) >= 0;
    }
    bool done_grep_ok = true;
    if (j.done_grep_file[0] && j.done_grep_pat[0]) {
        done_grep_ok = wb_tr_file_contains(j.done_grep_file, j.done_grep_pat);
    }

    const char *verdict = "pass";
    const char *reason = wd_timed_out ? "watchdog-timeout" : "returned";
    if (crashed) {
        verdict = "crash";
        reason = "new-psp2dmp";
    } else if (!done_file_ok) {
        verdict = "incomplete";
        reason = "done-file-missing";
    } else if (!done_grep_ok) {
        verdict = "incomplete";
        reason = "done-grep-missing";
    } else if (j.done_file[0]) {
        reason = "done-file";
    } else if (j.done_grep_file[0]) {
        reason = "done-grep";
    }

    SceUID pid = -1;
    const int pid_rc = sceAppMgrGetIdByName(&pid, j.title);
    const bool still_running = (pid_rc >= 0 && pid > 0);

    char rbody[1024];
    const int rlen = snprintf(rbody, sizeof rbody,
                              "job_id=%s\n"
                              "title=%s\n"
                              "source_run=%s\n"
                              "return_run=%.16s\n"
                              "verdict=%s\n"
                              "reason=%s\n"
                              "elapsed_s=%llu\n"
                              "duration_s=%u\n"
                              "target_running=%d\n"
                              "crash_dump=%s\n",
                              j.job_id, j.title,
                              j.source_run[0] ? j.source_run : "-",
                              a.run_hex, verdict, reason,
                              (unsigned long long)elapsed_s, j.duration_s,
                              still_running ? 1 : 0,
                              crashed ? post_crash : "-");
    if (rlen > 0 && (size_t)rlen < sizeof rbody)
        (void)wb_runner_write_blob(WB_RUNNER_RESULT, (const uint8_t *)rbody, (size_t)rlen);

    char dbody[1600];
    const int dlen = snprintf(dbody, sizeof dbody,
                              "mode=%s job=%s title=%s source_run=%s return_run=%.16s "
                              "elapsed_s=%llu verdict=%s reason=%s crash=%s\n%s",
                              wd_n > 0 ? "universal-watchdog" : "direct",
                              j.job_id, j.title,
                              j.source_run[0] ? j.source_run : "-",
                              a.run_hex, (unsigned long long)elapsed_s,
                              verdict, reason, crashed ? post_crash : "-",
                              wd_trace);
    if (dlen > 0 && (size_t)dlen < sizeof dbody)
        (void)wb_runner_write_blob(WB_RUNNER_DIAG, (const uint8_t *)dbody, (size_t)dlen);

    (void)sceIoRemove(WB_RUNNER_JOB);
    (void)sceIoRemove(WB_PUBLIC_TEST_JOB);
    (void)sceIoRemove(WB_WD_PUBLIC_LOG);
    (void)sceIoRemove(WB_WD_PUBLIC_STOP);
}

static int wb_ag_test_run(const wb_cmd *cmd, wb_out *out, int *status) {
    if (!g_ssh.authenticated || !g_ssh.mode.accepted || g_ssh.mode.mode != MODE_B_KEY ||
        !g_ssh.session || !g_ssh.channel || !g_ssh.shell || !g_ssh.shell_pty || g_ssh.sftp_ro) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run paired interactive PTY required\n");
    }
    if (cmd->argc != 5) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run internal-args\n");
    }
    const char *tid = cmd->argv[0];
    if (!wb_ag_tid_mutable(tid)) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run invalid-or-protected-title\n");
    }
    char sfo[96];
    snprintf(sfo, sizeof sfo, "ux0:/app/%.9s/sce_sys/param.sfo", tid);
    SceIoStat st;
    memset(&st, 0, sizeof st);
    if (sceIoGetstat(sfo, &st) < 0) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run title-not-installed\n");
    }
    uint64_t dur = 0;
    if (!wb_tr_parse_u64(cmd->argv[1], &dur) || dur < 1 || dur > 600) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run bad-duration (1..600)\n");
    }
    char nat_done[128], nat_grep[128];
    if (!wb_tr_watch_path_ok(cmd->argv[2], nat_done) || !wb_tr_watch_path_ok(cmd->argv[3], nat_grep)) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run watch-path-denied\n");
    }
    const char *gpat = cmd->argv[4];
    if ((nat_grep[0] && !gpat[0]) || (!nat_grep[0] && gpat[0]) || strlen(gpat) >= 96) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run invalid-done-grep\n");
    }
    for (const char *p = gpat; *p; p++) {
        if ((unsigned char)*p < 32 || (unsigned char)*p >= 127) {
            *status = 1;
            return wb_out_puts(out, "ERR app-test-run invalid-done-grep\n");
        }
    }

    bool wd_cfg_ch = false, wd_sup_up = false;
    const char *wd_step = "ok";
    const int wd_rc = wb_tai_watchdog_ensure(&wd_cfg_ch, &wd_sup_up, &wd_step);
    const char *wd_mode = (wd_rc != WB_OK)
        ? "cooperative-only"
        : (wd_cfg_ch ? "watchdog-installed-reload-needed" : "watchdog-ready");

    uint8_t rnd[8] = {0};
    if (sceKernelGetRandomNumber(rnd, sizeof rnd) < 0) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run rng-failed\n");
    }
    char job_hash[65] = {0};
    wb_sha_hex(rnd, sizeof rnd, job_hash);
    char job_id[17];
    memcpy(job_id, job_hash, 16);
    job_id[16] = '\0';

    SceRtcTick tick = {0};
    if (sceRtcGetCurrentTick(&tick) < 0 || !tick.tick) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run clock-failed\n");
    }

    char pre_crash[128];
    wb_tr_scan_newest_crash(pre_crash);

    (void)wb_vita_mkdir_p(WB_RUNNER_DIR);
    (void)wb_vita_mkdir_p(WB_INCOMING);
    (void)sceIoRemove(WB_RUNNER_DIAG);
    (void)sceIoRemove(WB_RUNNER_RESULT);
    (void)sceIoRemove(WB_RUNNER_REVOKE);
    (void)sceIoRemove(WB_WD_PUBLIC_LOG);
    (void)sceIoRemove(WB_WD_PUBLIC_STOP);

    char jbody[1024];
    const int jlen = snprintf(jbody, sizeof jbody,
                              "magic=WBTR1\n"
                              "job_id=%s\n"
                              "source_run=%.16s\n"
                              "wb_ver=%s\n"
                              "title=%s\n"
                              "duration_s=%u\n"
                              "issued_rtc_us=%llu\n"
                              "pre_crash_newest=%s\n"
                              "done_file=%s\n"
                              "done_grep_file=%s\n"
                              "done_grep_pat=%s\n",
                              job_id, a.run_hex, WB_VERSION, tid, (unsigned)dur,
                              (unsigned long long)tick.tick,
                              pre_crash[0] ? pre_crash : "-",
                              nat_done, nat_grep, gpat);
    if (jlen <= 0 || (size_t)jlen >= sizeof jbody ||
        wb_runner_write_blob(WB_RUNNER_JOB, (const uint8_t *)jbody, (size_t)jlen) != WB_OK) {
        *status = 1;
        return wb_out_puts(out, "ERR app-test-run job-write-failed\n");
    }

    /* Public test job manifest read by both wb_watchdog.suprx (unmodified apps)
     * and tools/wb_agent_sdk.h (cooperative apps). Contains zero secrets. */
    char pbody[768];
    const int plen = snprintf(pbody, sizeof pbody,
                              "magic=WBTR1\n"
                              "job_id=%s\n"
                              "title=%s\n"
                              "duration_s=%u\n"
                              "issued_rtc_us=%llu\n"
                              "done_file=%s\n"
                              "done_grep_file=%s\n"
                              "done_grep_pat=%s\n",
                              job_id, tid, (unsigned)dur,
                              (unsigned long long)tick.tick,
                              nat_done, nat_grep, gpat);
    if (plen > 0 && (size_t)plen < sizeof pbody)
        (void)wb_runner_write_blob(WB_PUBLIC_TEST_JOB, (const uint8_t *)pbody, (size_t)plen);

    char intent[96];
    const int ilen = snprintf(intent, sizeof intent, "build=%s\nissued=%llu\n",
                              WB_VERSION, (unsigned long long)tick.tick);
    if (ilen > 0 && (size_t)ilen < sizeof intent)
        (void)wb_runner_write_blob(WB_ROOT "/return-intent.txt", (const uint8_t *)intent, (size_t)ilen);

    char uri[48];
    snprintf(uri, sizeof uri, "psgm:play?titleid=%.9s", tid);
    a.guard_grace = now_ms() + 15000;
    const int lrc = sceAppMgrLaunchAppByUri(WB_HANDOFF_APP_URI, uri);
    wb_handoff_note("core->test-run direct launch", lrc);
    if (lrc < 0) {
        (void)sceIoRemove(WB_RUNNER_JOB);
        (void)sceIoRemove(WB_PUBLIC_TEST_JOB);
        *status = 1;
        return wb_out_printf(out, "ERR app-test-run launch rc=0x%08X\n", (unsigned)lrc);
    }

    a.updater_accepted = true;
    return wb_out_printf(out, "OK app-test-run job=%s title=%s duration_s=%u runner=%s source_run=%.16s; ssh will drop\n",
                         job_id, tid, (unsigned)dur, wd_mode, a.run_hex);
}

static int wb_ag_test_status(bool include_diag, wb_out *out, int *status) {
    (void)status;
    wb_tr_finalize_pending_job();
    uint8_t rbuf[2048];
    size_t rn = 0;
    if (wb_vita_read_small(WB_RUNNER_RESULT, rbuf, sizeof rbuf - 1, &rn) != WB_OK || rn == 0) {
        return wb_out_printf(out, "OK app-test-status state=none current_run=%.16s\n", a.run_hex);
    }
    rbuf[rn] = 0;
    if (wb_out_printf(out, "OK app-test-status current_run=%.16s\n", a.run_hex) < 0) return WB_E_IO;
    if (wb_lx_emit_sanitized(out, rbuf, rn) != WB_OK) return WB_E_IO;
    if (include_diag) {
        uint8_t dbuf[4096];
        size_t dn = 0;
        if (wb_vita_read_small(WB_RUNNER_DIAG, dbuf, sizeof dbuf - 1, &dn) == WB_OK && dn > 0) {
            if (wb_out_puts(out, "--- runner-diag ---\n") < 0) return WB_E_IO;
            if (wb_lx_emit_sanitized(out, dbuf, dn) != WB_OK) return WB_E_IO;
        }
    }
    return wb_out_puts(out, "END app-test-status\n");
}

static int wb_ag_close(const char *tid, wb_out *out, int *status) {
    if (!wb_ag_tid_mutable(tid)) {
        *status = 1;
        return wb_out_puts(out, "ERR app-close invalid-or-protected-title\n");
    }
    SceUID pid = -1;
    const int grc = sceAppMgrGetIdByName(&pid, tid);
    if (grc < 0 || pid <= 0) {
        return wb_out_printf(out, "OK app-close title=%s state=not-running\n", tid);
    }
    const int drc = sceAppMgrDestroyAppByName(tid);
    if (drc < 0) {
        *status = 1;
        return wb_out_printf(out, "ERR app-close title=%s pid=%d rc=0x%08X\n", tid, (int)pid, (unsigned)drc);
    }
    return wb_out_printf(out, "OK app-close title=%s pid=%d state=destroyed\n", tid, (int)pid);
}

#endif
