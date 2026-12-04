/* wb_watchdog.suprx: zero-hook *main (SceShell) daemon + authenticated remote
 * control plane (02.29+).
 *
 * Two quiet 16 KiB background threads inside SceShell (no taiHEN function
 * hooks, no game injection, zero SceRtcUser dependency; weak SceAppMgrUser /
 * SceNet / SceNetCtl / ScePower imports):
 *   1. WbShellWd: monitors ux0:/VITA-POC/wb-test-job.txt for local zero-popup
 *      closed-loop app testing (works even with Wi-Fi off).
 *   2. WbShellWake: authenticated WBWAKE1 TCP listener on port 2224 (fail-closed
 *      unless ux0:data/INAP00018/wake.key is enrolled over paired SSH). Supports
 *      mutual-HMAC OPEN / OPEN_FORCE / LAUNCH:<TID> / LAUNCH_FORCE:<TID> /
 *      CLOSE:<TID> / CLOSE_ALL / PS / INFO / SCREEN_ON even when INAP00018 is
 *      closed.
 *
 * Built with -nostartfiles -fno-builtin -fno-tree-loop-distribute-patterns so
 * zero libc PLT relocations are emitted. */

#include <psp2/appmgr.h>
#include <psp2/io/dirent.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/power.h>
#include <psp2/sysmodule.h>

#include "wb_wake_proto.h"

static wb_wd_job g_job;
static char g_job_raw[2048];
static char g_grep_buf[8192];
static volatile int g_stop_flag;
static volatile int g_job_active;
static SceUID g_thid = -1;
static SceUID g_wake_thid = -1;
static uint32_t g_conn_seq;

static char *wd_u32_dec(char *end, unsigned v) {
    *end = '\0';
    char *p = end;
    do {
        *--p = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v);
    return p;
}

static char *wd_u64_dec(char *end, uint64_t v) {
    *end = '\0';
    char *p = end;
    do {
        *--p = (char)('0' + (unsigned)(v % UINT64_C(10)));
        v /= UINT64_C(10);
    } while (v);
    return p;
}

static void wd_hex32(char out[9], uint32_t v) {
    static const char hx[] = "0123456789ABCDEF";
    for (int i = 7; i >= 0; i--) {
        out[i] = hx[v & 0xFu];
        v >>= 4;
    }
    out[8] = '\0';
}

static void wd_buf_append(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!dst || !pos || !s || *pos + 1u >= cap) return;
    while (*s && *pos + 1u < cap) {
        dst[(*pos)++] = *s++;
    }
    dst[*pos] = '\0';
}

static void wd_write_file(const char *path, const char *line, bool trunc) {
    const int flags = SCE_O_WRONLY | SCE_O_CREAT | (trunc ? SCE_O_TRUNC : SCE_O_APPEND);
    const int fd = sceIoOpen(path, flags, 0666);
    if (fd < 0) return;
    (void)sceIoWrite(fd, line, (SceSize)wb_wd_strlen(line));
    (void)sceIoSyncByFd(fd, 0);
    (void)sceIoClose(fd);
}

static void wd_log_write(const char *line, bool trunc) {
    wd_write_file(WB_WD_PUBLIC_LOG, line, trunc);
}

static bool wd_file_exists(const char *path) {
    if (!path || !path[0]) return false;
    SceIoStat st;
    wb_wd_zero(&st, sizeof st);
    return sceIoGetstat(path, &st) >= 0;
}

static bool wd_grep_matches(const char *path, const char *pat) {
    if (!path || !path[0] || !pat || !pat[0]) return false;
    const int fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0) return false;
    const SceOff sz = sceIoLseek(fd, 0, SCE_SEEK_END);
    if (sz > (SceOff)sizeof g_grep_buf)
        (void)sceIoLseek(fd, sz - (SceOff)sizeof g_grep_buf, SCE_SEEK_SET);
    else
        (void)sceIoLseek(fd, 0, SCE_SEEK_SET);
    size_t total = 0;
    while (total < sizeof g_grep_buf) {
        const int r = sceIoRead(fd, g_grep_buf + total, (SceSize)(sizeof g_grep_buf - total));
        if (r <= 0) break;
        total += (size_t)r;
    }
    (void)sceIoClose(fd);
    return wb_wd_memcontains(g_grep_buf, total, pat);
}

static bool wd_title_running(const char *tid, SceUID *pid_out) {
    SceUID pid = -1;
    const int rc = sceAppMgrGetIdByName(&pid, tid);
    if (pid_out) *pid_out = pid;
    return rc >= 0 && pid > 0;
}

static int wd_launch_title(const char *tid) {
    char uri[48];
    size_t pos = 0;
    uri[0] = '\0';
    wd_buf_append(uri, sizeof uri, &pos, "psgm:play?titleid=");
    wd_buf_append(uri, sizeof uri, &pos, tid);
    int urc = sceAppMgrLaunchAppByUri(WB_WD_RETURN_FLAG, uri);
    if (urc < 0 && !g_stop_flag) {
        sceKernelDelayThread(750 * 1000);
        if (!wd_title_running(tid, NULL))
            urc = sceAppMgrLaunchAppByUri(WB_WD_RETURN_FLAG, uri);
    }
    return urc;
}

static int wd_close_other_user_apps(const char *keep_tid, unsigned *closed_count_out) {
    if (closed_count_out) *closed_count_out = 0u;
    SceInt32 app_ids[16];
    wb_wd_zero(app_ids, sizeof app_ids);
    const int n = sceAppMgrGetRunningAppIdListForShell(app_ids, 16);
    char targets[16][12];
    unsigned tcount = 0u;
    if (n > 0) {
        const int lim = n > 16 ? 16 : n;
        for (int i = 0; i < lim && tcount < 16u; i++) {
            if (app_ids[i] <= 0) continue;
            SceUID pid = sceAppMgrGetProcessIdByAppIdForShell(app_ids[i]);
            if (pid <= 0) pid = (SceUID)app_ids[i];
            char name[32];
            wb_wd_zero(name, sizeof name);
            if (sceAppMgrGetNameById(pid, name) < 0 || !name[0]) continue;
            if (!wb_wk_tid_control_ok(name)) continue;
            if (keep_tid && wb_wd_streq(name, keep_tid)) continue;
            bool dup = false;
            for (unsigned j = 0; j < tcount; j++) {
                if (wb_wd_streq(targets[j], name)) { dup = true; break; }
            }
            if (!dup) {
                wb_wd_copy(targets[tcount], sizeof targets[tcount], name, 9u);
                tcount++;
            }
        }
    }
    if (tcount == 0u) return 0;

    int last_drc = 0;
    for (unsigned i = 0; i < tcount; i++) {
        const int rc = sceAppMgrDestroyAppByName(targets[i]);
        if (rc < 0) last_drc = rc;
    }
    for (unsigned w = 0; w < 24u && !g_stop_flag; w++) {
        bool any_left = false;
        for (unsigned i = 0; i < tcount; i++) {
            if (wd_title_running(targets[i], NULL)) { any_left = true; break; }
        }
        if (!any_left) break;
        sceKernelDelayThread(250 * 1000);
    }
    /* Give SceShell time to finish tearing down the closed app card so the next
     * LaunchAppByUri never displays "The following application will close". */
    sceKernelDelayThread(350 * 1000);
    if (closed_count_out) *closed_count_out = tcount;
    return last_drc;
}

static unsigned wd_collect_running_apps(char *out, size_t cap) {
    SceInt32 app_ids[16];
    wb_wd_zero(app_ids, sizeof app_ids);
    const int n = sceAppMgrGetRunningAppIdListForShell(app_ids, 16);
    size_t pos = 0;
    unsigned count = 0;
    out[0] = '\0';
    if (n > 0) {
        const int lim = n > 16 ? 16 : n;
        for (int i = 0; i < lim; i++) {
            if (app_ids[i] <= 0) continue;
            SceUID pid = sceAppMgrGetProcessIdByAppIdForShell(app_ids[i]);
            if (pid <= 0) pid = (SceUID)app_ids[i];
            char name[32];
            wb_wd_zero(name, sizeof name);
            if (sceAppMgrGetNameById(pid, name) < 0 || !name[0]) continue;
            /* Sanitize to safe single-token ASCII */
            for (size_t k = 0; name[k]; k++) {
                const unsigned char ch = (unsigned char)name[k];
                if (ch <= 32u || ch >= 127u || ch == ',' || ch == '@') name[k] = '_';
            }
            if (count > 0u) wd_buf_append(out, cap, &pos, ",");
            wd_buf_append(out, cap, &pos, name);
            wd_buf_append(out, cap, &pos, "@0x");
            char hx[9];
            wd_hex32(hx, (uint32_t)pid);
            wd_buf_append(out, cap, &pos, hx);
            count++;
        }
    }
    if (count == 0u) wd_buf_append(out, cap, &pos, "-");
    return count;
}

static void wd_find_latest_crash(char name_out[96], uint64_t *bytes_out) {
    wb_wd_copy(name_out, 96u, "-", 1u);
    *bytes_out = 0;
    const SceUID dfd = sceIoDopen("ux0:data");
    if (dfd < 0) return;
    SceIoDirent ent;
    uint64_t best_ts = 0;
    for (unsigned guard = 0; guard < 256u; guard++) {
        wb_wd_zero(&ent, sizeof ent);
        const int r = sceIoDread(dfd, &ent);
        if (r <= 0) break;
        if (!wb_wd_starts_with(ent.d_name, "psp2core-")) continue;
        /* Parse unix timestamp right after "psp2core-" for monotonic ordering */
        size_t i = 9u;
        uint64_t ts = 0;
        while (ent.d_name[i] >= '0' && ent.d_name[i] <= '9') {
            ts = ts * UINT64_C(10) + (uint64_t)(ent.d_name[i] - '0');
            i++;
        }
        if (ts >= best_ts) {
            best_ts = ts;
            wb_wd_copy(name_out, 96u, ent.d_name, wb_wd_strlen(ent.d_name));
            *bytes_out = ent.d_stat.st_size > 0 ? (uint64_t)ent.d_stat.st_size : UINT64_C(0);
        }
    }
    (void)sceIoDclose(dfd);
}

static bool wd_load_wake_key(uint8_t key_out[32]) {
    const int fd = sceIoOpen(WB_WAKE_KEY_FILE, SCE_O_RDONLY, 0);
    if (fd < 0) return false;
    char buf[96];
    const int n = sceIoRead(fd, buf, sizeof buf - 1u);
    (void)sceIoClose(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return wb_wk_parse_key_hex(buf, (size_t)n, key_out);
}

static bool wd_net_send_all(int fd, const char *s) {
    size_t len = wb_wd_strlen(s);
    size_t off = 0;
    while (off < len) {
        const int w = sceNetSend(fd, s + off, (unsigned int)(len - off), 0);
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}

static int wd_net_recv_line(int fd, char *buf, size_t cap) {
    size_t n = 0;
    while (n + 1u < cap) {
        char ch = 0;
        const int r = sceNetRecv(fd, &ch, 1u, 0);
        if (r <= 0) break;
        buf[n++] = ch;
        if (ch == '\n') break;
    }
    buf[n] = '\0';
    return (int)n;
}

static void wd_handle_wake_client(int cfd, const uint8_t key[32]) {
    int zero = 0;
    int tmo = 3 * 1000 * 1000;
    (void)sceNetSetsockopt(cfd, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &zero, sizeof zero);
    (void)sceNetSetsockopt(cfd, SCE_NET_SOL_SOCKET, SCE_NET_SO_RCVTIMEO, &tmo, sizeof tmo);
    (void)sceNetSetsockopt(cfd, SCE_NET_SOL_SOCKET, SCE_NET_SO_SNDTIMEO, &tmo, sizeof tmo);

    char nonce[33];
    g_conn_seq++;
    wb_wk_make_nonce(key, sceKernelGetProcessTimeWide(), g_conn_seq, nonce);

    char greet[80];
    size_t pos = 0;
    greet[0] = '\0';
    wd_buf_append(greet, sizeof greet, &pos, "WBWAKE1 CHALLENGE ");
    wd_buf_append(greet, sizeof greet, &pos, nonce);
    wd_buf_append(greet, sizeof greet, &pos, "\n");
    if (!wd_net_send_all(cfd, greet)) return;

    char line[192];
    const int n = wd_net_recv_line(cfd, line, sizeof line);
    wb_wk_req req;
    if (n <= 0 || !wb_wk_parse_auth_line(line, (size_t)n, &req) || !wb_wk_verify_req(key, nonce, &req)) {
        (void)wd_net_send_all(cfd, "ERR DENIED\n");
        sceKernelDelayThread(500 * 1000);
        return;
    }

    char proof[33];
    wb_wk_make_proof(key, nonce, req.verb_raw, proof);

    char resp[512];
    char dec[24];
    char hx[9];
    pos = 0;
    resp[0] = '\0';

    if (req.verb == WB_WK_OPEN || req.verb == WB_WK_OPEN_FORCE ||
        req.verb == WB_WK_LAUNCH || req.verb == WB_WK_LAUNCH_FORCE) {
        const bool force = (req.verb == WB_WK_OPEN_FORCE || req.verb == WB_WK_LAUNCH_FORCE);
        if (!force && wd_title_running(req.title, NULL)) {
            wd_buf_append(resp, sizeof resp, &pos, "OK ALREADY_RUNNING title=");
            wd_buf_append(resp, sizeof resp, &pos, req.title);
            wd_buf_append(resp, sizeof resp, &pos, " proof=");
            wd_buf_append(resp, sizeof resp, &pos, proof);
            wd_buf_append(resp, sizeof resp, &pos, "\n");
            (void)wd_net_send_all(cfd, resp);
            return;
        }
        /* Always close any currently running non-system user app cleanly via
         * sceAppMgrDestroyAppByName() and wait for exit BEFORE launching the
         * target app, preventing Sony's "The following application will close"
         * popup on App 1 -> App 2 switches. */
        unsigned closed_n = 0u;
        const int drc = wd_close_other_user_apps(force ? NULL : req.title, &closed_n);
        const int urc = wd_launch_title(req.title);
        wd_buf_append(resp, sizeof resp, &pos, "OK LAUNCHED title=");
        wd_buf_append(resp, sizeof resp, &pos, req.title);
        wd_buf_append(resp, sizeof resp, &pos, " closed=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, closed_n));
        wd_buf_append(resp, sizeof resp, &pos, " drc=0x");
        wd_hex32(hx, (uint32_t)drc);
        wd_buf_append(resp, sizeof resp, &pos, hx);
        wd_buf_append(resp, sizeof resp, &pos, " urc=0x");
        wd_hex32(hx, (uint32_t)urc);
        wd_buf_append(resp, sizeof resp, &pos, hx);
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }

    if (req.verb == WB_WK_CLOSE) {
        const bool was_running = wd_title_running(req.title, NULL);
        int drc = 0;
        if (was_running) {
            drc = sceAppMgrDestroyAppByName(req.title);
            for (unsigned w = 0; w < 20u && !g_stop_flag; w++) {
                if (!wd_title_running(req.title, NULL)) break;
                sceKernelDelayThread(250 * 1000);
            }
        }
        const bool still = wd_title_running(req.title, NULL);
        wd_buf_append(resp, sizeof resp, &pos, "OK CLOSED title=");
        wd_buf_append(resp, sizeof resp, &pos, req.title);
        wd_buf_append(resp, sizeof resp, &pos, " was_running=");
        wd_buf_append(resp, sizeof resp, &pos, was_running ? "1" : "0");
        wd_buf_append(resp, sizeof resp, &pos, " still_running=");
        wd_buf_append(resp, sizeof resp, &pos, still ? "1" : "0");
        wd_buf_append(resp, sizeof resp, &pos, " drc=0x");
        wd_hex32(hx, (uint32_t)drc);
        wd_buf_append(resp, sizeof resp, &pos, hx);
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }

    if (req.verb == WB_WK_CLOSE_ALL) {
        unsigned closed_n = 0u;
        const int drc = wd_close_other_user_apps(NULL, &closed_n);
        wd_buf_append(resp, sizeof resp, &pos, "OK CLOSED_ALL closed=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, closed_n));
        wd_buf_append(resp, sizeof resp, &pos, " drc=0x");
        wd_hex32(hx, (uint32_t)drc);
        wd_buf_append(resp, sizeof resp, &pos, hx);
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }

    if (req.verb == WB_WK_PS) {
        char apps[288];
        const unsigned cnt = wd_collect_running_apps(apps, sizeof apps);
        wd_buf_append(resp, sizeof resp, &pos, "OK PS count=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, cnt));
        wd_buf_append(resp, sizeof resp, &pos, " apps=");
        wd_buf_append(resp, sizeof resp, &pos, apps);
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }

    if (req.verb == WB_WK_INFO) {
        char apps[200];
        const unsigned cnt = wd_collect_running_apps(apps, sizeof apps);
        const bool wb_up = wd_title_running("INAP00018", NULL);
        const int bat = scePowerGetBatteryLifePercent();
        const int chg = scePowerIsBatteryCharging() ? 1 : 0;
        const int arm = scePowerGetArmClockFrequency();
        const int bus = scePowerGetBusClockFrequency();
        const uint64_t up_s = sceKernelGetProcessTimeWide() / UINT64_C(1000000);
        char crash_name[96];
        uint64_t crash_bytes = 0;
        wd_find_latest_crash(crash_name, &crash_bytes);

        wd_buf_append(resp, sizeof resp, &pos, "OK INFO ver=02.30 wb_running=");
        wd_buf_append(resp, sizeof resp, &pos, wb_up ? "1" : "0");
        wd_buf_append(resp, sizeof resp, &pos, " bat=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, bat >= 0 ? (unsigned)bat : 0u));
        wd_buf_append(resp, sizeof resp, &pos, " chg=");
        wd_buf_append(resp, sizeof resp, &pos, chg ? "1" : "0");
        wd_buf_append(resp, sizeof resp, &pos, " arm=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, arm >= 0 ? (unsigned)arm : 0u));
        wd_buf_append(resp, sizeof resp, &pos, " bus=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, bus >= 0 ? (unsigned)bus : 0u));
        wd_buf_append(resp, sizeof resp, &pos, " up_s=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u64_dec(dec + sizeof dec - 1, up_s));
        wd_buf_append(resp, sizeof resp, &pos, " job=");
        wd_buf_append(resp, sizeof resp, &pos, g_job_active ? "1" : "0");
        wd_buf_append(resp, sizeof resp, &pos, " count=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u32_dec(dec + sizeof dec - 1, cnt));
        wd_buf_append(resp, sizeof resp, &pos, " apps=");
        wd_buf_append(resp, sizeof resp, &pos, apps);
        wd_buf_append(resp, sizeof resp, &pos, " crash=");
        wd_buf_append(resp, sizeof resp, &pos, crash_name);
        wd_buf_append(resp, sizeof resp, &pos, " crash_bytes=");
        wd_buf_append(resp, sizeof resp, &pos, wd_u64_dec(dec + sizeof dec - 1, crash_bytes));
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }

    if (req.verb == WB_WK_SCREEN_ON) {
        const int rc = scePowerRequestDisplayOn();
        wd_buf_append(resp, sizeof resp, &pos, "OK SCREEN_ON rc=0x");
        wd_hex32(hx, (uint32_t)rc);
        wd_buf_append(resp, sizeof resp, &pos, hx);
        wd_buf_append(resp, sizeof resp, &pos, " proof=");
        wd_buf_append(resp, sizeof resp, &pos, proof);
        wd_buf_append(resp, sizeof resp, &pos, "\n");
        (void)wd_net_send_all(cfd, resp);
        return;
    }
}

static int wd_wake_thread(SceSize args, void *argp) {
    (void)args;
    (void)argp;
    sceKernelDelayThread(6 * 1000 * 1000);

    int lfd = -1;
    bool logged_listen = false;
    while (!g_stop_flag) {
        if (sceSysmoduleIsLoaded(SCE_SYSMODULE_NET) != SCE_SYSMODULE_LOADED) {
            if (lfd >= 0) { (void)sceNetSocketClose(lfd); lfd = -1; }
            sceKernelDelayThread(2 * 1000 * 1000);
            continue;
        }
        int nst = 0;
        if (sceNetCtlInetGetState(&nst) < 0 || nst != SCE_NETCTL_STATE_CONNECTED) {
            if (lfd >= 0) { (void)sceNetSocketClose(lfd); lfd = -1; }
            sceKernelDelayThread(1500 * 1000);
            continue;
        }

        uint8_t key[32];
        if (!wd_load_wake_key(key)) {
            if (lfd >= 0) { (void)sceNetSocketClose(lfd); lfd = -1; }
            sceKernelDelayThread(2 * 1000 * 1000);
            continue;
        }

        if (lfd < 0) {
            const int s = sceNetSocket("WbShellWake", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM, 0);
            if (s < 0) {
                sceKernelDelayThread(2 * 1000 * 1000);
                continue;
            }
            int one = 1;
            (void)sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_REUSEADDR, &one, sizeof one);
            (void)sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof one);
            SceNetSockaddrIn sa;
            wb_wd_zero(&sa, sizeof sa);
            sa.sin_len = (unsigned char)sizeof sa;
            sa.sin_family = SCE_NET_AF_INET;
            sa.sin_port = sceNetHtons((unsigned short)WB_WAKE_PORT);
            sa.sin_addr.s_addr = SCE_NET_INADDR_ANY;
            if (sceNetBind(s, (SceNetSockaddr *)&sa, sizeof sa) < 0 || sceNetListen(s, 2) < 0) {
                (void)sceNetSocketClose(s);
                sceKernelDelayThread(2 * 1000 * 1000);
                continue;
            }
            lfd = s;
            if (!logged_listen && wd_file_exists(WB_WD_PUBLIC_DIR)) {
                wd_write_file(WB_WD_PUBLIC_BOOT, "WAKE_LISTEN port=2224 ver=02.30\n", false);
                logged_listen = true;
            }
        }

        SceNetSockaddrIn peer;
        unsigned int plen = (unsigned int)sizeof peer;
        const int cfd = sceNetAccept(lfd, (SceNetSockaddr *)&peer, &plen);
        if (cfd >= 0) {
            /* Reload key on each connection so key rotation takes effect immediately. */
            if (wd_load_wake_key(key))
                wd_handle_wake_client(cfd, key);
            (void)sceNetSocketClose(cfd);
        } else {
            sceKernelDelayThread(200 * 1000);
        }
    }

    if (lfd >= 0) (void)sceNetSocketClose(lfd);
    return sceKernelExitDeleteThread(0);
}

static void wd_run_active_job(void) {
    g_job_active = 1;
    /* Wait up to 15s for INAP00018 to finish handoff and target app to appear. */
    bool saw_target = false;
    SceUID seen_pid = -1;
    uint64_t attach_mono_us = sceKernelGetProcessTimeWide();
    for (unsigned step = 0; step < 60u && !g_stop_flag; step++) {
        SceUID pid = -1;
        if (wd_title_running(g_job.title, &pid)) {
            saw_target = true;
            seen_pid = pid;
            attach_mono_us = sceKernelGetProcessTimeWide();
            break;
        }
        if (wd_file_exists(WB_WD_PUBLIC_STOP)) break;
        sceKernelDelayThread(250 * 1000);
    }

    {
        char msg[224];
        char dec_buf[16];
        char hex_buf[9];
        size_t pos = 0;
        msg[0] = '\0';
        wd_buf_append(msg, sizeof msg, &pos, "ATTACHED mode=shell job=");
        wd_buf_append(msg, sizeof msg, &pos, g_job.job_id);
        wd_buf_append(msg, sizeof msg, &pos, " title=");
        wd_buf_append(msg, sizeof msg, &pos, g_job.title);
        wd_buf_append(msg, sizeof msg, &pos, " seen=");
        wd_buf_append(msg, sizeof msg, &pos, saw_target ? "1" : "0");
        wd_buf_append(msg, sizeof msg, &pos, " pid=0x");
        wd_hex32(hex_buf, (uint32_t)seen_pid);
        wd_buf_append(msg, sizeof msg, &pos, hex_buf);
        wd_buf_append(msg, sizeof msg, &pos, " duration_s=");
        wd_buf_append(msg, sizeof msg, &pos, wd_u32_dec(dec_buf + sizeof dec_buf - 1, g_job.duration_s));
        wd_buf_append(msg, sizeof msg, &pos, "\n");
        wd_log_write(msg, true);
    }

    const char *reason = "watchdog-timeout";
    bool need_destroy = saw_target;

    while (saw_target && !g_stop_flag) {
        sceKernelDelayThread(250 * 1000);
        if (g_stop_flag) { g_job_active = 0; return; }

        if (!wd_title_running(g_job.title, NULL)) {
            reason = "target-exited";
            need_destroy = false;
            break;
        }

        const uint64_t now_mono_us = sceKernelGetProcessTimeWide();
        const bool stop_ex = wd_file_exists(WB_WD_PUBLIC_STOP);
        const bool done_ex = g_job.done_file[0] ? wd_file_exists(g_job.done_file) : false;
        const bool grep_ok = (g_job.done_grep_file[0] && g_job.done_grep_pat[0])
            ? wd_grep_matches(g_job.done_grep_file, g_job.done_grep_pat)
            : false;

        const wb_wd_trigger trig = wb_wd_evaluate_elapsed(&g_job, attach_mono_us, now_mono_us,
                                                          stop_ex, done_ex, grep_ok);
        if (trig != WB_WD_KEEP_RUNNING) {
            reason = wb_wd_trigger_name(trig);
            sceKernelDelayThread(150 * 1000);
            break;
        }
    }

    if (!saw_target) reason = "launch-timeout";

    /* One-shot cleanup BEFORE terminating/relaunching so we can never loop. */
    (void)sceIoRemove(WB_WD_PUBLIC_JOB);
    (void)sceIoRemove(WB_WD_PUBLIC_STOP);

    int drc = 0;
    if (need_destroy) {
        drc = sceAppMgrDestroyAppByName(g_job.title);
        for (unsigned w = 0; w < 24u && !g_stop_flag; w++) {
            if (!wd_title_running(g_job.title, NULL)) break;
            sceKernelDelayThread(250 * 1000);
        }
    } else {
        /* If target exited cooperatively on its own, give its relaunch 800 ms head start. */
        sceKernelDelayThread(800 * 1000);
    }

    sceKernelDelayThread(300 * 1000);
    int urc = 0;
    if (!wd_title_running("INAP00018", NULL)) {
        urc = wd_launch_title("INAP00018");
    }

    const uint64_t done_mono_us = sceKernelGetProcessTimeWide();
    const unsigned elapsed_s = done_mono_us > attach_mono_us
        ? (unsigned)((done_mono_us - attach_mono_us) / UINT64_C(1000000))
        : 0u;

    {
        char msg[256];
        char dec_buf[16];
        char hex_buf[9];
        size_t pos = 0;
        msg[0] = '\0';
        wd_buf_append(msg, sizeof msg, &pos, "TRIGGERED job=");
        wd_buf_append(msg, sizeof msg, &pos, g_job.job_id);
        wd_buf_append(msg, sizeof msg, &pos, " title=");
        wd_buf_append(msg, sizeof msg, &pos, g_job.title);
        wd_buf_append(msg, sizeof msg, &pos, " reason=");
        wd_buf_append(msg, sizeof msg, &pos, reason);
        wd_buf_append(msg, sizeof msg, &pos, " elapsed_s=");
        wd_buf_append(msg, sizeof msg, &pos, wd_u32_dec(dec_buf + sizeof dec_buf - 1, elapsed_s));
        wd_buf_append(msg, sizeof msg, &pos, " drc=0x");
        wd_hex32(hex_buf, (uint32_t)drc);
        wd_buf_append(msg, sizeof msg, &pos, hex_buf);
        wd_buf_append(msg, sizeof msg, &pos, " urc=0x");
        wd_hex32(hex_buf, (uint32_t)urc);
        wd_buf_append(msg, sizeof msg, &pos, hex_buf);
        wd_buf_append(msg, sizeof msg, &pos, "\n");
        wd_log_write(msg, false);
    }
    g_job_active = 0;
}

static int wd_shell_thread(SceSize args, void *argp) {
    (void)args;
    (void)argp;
    /* Let SceShell finish boot and YAMT mount ux0: before any I/O. */
    sceKernelDelayThread(3 * 1000 * 1000);
    for (unsigned i = 0; i < 30u && !g_stop_flag; i++) {
        if (wd_file_exists(WB_WD_PUBLIC_DIR)) {
            /* Clear any stale pre-reboot job file and write boot confirmation. */
            (void)sceIoRemove(WB_WD_PUBLIC_JOB);
            (void)sceIoRemove(WB_WD_PUBLIC_STOP);
            wd_write_file(WB_WD_PUBLIC_BOOT, "BOOT ok mode=shell ver=02.30\n", true);
            break;
        }
        sceKernelDelayThread(500 * 1000);
    }

    while (!g_stop_flag) {
        sceKernelDelayThread(500 * 1000);
        if (g_stop_flag) break;

        const int fd = sceIoOpen(WB_WD_PUBLIC_JOB, SCE_O_RDONLY, 0);
        if (fd < 0) continue;
        const int n = sceIoRead(fd, g_job_raw, sizeof g_job_raw - 1u);
        (void)sceIoClose(fd);
        if (n <= 0) continue;
        g_job_raw[n] = '\0';

        if (!wb_wd_parse_job(g_job_raw, (size_t)n, &g_job)) {
            (void)sceIoRemove(WB_WD_PUBLIC_JOB);
            continue;
        }
        wd_run_active_job();
    }
    return sceKernelExitDeleteThread(0);
}

int module_start(SceSize args, void *argp) {
    (void)args;
    (void)argp;
    g_stop_flag = 0;
    g_job_active = 0;
    g_thid = sceKernelCreateThread("WbShellWd", wd_shell_thread, 0x10000100, 0x4000, 0, 0, NULL);
    if (g_thid < 0)
        return SCE_KERNEL_START_NO_RESIDENT;
    if (sceKernelStartThread(g_thid, 0, NULL) < 0) {
        (void)sceKernelDeleteThread(g_thid);
        g_thid = -1;
        return SCE_KERNEL_START_NO_RESIDENT;
    }
    g_wake_thid = sceKernelCreateThread("WbShellWake", wd_wake_thread, 0x10000100, 0x4000, 0, 0, NULL);
    if (g_wake_thid >= 0) {
        if (sceKernelStartThread(g_wake_thid, 0, NULL) < 0) {
            (void)sceKernelDeleteThread(g_wake_thid);
            g_wake_thid = -1;
        }
    }
    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp) {
    (void)args;
    (void)argp;
    g_stop_flag = 1;
    return SCE_KERNEL_STOP_SUCCESS;
}

int module_exit(void) {
    g_stop_flag = 1;
    return SCE_KERNEL_STOP_SUCCESS;
}
