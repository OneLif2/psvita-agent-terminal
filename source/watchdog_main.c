/* wb_watchdog.suprx: zero-hook *main (SceShell) daemon for 02.28+ universal
 * closed-loop app testing.
 *
 * Runs strictly as a quiet background thread inside SceShell (no taiHEN
 * function hooks, no game injection, no modification of target apps, zero
 * SceRtcUser dependency; weak SceAppMgrUser import). Sleeps 500 ms while idle
 * and touches nothing unless ux0:/VITA-POC/wb-test-job.txt exists. When a test
 * job completes, times out, or crashes, SceShell cleanly destroys the target
 * via sceAppMgrDestroyAppByName(), waits for exit, and launches
 * psgm:play?titleid=INAP00018 with zero "application will close" popup.
 *
 * Built with -nostartfiles -fno-builtin -fno-tree-loop-distribute-patterns so
 * zero libc PLT relocations are emitted. */

#include <psp2/appmgr.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>

#include "wb_watchdog_core.h"

static wb_wd_job g_job;
static char g_job_raw[2048];
static char g_grep_buf[8192];
static volatile int g_stop_flag;
static SceUID g_thid = -1;

static char *wd_u32_dec(char *end, unsigned v) {
    *end = '\0';
    char *p = end;
    do {
        *--p = (char)('0' + (v % 10u));
        v /= 10u;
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

static void wd_run_active_job(void) {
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
        if (g_stop_flag) return;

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
        urc = sceAppMgrLaunchAppByUri(WB_WD_RETURN_FLAG, WB_WD_RETURN_URI);
        if (urc < 0 && !g_stop_flag) {
            sceKernelDelayThread(750 * 1000);
            if (!wd_title_running("INAP00018", NULL))
                urc = sceAppMgrLaunchAppByUri(WB_WD_RETURN_FLAG, WB_WD_RETURN_URI);
        }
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
            wd_write_file(WB_WD_PUBLIC_BOOT, "BOOT ok mode=shell ver=02.28\n", true);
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
    g_thid = sceKernelCreateThread("WbShellWd", wd_shell_thread, 0x10000100, 0x4000, 0, 0, NULL);
    if (g_thid < 0)
        return SCE_KERNEL_START_NO_RESIDENT;
    if (sceKernelStartThread(g_thid, 0, NULL) < 0) {
        (void)sceKernelDeleteThread(g_thid);
        g_thid = -1;
        return SCE_KERNEL_START_NO_RESIDENT;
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
