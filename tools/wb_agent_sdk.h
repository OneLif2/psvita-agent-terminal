#ifndef WB_AGENT_SDK_H
#define WB_AGENT_SDK_H
/* Single-Header Cooperative Helper for PS Vita Homebrew / Recomp Apps
 * developed with PS Vita Agent Terminal (INAP00018, 02.24+).
 *
 * Usage in automated test builds or per-frame game loops:
 *   1. wb_agent_logf("ux0:/VITA-POC/app.log", "FPS=%.2f\n", fps);
 *   2. wb_agent_mark_done("ux0:/VITA-POC/done.txt");
 *   3. wb_agent_return_to_terminal(0);   // or call wb_agent_check_deadline() each frame!
 */

#include <psp2/appmgr.h>
#include <psp2/io/fcntl.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/rtc.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WB_AGENT_TERMINAL_URI "psgm:play?titleid=INAP00018"
#define WB_AGENT_DIRECT_FLAG  0x20000
#define WB_AGENT_PUBLIC_JOB   "ux0:/VITA-POC/wb-test-job.txt"

/* Append a formatted, fsynced line to a Vita log file (e.g. "ux0:/VITA-POC/app.log"). */
static inline void wb_agent_logf(const char *log_path, const char *fmt, ...) {
    if (!log_path || !fmt) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    const size_t len = (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1u;
    const int fd = sceIoOpen(log_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_APPEND, 0666);
    if (fd < 0) return;
    (void)sceIoWrite(fd, buf, (SceSize)len);
    (void)sceIoSyncByFd(fd, 0);
    (void)sceIoClose(fd);
}

/* Write a completion marker file matched by `wb2.py run-test --done-file PATH`. */
static inline void wb_agent_mark_done(const char *done_path) {
    if (!done_path || !done_path[0]) return;
    const int fd = sceIoOpen(done_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) return;
    static const char ok[] = "DONE\n";
    (void)sceIoWrite(fd, ok, sizeof ok - 1u);
    (void)sceIoSyncByFd(fd, 0);
    (void)sceIoClose(fd);
}

/* Cooperatively exit this app and boot directly back into PS Vita Agent Terminal
 * (`SSH LISTENING`) with zero physical button presses. */
static inline void wb_agent_return_to_terminal(int exit_code) {
    (void)sceAppMgrLaunchAppByUri(WB_AGENT_DIRECT_FLAG, WB_AGENT_TERMINAL_URI);
    sceKernelExitProcess(exit_code);
}

/* Optional per-frame helper: reads `ux0:/VITA-POC/wb-test-job.txt` once and
 * returns to PS Vita Agent Terminal automatically when `duration_s` expires. */
static inline void wb_agent_check_deadline(void) {
    static int initialized = 0;
    static uint64_t deadline_rtc_us = 0;
    if (!initialized) {
        initialized = 1;
        const int fd = sceIoOpen(WB_AGENT_PUBLIC_JOB, SCE_O_RDONLY, 0);
        if (fd >= 0) {
            char buf[512];
            const int n = sceIoRead(fd, buf, sizeof buf - 1u);
            (void)sceIoClose(fd);
            if (n > 0) {
                buf[n] = '\0';
                uint64_t issued = 0, dur = 0;
                const char *pi = strstr(buf, "issued_rtc_us=");
                const char *pd = strstr(buf, "duration_s=");
                if (pi) {
                    for (const char *q = pi + 14; *q >= '0' && *q <= '9'; q++)
                        issued = issued * 10u + (uint64_t)(*q - '0');
                }
                if (pd) {
                    for (const char *q = pd + 11; *q >= '0' && *q <= '9'; q++)
                        dur = dur * 10u + (uint64_t)(*q - '0');
                }
                if (issued > 0 && dur > 0)
                    deadline_rtc_us = issued + dur * UINT64_C(1000000);
            }
        }
    }
    if (deadline_rtc_us > 0) {
        SceRtcTick now = {0};
        if (sceRtcGetCurrentTick(&now) >= 0 && now.tick >= deadline_rtc_us)
            wb_agent_return_to_terminal(0);
    }
}

#ifdef __cplusplus
}
#endif

#endif /* WB_AGENT_SDK_H */
