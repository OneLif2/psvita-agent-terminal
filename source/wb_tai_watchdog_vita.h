#ifndef WB_TAI_WATCHDOG_VITA_H
#define WB_TAI_WATCHDOG_VITA_H
/* Safe, backed-up, hash-verified manager for ur0:tai/wb_watchdog.suprx and
 * the *ALL entry in ur0:tai/config.txt. Raw shell/SFTP writes to ur0:/tai
 * remain strictly forbidden; only paired-owner interactive PTY commands reach
 * these helpers. */

#include "wb_tai_config.h"
#include "wb_wake_proto.h"
#include "wb_watchdog_core.h"

#define WB_TAI_CFG_PATH     "ur0:tai/config.txt"
#define WB_TAI_CFG_BAK      "ur0:tai/config.txt.wb-bak"
#define WB_TAI_CFG_NEW      "ur0:tai/config.txt.wb-new"
#define WB_TAI_CFG_PREV     "ur0:tai/config.txt.wb-prev"
#define WB_TAI_SUPRX_PATH   "ur0:tai/wb_watchdog.suprx"
#define WB_TAI_SUPRX_NEW    "ur0:tai/wb_watchdog.suprx.wb-new"
#define WB_TAI_SUPRX_PREV   "ur0:tai/wb_watchdog.suprx.wb-prev"

extern const uint8_t _binary_wb_watchdog_suprx_start[];
extern const uint8_t _binary_wb_watchdog_suprx_end[];

static void wb_tai_mem_sha256(const uint8_t *data, size_t len, char hex_out[65]) {
    uint8_t raw[32];
    wb_sha256 sha;
    wb_sha256_init(&sha);
    wb_sha256_update(&sha, data, len);
    wb_sha256_final(&sha, raw);
    wb_sha_hex(raw, sizeof raw, hex_out);
}

static bool wb_tai_file_matches_mem(const char *path, const uint8_t *data, size_t len,
                                    char expected_hex_out[65]) {
    wb_tai_mem_sha256(data, len, expected_hex_out);
    uint64_t got_len = 0;
    char got_hex[65] = {0};
    if (wb_ag_hash_file(path, &got_len, got_hex) != WB_OK || got_len != len)
        return false;
    return strcmp(expected_hex_out, got_hex) == 0;
}

static int wb_tai_atomic_write_verified(const char *target, const char *tmp_new,
                                        const char *tmp_prev, const uint8_t *data,
                                        size_t len) {
    char exp_hex[65] = {0};
    (void)sceIoRemove(tmp_new);
    const int fd = sceIoOpen(tmp_new, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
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
    if (!ok || !wb_tai_file_matches_mem(tmp_new, data, len, exp_hex)) {
        (void)sceIoRemove(tmp_new);
        return WB_E_IO;
    }

    const bool had_target = wb_vita_exists(target);
    if (had_target) {
        (void)sceIoRemove(tmp_prev);
        if (sceIoRename(target, tmp_prev) < 0) {
            (void)sceIoRemove(tmp_new);
            return WB_E_IO;
        }
    }
    if (sceIoRename(tmp_new, target) < 0) {
        if (had_target) (void)sceIoRename(tmp_prev, target);
        (void)sceIoRemove(tmp_new);
        return WB_E_IO;
    }
    if (!wb_tai_file_matches_mem(target, data, len, exp_hex)) {
        (void)sceIoRemove(target);
        if (had_target) (void)sceIoRename(tmp_prev, target);
        return WB_E_IO;
    }
    if (had_target) (void)sceIoRemove(tmp_prev);
    return WB_OK;
}

static int wb_tai_read_cfg_alloc(char **buf_out, size_t *len_out) {
    *buf_out = NULL;
    *len_out = 0;
    char *buf = (char *)malloc(WB_TAI_CONFIG_MAX);
    if (!buf) return WB_E_NOMEM;
    size_t n = 0;
    if (wb_vita_read_small(WB_TAI_CFG_PATH, buf, WB_TAI_CONFIG_MAX - 1u, &n) != WB_OK || n == 0) {
        free(buf);
        return WB_E_IO;
    }
    buf[n] = '\0';
    *buf_out = buf;
    *len_out = n;
    return WB_OK;
}

static int wb_tai_watchdog_ensure(bool *cfg_changed_out, bool *suprx_updated_out,
                                  const char **step_err) {
    if (cfg_changed_out) *cfg_changed_out = false;
    if (suprx_updated_out) *suprx_updated_out = false;
    if (step_err) *step_err = "ok";

    const size_t img_len = (size_t)(_binary_wb_watchdog_suprx_end - _binary_wb_watchdog_suprx_start);
    if (img_len == 0 || img_len > 131072u) {
        if (step_err) *step_err = "embedded-image-invalid";
        return WB_E_FORMAT;
    }

    char *cfg = NULL;
    size_t cfg_len = 0;
    int rc = wb_tai_read_cfg_alloc(&cfg, &cfg_len);
    if (rc != WB_OK) {
        if (step_err) *step_err = "read-tai-config";
        return rc;
    }

    bool crlf = false, has_all = false, enabled = false;
    if (!wb_tai_cfg_validate(cfg, cfg_len, &crlf, &has_all, &enabled)) {
        free(cfg);
        if (step_err) *step_err = "validate-tai-config";
        return WB_E_FORMAT;
    }

    /* Preserve a permanent one-time backup of the owner's untouched config.txt. */
    if (!wb_vita_exists(WB_TAI_CFG_BAK)) {
        char bak_hex[65] = {0};
        const int bfd = sceIoOpen(WB_TAI_CFG_BAK, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
        if (bfd < 0) {
            free(cfg);
            if (step_err) *step_err = "create-config-backup";
            return WB_E_IO;
        }
        const int bw = sceIoWrite(bfd, cfg, (SceSize)cfg_len);
        const int bs = sceIoSyncByFd(bfd, 0);
        const int bc = sceIoClose(bfd);
        if (bw != (int)cfg_len || bs < 0 || bc < 0 ||
            !wb_tai_file_matches_mem(WB_TAI_CFG_BAK, (const uint8_t *)cfg, cfg_len, bak_hex)) {
            (void)sceIoRemove(WB_TAI_CFG_BAK);
            free(cfg);
            if (step_err) *step_err = "verify-config-backup";
            return WB_E_IO;
        }
    }

    char exp_hex[65] = {0};
    if (!wb_tai_file_matches_mem(WB_TAI_SUPRX_PATH, _binary_wb_watchdog_suprx_start, img_len, exp_hex)) {
        rc = wb_tai_atomic_write_verified(WB_TAI_SUPRX_PATH, WB_TAI_SUPRX_NEW, WB_TAI_SUPRX_PREV,
                                          _binary_wb_watchdog_suprx_start, img_len);
        if (rc != WB_OK) {
            free(cfg);
            if (step_err) *step_err = "write-watchdog-suprx";
            return rc;
        }
        if (suprx_updated_out) *suprx_updated_out = true;
    }

    if (!enabled) {
        char *out_cfg = (char *)malloc(WB_TAI_CONFIG_MAX);
        if (!out_cfg) {
            free(cfg);
            if (step_err) *step_err = "nomem";
            return WB_E_NOMEM;
        }
        size_t out_len = 0;
        bool changed = false;
        if (!wb_tai_cfg_enable(cfg, cfg_len, out_cfg, WB_TAI_CONFIG_MAX, &out_len, &changed)) {
            free(out_cfg);
            free(cfg);
            if (step_err) *step_err = "edit-tai-config";
            return WB_E_FORMAT;
        }
        if (changed) {
            rc = wb_tai_atomic_write_verified(WB_TAI_CFG_PATH, WB_TAI_CFG_NEW, WB_TAI_CFG_PREV,
                                              (const uint8_t *)out_cfg, out_len);
            if (rc != WB_OK) {
                free(out_cfg);
                free(cfg);
                if (step_err) *step_err = "write-tai-config";
                return rc;
            }
            if (cfg_changed_out) *cfg_changed_out = true;
        }
        free(out_cfg);
    }

    free(cfg);
    return WB_OK;
}

static int wb_ag_watchdog(const char *action, const char *arg1, wb_out *out, int *status) {
    if (!g_ssh.authenticated || !g_ssh.mode.accepted || g_ssh.mode.mode != MODE_B_KEY ||
        !g_ssh.session || !g_ssh.channel || !g_ssh.shell || !g_ssh.shell_pty || g_ssh.sftp_ro) {
        *status = 1;
        return wb_out_puts(out, "ERR app-watchdog paired interactive PTY required\n");
    }
    const char *act = (action && action[0]) ? action : "status";
    const size_t img_len = (size_t)(_binary_wb_watchdog_suprx_end - _binary_wb_watchdog_suprx_start);
    char exp_hex[65] = {0};

    if (!strcmp(act, "status")) {
        const bool suprx_ok = img_len > 0 &&
            wb_tai_file_matches_mem(WB_TAI_SUPRX_PATH, _binary_wb_watchdog_suprx_start, img_len, exp_hex);
        const bool bak_ok = wb_vita_exists(WB_TAI_CFG_BAK);
        const bool wake_ok = wb_vita_exists(WB_WAKE_KEY_FILE);
        char *cfg = NULL;
        size_t cfg_len = 0;
        bool crlf = false, has_all = false, cfg_en = false;
        const bool cfg_valid = (wb_tai_read_cfg_alloc(&cfg, &cfg_len) == WB_OK) &&
            wb_tai_cfg_validate(cfg, cfg_len, &crlf, &has_all, &cfg_en);
        free(cfg);
        return wb_out_printf(out,
                             "OK app-watchdog state=%s config_valid=%d config_enabled=%d suprx_match=%d "
                             "backup_present=%d wake_key=%d wake_port=%u suprx_bytes=%u suprx_sha256=%s\n",
                             (cfg_valid && cfg_en && suprx_ok) ? "enabled" : "disabled",
                             cfg_valid ? 1 : 0, cfg_en ? 1 : 0, suprx_ok ? 1 : 0,
                             bak_ok ? 1 : 0, wake_ok ? 1 : 0, (unsigned)WB_WAKE_PORT,
                             (unsigned)img_len, exp_hex);
    }

    if (!strcmp(act, "wake-key")) {
        uint8_t key_raw[32];
        if (!arg1 || !wb_wk_parse_key_hex(arg1, strlen(arg1), key_raw)) {
            *status = 1;
            return wb_out_puts(out, "ERR app-watchdog wake-key requires 64 nonzero hex chars\n");
        }
        char buf[66];
        wb_wk_hex_encode(key_raw, 32u, buf);
        buf[64] = '\n';
        buf[65] = '\0';
        const int rc = wb_tai_atomic_write_verified(WB_WAKE_KEY_FILE, WB_WAKE_KEY_NEW, WB_WAKE_KEY_PREV,
                                                    (const uint8_t *)buf, 65u);
        if (rc != WB_OK) {
            *status = 1;
            return wb_out_printf(out, "ERR app-watchdog wake-key write rc=%s\n", wb_err_name(rc));
        }
        return wb_out_printf(out, "OK app-watchdog wake_key=enrolled wake_port=%u\n", (unsigned)WB_WAKE_PORT);
    }

    if (!strcmp(act, "enable")) {
        bool cfg_ch = false, sup_up = false;
        const char *step = "ok";
        const int rc = wb_tai_watchdog_ensure(&cfg_ch, &sup_up, &step);
        if (rc != WB_OK) {
            *status = 1;
            return wb_out_printf(out, "ERR app-watchdog enable step=%s rc=%s\n", step, wb_err_name(rc));
        }
        wb_tai_mem_sha256(_binary_wb_watchdog_suprx_start, img_len, exp_hex);
        return wb_out_printf(out,
                             "OK app-watchdog state=enabled config_changed=%d suprx_updated=%d "
                             "reload_needed=%d suprx_bytes=%u suprx_sha256=%s\n",
                             cfg_ch ? 1 : 0, sup_up ? 1 : 0, (cfg_ch || sup_up) ? 1 : 0,
                             (unsigned)img_len, exp_hex);
    }

    if (!strcmp(act, "disable")) {
        char *cfg = NULL;
        size_t cfg_len = 0;
        if (wb_tai_read_cfg_alloc(&cfg, &cfg_len) != WB_OK) {
            *status = 1;
            return wb_out_puts(out, "ERR app-watchdog read-tai-config\n");
        }
        char *out_cfg = (char *)malloc(WB_TAI_CONFIG_MAX);
        if (!out_cfg) {
            free(cfg);
            *status = 1;
            return wb_out_puts(out, "ERR app-watchdog nomem\n");
        }
        size_t out_len = 0;
        bool changed = false;
        if (!wb_tai_cfg_disable(cfg, cfg_len, out_cfg, WB_TAI_CONFIG_MAX, &out_len, &changed)) {
            free(out_cfg);
            free(cfg);
            *status = 1;
            return wb_out_puts(out, "ERR app-watchdog validate-tai-config\n");
        }
        if (changed) {
            const int rc = wb_tai_atomic_write_verified(WB_TAI_CFG_PATH, WB_TAI_CFG_NEW, WB_TAI_CFG_PREV,
                                                        (const uint8_t *)out_cfg, out_len);
            if (rc != WB_OK) {
                free(out_cfg);
                free(cfg);
                *status = 1;
                return wb_out_puts(out, "ERR app-watchdog write-tai-config\n");
            }
        }
        free(out_cfg);
        free(cfg);
        (void)sceIoRemove(WB_TAI_SUPRX_PATH);
        (void)sceIoRemove(WB_WAKE_KEY_FILE);
        return wb_out_printf(out, "OK app-watchdog state=disabled config_changed=%d\n", changed ? 1 : 0);
    }

    if (!strcmp(act, "reboot")) {
        /* Owner-requested cold reboot so Enso/taiHEN reloads ur0:tai/config.txt cleanly. */
        a.updater_accepted = true;
        int drain = wb_ssh_flush_handoff(&g_ssh);
        (void)drain;
        (void)wb_out_puts(out, "OK app-watchdog rebooting; ssh will drop\n");
        (void)wb_ssh_flush_handoff(&g_ssh);
        (void)scePowerRequestColdReset();
        return WB_OK;
    }

    *status = 1;
    return wb_out_puts(out, "ERR app-watchdog usage: status|enable|disable|reboot|wake-key <64-hex>\n");
}

#endif
