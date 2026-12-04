#ifndef WB_TAI_CONFIG_H
#define WB_TAI_CONFIG_H
/* Pure-C11, fail-closed *main entry manager for ur0:tai/config.txt.
 * Never alters *KERNEL, *NPXS*, comments, or existing user plugins; preserves
 * LF/CRLF line endings, migrates any legacy *ALL watchdog entry cleanly to
 * *main, and supports idempotent enable/disable. */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define WB_TAI_CONFIG_MAX    32768u
#define WB_TAI_WATCHDOG_LINE "ur0:tai/wb_watchdog.suprx"
#define WB_TAI_WATCHDOG_ALT  "ur0:/tai/wb_watchdog.suprx"

static inline bool wb_tai_trim_span(const char *s, size_t len, const char **out_p, size_t *out_n) {
    size_t a = 0, b = len;
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1u] == ' ' || s[b - 1u] == '\t')) b--;
    *out_p = s + a;
    *out_n = b - a;
    return *out_n > 0u;
}

static inline bool wb_tai_eq_ci(const char *s, size_t len, const char *lit) {
    const size_t ll = strlen(lit);
    if (len != ll) return false;
    for (size_t i = 0; i < len; i++) {
        char a = s[i], b = lit[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (char)(b - 'a' + 'A');
        if (a != b) return false;
    }
    return true;
}

static inline bool wb_tai_is_watchdog_line(const char *s, size_t len) {
    const char *p = NULL;
    size_t n = 0;
    if (!wb_tai_trim_span(s, len, &p, &n)) return false;
    return wb_tai_eq_ci(p, n, WB_TAI_WATCHDOG_LINE) || wb_tai_eq_ci(p, n, WB_TAI_WATCHDOG_ALT);
}

static inline bool wb_tai_is_section_main(const char *s, size_t len, bool *is_any_section) {
    const char *p = NULL;
    size_t n = 0;
    *is_any_section = false;
    if (!wb_tai_trim_span(s, len, &p, &n)) return false;
    if (p[0] == '#') return false;
    if (p[0] == '*' || (n >= 2u && p[0] == '!' && p[1] == '*')) {
        *is_any_section = true;
        return wb_tai_eq_ci(p, n, "*main");
    }
    return false;
}

static inline bool wb_tai_cfg_validate(const char *in, size_t in_len, bool *uses_crlf,
                                       bool *has_main_section, bool *enabled_under_main) {
    if (!in || in_len == 0 || in_len >= WB_TAI_CONFIG_MAX) return false;
    for (size_t i = 0; i < in_len; i++) {
        if (in[i] == '\0') return false;
    }
    bool crlf = false;
    bool saw_section = false;
    bool saw_main = false;
    bool in_main = false;
    bool found_in_main = false;
    bool found_outside_main = false;

    size_t pos = 0;
    while (pos < in_len) {
        size_t end = pos;
        while (end < in_len && in[end] != '\n') end++;
        size_t content_end = end;
        if (content_end > pos && in[content_end - 1u] == '\r') {
            content_end--;
            crlf = true;
        }
        bool any_sec = false;
        const bool sec_main = wb_tai_is_section_main(in + pos, content_end - pos, &any_sec);
        if (any_sec) {
            saw_section = true;
            in_main = sec_main;
            if (sec_main) saw_main = true;
        } else if (wb_tai_is_watchdog_line(in + pos, content_end - pos)) {
            if (in_main) found_in_main = true;
            else found_outside_main = true;
        }
        pos = (end < in_len) ? end + 1u : end;
    }
    if (!saw_section) return false;
    if (uses_crlf) *uses_crlf = crlf;
    if (has_main_section) *has_main_section = saw_main;
    /* Enabled only when present under *main AND no stale copy lingers under *ALL. */
    if (enabled_under_main) *enabled_under_main = found_in_main && !found_outside_main;
    return true;
}

static inline bool wb_tai_append_raw(char *out, size_t out_cap, size_t *out_len,
                                     const char *src, size_t n) {
    if (*out_len + n >= out_cap) return false;
    if (n > 0) memcpy(out + *out_len, src, n);
    *out_len += n;
    out[*out_len] = '\0';
    return true;
}

static inline bool wb_tai_cfg_enable(const char *in, size_t in_len,
                                     char *out, size_t out_cap, size_t *out_len,
                                     bool *changed_out) {
    bool crlf = false, has_main = false, enabled = false;
    if (!out || !out_len || !wb_tai_cfg_validate(in, in_len, &crlf, &has_main, &enabled))
        return false;
    const char *nl = crlf ? "\r\n" : "\n";
    const size_t nl_len = crlf ? 2u : 1u;

    if (enabled) {
        *out_len = 0;
        if (!wb_tai_append_raw(out, out_cap, out_len, in, in_len)) return false;
        if (changed_out) *changed_out = false;
        return true;
    }

    *out_len = 0;
    out[0] = '\0';
    bool inserted = false;
    size_t pos = 0;
    while (pos < in_len) {
        size_t end = pos;
        while (end < in_len && in[end] != '\n') end++;
        const size_t raw_end = (end < in_len) ? end + 1u : end;
        size_t content_end = end;
        if (content_end > pos && in[content_end - 1u] == '\r') content_end--;

        /* Strip any duplicate/legacy watchdog line (e.g. from *ALL) before placing cleanly under *main. */
        if (wb_tai_is_watchdog_line(in + pos, content_end - pos)) {
            pos = raw_end;
            continue;
        }

        if (!wb_tai_append_raw(out, out_cap, out_len, in + pos, raw_end - pos))
            return false;

        bool any_sec = false;
        if (has_main && !inserted && wb_tai_is_section_main(in + pos, content_end - pos, &any_sec)) {
            if (end == in_len && !wb_tai_append_raw(out, out_cap, out_len, nl, nl_len))
                return false;
            if (!wb_tai_append_raw(out, out_cap, out_len, WB_TAI_WATCHDOG_LINE, strlen(WB_TAI_WATCHDOG_LINE)) ||
                !wb_tai_append_raw(out, out_cap, out_len, nl, nl_len))
                return false;
            inserted = true;
        }
        pos = raw_end;
    }

    if (!has_main) {
        if (*out_len > 0 && out[*out_len - 1u] != '\n' && !wb_tai_append_raw(out, out_cap, out_len, nl, nl_len))
            return false;
        if (!wb_tai_append_raw(out, out_cap, out_len, "*main", 5u) ||
            !wb_tai_append_raw(out, out_cap, out_len, nl, nl_len) ||
            !wb_tai_append_raw(out, out_cap, out_len, WB_TAI_WATCHDOG_LINE, strlen(WB_TAI_WATCHDOG_LINE)) ||
            !wb_tai_append_raw(out, out_cap, out_len, nl, nl_len))
            return false;
        inserted = true;
    }

    if (!inserted) return false;
    if (changed_out) *changed_out = true;
    return true;
}

static inline bool wb_tai_cfg_disable(const char *in, size_t in_len,
                                      char *out, size_t out_cap, size_t *out_len,
                                      bool *changed_out) {
    bool crlf = false, has_main = false, enabled = false;
    if (!out || !out_len || !wb_tai_cfg_validate(in, in_len, &crlf, &has_main, &enabled))
        return false;
    *out_len = 0;
    out[0] = '\0';
    bool removed = false;
    size_t pos = 0;
    while (pos < in_len) {
        size_t end = pos;
        while (end < in_len && in[end] != '\n') end++;
        const size_t raw_end = (end < in_len) ? end + 1u : end;
        size_t content_end = end;
        if (content_end > pos && in[content_end - 1u] == '\r') content_end--;

        if (wb_tai_is_watchdog_line(in + pos, content_end - pos)) {
            removed = true;
        } else {
            if (!wb_tai_append_raw(out, out_cap, out_len, in + pos, raw_end - pos))
                return false;
        }
        pos = raw_end;
    }
    if (changed_out) *changed_out = removed;
    return true;
}

#endif
