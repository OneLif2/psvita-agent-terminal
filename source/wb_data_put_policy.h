#ifndef WB_DATA_PUT_POLICY_H
#define WB_DATA_PUT_POLICY_H
/* Pure-C11 path validation for paired-owner `app data-put` placement under
 * ux0:/data/<MUTABLE_USER_TITLE>/. Allows spaces and parentheses for disc/game
 * media names while strictly rejecting traversal, control chars, drive colons,
 * wildcards, and overlength paths. */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

enum { WB_DATA_REL_MAX = 104u }; /* "ux0:/data/" (10) + 9 + "/" (1) + 104 = 124 < 128 */

static inline bool wb_data_put_rel_ok(const char *rel) {
    if (!rel || !rel[0]) return false;
    const size_t total = strlen(rel);
    if (total == 0u || total >= WB_DATA_REL_MAX) return false;
    if (rel[0] == '/' || rel[total - 1u] == '/') return false;

    const char *p = rel;
    unsigned depth = 0u;
    while (*p) {
        const char *slash = strchr(p, '/');
        const size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0u || len > 100u || ++depth > 8u) return false;
        if ((len == 1u && p[0] == '.') || (len == 2u && p[0] == '.' && p[1] == '.'))
            return false;
        if (p[len - 1u] == '.' || p[len - 1u] == ' ') return false;
        for (size_t i = 0u; i < len; i++) {
            const unsigned char c = (unsigned char)p[i];
            if (c < 0x20u || c >= 0x7fu) return false;
            if (c == ':' || c == '\\' || c == '"' || c == '*' ||
                c == '?' || c == '<' || c == '>' || c == '|')
                return false;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

#endif
