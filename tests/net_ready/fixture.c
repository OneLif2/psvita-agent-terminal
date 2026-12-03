/* Host-only isolated test fixture for ordinary startup Wi-Fi readiness.
 * Compiles the actual extracted network, bind, and teardown slices from
 * vita_ssh_status.c plus wb_net_ready.h against synthetic in-memory inputs.
 * Zero sockets, zero hardware/Vita access, zero real wall-clock sleep. */
#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wb_str.h"

enum {
    WB_OK = 0,
    WB_PORT = 2222,
    SCE_SYSMODULE_NET = 0x0011,
    SCE_SYSMODULE_LOADED = 0,
    SCE_NETCTL_STATE_DISCONNECTED = 0,
    SCE_NETCTL_STATE_CONNECTING = 1,
    SCE_NETCTL_STATE_FINALIZING = 2,
    SCE_NETCTL_STATE_CONNECTED = 3,
    SCE_NETCTL_INFO_GET_IP_ADDRESS = 14,
    SCE_NETCTL_INFO_GET_NETMASK = 15
};

#define WB_PENDING_PATH "ux0:data/INAP00018/pending.wbq2"

typedef union {
    char ip_address[16];
    char netmask[16];
} SceNetCtlInfo;

typedef struct {
    void *memory;
    int size;
    int flags;
} SceNetInitParam;

static struct {
    bool own_net_module, net, ctl;
    bool power_registered;
    int power_cb, log;
    char ip[16], mask[16];
    char peer[4][16];
    int peer_count;
} a;

static struct {
    int mode;
    char bound_ip[16];
    int bound_port;
} g_ssh;

static _Alignas(64) uint8_t workspace[128 * 1024];
static void *net_pool_raw;

typedef struct {
    int state_rc;
    int state;
    int ip_rc;
    int mask_rc;
    char ip[16];
    char mask[16];
} synth_sample;

static struct {
    int sysmod_loaded;
    int sysmod_load_rc;
    int net_init_primary_rc;
    int net_init_fallback_rc;
    int netctl_init_rc;
    synth_sample samples[64];
    unsigned sample_count;
} sim;

static struct {
    uint64_t ms;
    unsigned delays;
    unsigned sysmod_loads;
    unsigned sysmod_unloads;
    unsigned net_inits;
    unsigned net_terms;
    unsigned netctl_inits;
    unsigned netctl_terms;
    unsigned state_calls;
    unsigned ip_calls;
    unsigned mask_calls;
    unsigned ssh_open_calls;
    char ready_log[160];
    char stop_log[64];
    char screen_label[64];
} obs;

static uint64_t now_ms(void) { return obs.ms; }

static void sceKernelDelayThread(int us) {
    assert(us > 0);
    obs.delays++;
    obs.ms += (uint64_t)(us / 1000);
    assert(obs.ms <= 60000u);
}

static bool log_event(const char *s) {
    assert(s != NULL && strlen(s) < 120u);
    if (strncmp(s, "NET READY ", 10) == 0)
        wb_strcpy(obs.ready_log, sizeof obs.ready_log, s);
    else if (strcmp(s, "PAYLOAD DEFERRED") != 0)
        wb_strcpy(obs.stop_log, sizeof obs.stop_log, s);
    return true;
}

static int sceSysmoduleIsLoaded(int id) {
    assert(id == SCE_SYSMODULE_NET);
    return sim.sysmod_loaded;
}

static int sceSysmoduleLoadModule(int id) {
    assert(id == SCE_SYSMODULE_NET);
    obs.sysmod_loads++;
    return sim.sysmod_load_rc;
}

static int sceSysmoduleUnloadModule(int id) {
    assert(id == SCE_SYSMODULE_NET);
    obs.sysmod_unloads++;
    return 0;
}

static int sceNetInit(SceNetInitParam *p) {
    assert(p != NULL && p->memory != NULL && p->size > 0);
    obs.net_inits++;
    if (obs.net_inits == 1u) return sim.net_init_primary_rc;
    return sim.net_init_fallback_rc;
}

static int sceNetTerm(void) {
    obs.net_terms++;
    return 0;
}

static int sceNetCtlInit(void) {
    obs.netctl_inits++;
    return sim.netctl_init_rc;
}

static int sceNetCtlTerm(void) {
    obs.netctl_terms++;
    return 0;
}

static const synth_sample *current_sample(unsigned idx) {
    assert(sim.sample_count > 0u);
    if (idx < sim.sample_count) return &sim.samples[idx];
    return &sim.samples[sim.sample_count - 1u];
}

static int sceNetCtlInetGetState(int *state_out) {
    assert(state_out != NULL);
    const synth_sample *sp = current_sample(obs.state_calls++);
    if (sp->state_rc < 0) return sp->state_rc;
    *state_out = sp->state;
    return 0;
}

static int sceNetCtlInetGetInfo(int code, SceNetCtlInfo *info) {
    assert(info != NULL);
    assert(obs.state_calls > 0u);
    const synth_sample *sp = current_sample(obs.state_calls - 1u);
    if (code == SCE_NETCTL_INFO_GET_IP_ADDRESS) {
        obs.ip_calls++;
        if (sp->ip_rc < 0) return sp->ip_rc;
        wb_strcpy(info->ip_address, sizeof info->ip_address, sp->ip);
        return 0;
    }
    if (code == SCE_NETCTL_INFO_GET_NETMASK) {
        obs.mask_calls++;
        if (sp->mask_rc < 0) return sp->mask_rc;
        wb_strcpy(info->netmask, sizeof info->netmask, sp->mask);
        return 0;
    }
    assert(!"unexpected SceNetCtlInfo code");
    return -1;
}

static int wb_ssh_open(void *s, const char *ip, int port, const char (*peer)[16], int count) {
    assert(s == &g_ssh && ip != NULL && port == WB_PORT && peer != NULL && count == 1);
    obs.ssh_open_calls++;
    wb_strcpy(g_ssh.bound_ip, sizeof g_ssh.bound_ip, ip);
    g_ssh.bound_port = port;
    return WB_OK;
}

static void wb_boost_clocks(bool fast) { (void)fast; }
static bool wb_vita_exists(const char *p) { (void)p; return false; }
static void startup_mark(const char *s, int n) { (void)s; (void)n; }
static void wb_ssh_close_listener(void *s) { (void)s; }
static void wb_vita_payload_unload(void) {}
static void wb_ssh_shutdown(void *s) { (void)s; }
static void scePowerUnregisterCallback(int cb) { (void)cb; }
static void sceKernelDeleteCallback(int cb) { (void)cb; }
static void sceIoClose(int fd) { (void)fd; }
static void auth_end(int *m) { (void)m; }
static int inactive_screen(const char *label) {
    wb_strcpy(obs.screen_label, sizeof obs.screen_label, label ? label : "");
    return 0;
}
static void display_close(void) {}

#include "net_slice.inc"

static int run_startup_slice(void) {
    const char *reason = NULL;
    bool owner_exit_from_listener = false;
#include "bind_slice.inc"
    return 0;
#include "teardown_slice.inc"
}

static void set_sample(unsigned idx, int state_rc, int state, int ip_rc, const char *ip,
                       int mask_rc, const char *mask) {
    assert(idx < 64u);
    sim.samples[idx] = (synth_sample){
        .state_rc = state_rc,
        .state = state,
        .ip_rc = ip_rc,
        .mask_rc = mask_rc
    };
    wb_strcpy(sim.samples[idx].ip, sizeof sim.samples[idx].ip, ip ? ip : "");
    wb_strcpy(sim.samples[idx].mask, sizeof sim.samples[idx].mask, mask ? mask : "");
    if (idx + 1u > sim.sample_count) sim.sample_count = idx + 1u;
}

static void reset_defaults(void) {
    memset(&a, 0, sizeof a);
    memset(&g_ssh, 0, sizeof g_ssh);
    memset(&sim, 0, sizeof sim);
    memset(&obs, 0, sizeof obs);
    a.power_cb = -1;
    a.log = -1;
    wb_strcpy(a.ip, sizeof a.ip, "192.0.2.10");
    wb_strcpy(a.mask, sizeof a.mask, "255.255.255.0");
    wb_strcpy(a.peer[0], sizeof a.peer[0], "192.0.2.100");
    a.peer_count = 1;
    sim.sysmod_loaded = -1; /* unloaded initially by default */
    sim.sysmod_load_rc = 0;
    sim.net_init_primary_rc = 0;
    sim.net_init_fallback_rc = 0;
    sim.netctl_init_rc = 0;
    net_stop_reason = NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *scenario = argv[1];
    reset_defaults();

    if (!strcmp(scenario, "immediate-ready")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "immediate-custom-addr")) {
        sim.sysmod_loaded = SCE_SYSMODULE_LOADED;
        wb_strcpy(a.ip, sizeof a.ip, "10.42.0.77");
        wb_strcpy(a.mask, sizeof a.mask, "255.255.252.0");
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "10.42.0.77", 0, "255.255.252.0");
    } else if (!strcmp(scenario, "delayed-recovery-states")) {
        set_sample(0, 0, SCE_NETCTL_STATE_DISCONNECTED, 0, "", 0, "");
        set_sample(1, 0, SCE_NETCTL_STATE_DISCONNECTED, 0, "", 0, "");
        set_sample(2, 0, SCE_NETCTL_STATE_CONNECTING, 0, "", 0, "");
        set_sample(3, 0, SCE_NETCTL_STATE_CONNECTING, 0, "", 0, "");
        set_sample(4, 0, SCE_NETCTL_STATE_FINALIZING, 0, "", 0, "");
        set_sample(5, 0, SCE_NETCTL_STATE_FINALIZING, 0, "", 0, "");
        set_sample(6, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "delayed-recovery-transient-ip")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTING, 0, "", 0, "");
        set_sample(1, 0, SCE_NETCTL_STATE_CONNECTED, -2143215352, "", 0, ""); /* transient GetInfo error */
        set_sample(2, 0, SCE_NETCTL_STATE_CONNECTED, 0, "0.0.0.0", 0, "0.0.0.0");
        set_sample(3, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "delayed-recovery-last-attempt")) {
        for (unsigned i = 0; i < 40u; i++)
            set_sample(i, 0, SCE_NETCTL_STATE_CONNECTING, 0, "", 0, "");
        set_sample(40, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "mismatch-wrong-ip")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.150", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "mismatch-wrong-mask")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.0.0");
    } else if (!strcmp(scenario, "mismatch-both-wrong")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "10.0.0.25", 0, "255.0.0.0");
    } else if (!strcmp(scenario, "mismatch-prefix-ip")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.19", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "mismatch-empty-ip")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "link-never-connected")) {
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTING, 0, "", 0, "");
    } else if (!strcmp(scenario, "init-fail-sysmodule")) {
        sim.sysmod_load_rc = (int)0x80560002u;
    } else if (!strcmp(scenario, "init-fail-net-both-pools")) {
        sim.net_init_primary_rc = (int)0x80410104u;
        sim.net_init_fallback_rc = (int)0x80410104u;
    } else if (!strcmp(scenario, "init-fail-netctl")) {
        sim.netctl_init_rc = (int)0x80412102u;
    } else if (!strcmp(scenario, "init-fail-state-query")) {
        set_sample(0, (int)0x80412101u, 0, 0, "", 0, "");
    } else if (!strcmp(scenario, "init-fail-empty-expected-addr")) {
        a.ip[0] = '\0';
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else if (!strcmp(scenario, "init-pool-fallback-ok")) {
        sim.net_init_primary_rc = (int)0x80410104u;
        sim.net_init_fallback_rc = 0;
        set_sample(0, 0, SCE_NETCTL_STATE_CONNECTED, 0, "192.0.2.10", 0, "255.255.255.0");
    } else {
        return 2;
    }

    (void)run_startup_slice();
    const unsigned startup_state_calls = obs.state_calls;
    const bool rt_link = (obs.ssh_open_calls > 0u) ? private_link() : false;
    if (obs.ssh_open_calls > 0u) {
        /* Verify runtime private_link() also enforces exact IP and netmask equality. */
        synth_sample saved = sim.samples[sim.sample_count - 1u];
        wb_strcpy(sim.samples[sim.sample_count - 1u].ip, 16, "192.0.2.250");
        assert(!private_link());
        sim.samples[sim.sample_count - 1u] = saved;
        wb_strcpy(sim.samples[sim.sample_count - 1u].mask, 16, "255.0.0.0");
        assert(!private_link());
        sim.samples[sim.sample_count - 1u] = saved;
    }
    if (net_pool_raw) { free(net_pool_raw); net_pool_raw = NULL; }

    printf("{\"scenario\":\"%s\",\"ssh_open_calls\":%u,\"runtime_link_ok\":%d,"
           "\"state_calls\":%u,\"delays\":%u,\"elapsed_ms\":%" PRIu64 ","
           "\"sysmod_loads\":%u,\"sysmod_unloads\":%u,\"net_inits\":%u,\"net_terms\":%u,"
           "\"netctl_inits\":%u,\"netctl_terms\":%u,\"bound_ip\":\"%s\","
           "\"ready_log\":\"%s\",\"stop_log\":\"%s\",\"screen_label\":\"%s\"}\n",
           scenario, obs.ssh_open_calls, rt_link ? 1 : 0,
           startup_state_calls, obs.delays, obs.ms,
           obs.sysmod_loads, obs.sysmod_unloads, obs.net_inits, obs.net_terms,
           obs.netctl_inits, obs.netctl_terms, g_ssh.bound_ip,
           obs.ready_log, obs.stop_log, obs.screen_label);
    return 0;
}
