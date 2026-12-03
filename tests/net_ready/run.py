"""Isolated host-only tests for ordinary startup Wi-Fi readiness using synthetic inputs only.

Extracts the actual network setup, SSH bind gate, and stop/teardown slices from
v2.24/source/vita_ssh_status.c (+ wb_net_ready.h), compiles with GCC (-Wall -Wextra -Werror),
and verifies:
  1. Immediately ready (expected IP + expected mask on sample 1),
  2. Delayed recovery with the expected IP/mask,
  3. Persistent mismatch (expected-address check intact; never binds on wrong IP/mask),
  4. Fatal initialization error (sysmodule, sceNetInit, sceNetCtlInit, state query, bad config).
No hardware, sockets, watchdog, instrumentation, permission changes, or Vita access.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_SRC = HERE.parents[1] / "source"


def extract(body: str, start_anchor: str, end_anchor: str) -> str:
    s = body.index(start_anchor)
    e = body.index(end_anchor, s)
    return body[s:e]


EXPECTED = {
    # 1. Immediately ready
    "immediate-ready": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "state_calls": 1,
        "delays": 0,
        "elapsed_ms": 0,
        "bound_ip": "192.0.2.10",
        "ready_log": "NET READY OK mode=immediate attempts=1 elapsed_ms=0",
        "stop_log": "",
        "screen_label": "",
    },
    "immediate-custom-addr": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "state_calls": 1,
        "delays": 0,
        "elapsed_ms": 0,
        "sysmod_loads": 0,
        "bound_ip": "10.42.0.77",
        "ready_log": "NET READY OK mode=immediate attempts=1 elapsed_ms=0",
        "stop_log": "",
        "screen_label": "",
    },
    # 2. Delayed recovery with expected IP/mask
    "delayed-recovery-states": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "state_calls": 7,
        "delays": 6,
        "elapsed_ms": 1500,
        "bound_ip": "192.0.2.10",
        "ready_log": "NET READY OK mode=recovered attempts=7 elapsed_ms=1500",
        "stop_log": "",
        "screen_label": "",
    },
    "delayed-recovery-transient-ip": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "state_calls": 4,
        "delays": 3,
        "elapsed_ms": 750,
        "bound_ip": "192.0.2.10",
        "ready_log": "NET READY OK mode=recovered attempts=4 elapsed_ms=750",
        "stop_log": "",
        "screen_label": "",
    },
    "delayed-recovery-last-attempt": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "bound_ip": "192.0.2.10",
        "ready_log": "NET READY OK mode=recovered attempts=41 elapsed_ms=10000",
        "stop_log": "",
        "screen_label": "",
    },
    # 3. Persistent mismatch (expected-address check intact!) + link timeout
    "mismatch-wrong-ip": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "netctl_terms": 1,
        "net_terms": 1,
        "sysmod_unloads": 1,
        "ready_log": "NET READY FAIL kind=address-mismatch attempts=41 elapsed_ms=10000 state=3 ip_match=0 mask_match=1",
        "stop_log": "LAN ADDRESS MISMATCH",
        "screen_label": "LAN ADDRESS MISMATCH",
    },
    "mismatch-wrong-mask": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "netctl_terms": 1,
        "net_terms": 1,
        "sysmod_unloads": 1,
        "ready_log": "NET READY FAIL kind=address-mismatch attempts=41 elapsed_ms=10000 state=3 ip_match=1 mask_match=0",
        "stop_log": "LAN ADDRESS MISMATCH",
        "screen_label": "LAN ADDRESS MISMATCH",
    },
    "mismatch-both-wrong": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "ready_log": "NET READY FAIL kind=address-mismatch attempts=41 elapsed_ms=10000 state=3 ip_match=0 mask_match=0",
        "stop_log": "LAN ADDRESS MISMATCH",
        "screen_label": "LAN ADDRESS MISMATCH",
    },
    "mismatch-prefix-ip": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "ready_log": "NET READY FAIL kind=address-mismatch attempts=41 elapsed_ms=10000 state=3 ip_match=0 mask_match=1",
        "stop_log": "LAN ADDRESS MISMATCH",
        "screen_label": "LAN ADDRESS MISMATCH",
    },
    "mismatch-empty-ip": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "ready_log": "NET READY FAIL kind=address-mismatch attempts=41 elapsed_ms=10000 state=3 ip_match=0 mask_match=1",
        "stop_log": "LAN ADDRESS MISMATCH",
        "screen_label": "LAN ADDRESS MISMATCH",
    },
    "link-never-connected": {
        "ssh_open_calls": 0,
        "runtime_link_ok": 0,
        "state_calls": 41,
        "delays": 40,
        "elapsed_ms": 10000,
        "netctl_terms": 1,
        "net_terms": 1,
        "sysmod_unloads": 1,
        "ready_log": "NET READY FAIL kind=link-timeout attempts=41 elapsed_ms=10000 state=1",
        "stop_log": "LAN ADDRESS NOT READY",
        "screen_label": "LAN ADDRESS NOT READY",
    },
    # 4. Fatal initialization error (+ pool fallback boundary)
    "init-fail-sysmodule": {
        "ssh_open_calls": 0,
        "state_calls": 0,
        "delays": 0,
        "elapsed_ms": 0,
        "sysmod_loads": 1,
        "sysmod_unloads": 0,
        "net_inits": 0,
        "net_terms": 0,
        "netctl_inits": 0,
        "netctl_terms": 0,
        "ready_log": "NET READY FAIL kind=init step=sysmodule rc=0x80560002",
        "stop_log": "NET INIT FAILED",
        "screen_label": "NET INIT FAILED",
    },
    "init-fail-net-both-pools": {
        "ssh_open_calls": 0,
        "state_calls": 0,
        "delays": 0,
        "elapsed_ms": 0,
        "sysmod_loads": 1,
        "sysmod_unloads": 1,
        "net_inits": 2,
        "net_terms": 0,
        "netctl_inits": 0,
        "netctl_terms": 0,
        "ready_log": "NET READY FAIL kind=init step=net-init rc=0x80410104",
        "stop_log": "NET INIT FAILED",
        "screen_label": "NET INIT FAILED",
    },
    "init-fail-netctl": {
        "ssh_open_calls": 0,
        "state_calls": 0,
        "delays": 0,
        "elapsed_ms": 0,
        "sysmod_loads": 1,
        "sysmod_unloads": 1,
        "net_inits": 1,
        "net_terms": 1,
        "netctl_inits": 1,
        "netctl_terms": 0,
        "ready_log": "NET READY FAIL kind=init step=netctl-init rc=0x80412102",
        "stop_log": "NET INIT FAILED",
        "screen_label": "NET INIT FAILED",
    },
    "init-fail-state-query": {
        "ssh_open_calls": 0,
        "state_calls": 1,
        "delays": 0,
        "elapsed_ms": 0,
        "netctl_terms": 1,
        "net_terms": 1,
        "sysmod_unloads": 1,
        "ready_log": "NET READY FAIL kind=init step=netctl-state rc=0x80412101",
        "stop_log": "NET INIT FAILED",
        "screen_label": "NET INIT FAILED",
    },
    "init-fail-empty-expected-addr": {
        "ssh_open_calls": 0,
        "state_calls": 0,
        "delays": 0,
        "elapsed_ms": 0,
        "netctl_terms": 1,
        "net_terms": 1,
        "sysmod_unloads": 1,
        "ready_log": "NET READY FAIL kind=init step=expected-addr rc=0xFFFFFFFF",
        "stop_log": "NET INIT FAILED",
        "screen_label": "NET INIT FAILED",
    },
    "init-pool-fallback-ok": {
        "ssh_open_calls": 1,
        "runtime_link_ok": 1,
        "net_inits": 2,
        "state_calls": 1,
        "delays": 0,
        "elapsed_ms": 0,
        "ready_log": "NET READY OK mode=immediate attempts=1 elapsed_ms=0",
        "stop_log": "",
        "screen_label": "",
    },
}


def find_gcc() -> str:
    g = shutil.which("gcc")
    if g:
        return g
    winlibs = Path(
        r"C:\Users\USER\AppData\Local\Microsoft\WinGet\Packages"
        r"\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe"
        r"\mingw64\bin\gcc.exe"
    )
    if winlibs.is_file():
        return str(winlibs)
    raise RuntimeError("gcc not found on host PATH")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=Path, default=DEFAULT_SRC)
    args = ap.parse_args()

    src = args.source.resolve()
    text = (src / "vita_ssh_status.c").read_text(encoding="utf-8")

    net_slice = extract(text, "/* ---- network ---- */", "/* ---- configuration files ---- */")
    bind_slice = extract(
        text,
        '    if (!net_setup()) { reason = "LAN ADDRESS NOT READY"; goto out; }',
        "    if(remote_start)remote_start_installed_audit();",
    )
    teardown_slice = extract(text, "out:\n", "}\n\nstatic uint64_t op_xfer_t0")

    assert "wb_net_addr_matches(" in net_slice and "wb_net_wait_ready(" in net_slice
    assert "wb_ssh_open(" in bind_slice

    gcc = find_gcc()
    with tempfile.TemporaryDirectory(prefix="wb-net-ready-") as scratch:
        tmp = Path(scratch)
        (tmp / "net_slice.inc").write_text(net_slice, encoding="utf-8")
        (tmp / "bind_slice.inc").write_text(bind_slice, encoding="utf-8")
        (tmp / "teardown_slice.inc").write_text(teardown_slice, encoding="utf-8")
        exe = tmp / ("net_ready_probe.exe" if os.name == "nt" else "net_ready_probe")

        cmd = [
            gcc,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{src}",
            f"-I{tmp}",
            str(HERE / "fixture.c"),
            str(src / "wb_str.c"),
            "-o",
            str(exe),
        ]
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if comp.returncode != 0:
            sys.stderr.write(comp.stderr or comp.stdout)
            return 1

        for scenario, exp in EXPECTED.items():
            proc = subprocess.run([str(exe), scenario], capture_output=True, text=True, timeout=10)
            if proc.returncode != 0 or proc.stderr:
                raise RuntimeError(f"{scenario}: rc={proc.returncode} stderr={proc.stderr!r}")
            actual = json.loads(proc.stdout)
            for k, v in exp.items():
                if actual.get(k) != v:
                    raise AssertionError(
                        f"{scenario}: field {k!r} expected {v!r}, got {actual.get(k)!r} (full={actual})"
                    )
            print(
                f"  [OK] {scenario}: ssh_open={actual['ssh_open_calls']} "
                f"attempts={actual['state_calls']} delays={actual['delays']} "
                f"log={actual['ready_log']!r}"
                + (f" stop={actual['stop_log']!r}" if actual["stop_log"] else "")
            )

    print(
        f"PASS {len(EXPECTED)}/{len(EXPECTED)} synthetic startup Wi-Fi readiness cases "
        "(immediate, delayed recovery, persistent mismatch, fatal init error; expected-address check intact)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
