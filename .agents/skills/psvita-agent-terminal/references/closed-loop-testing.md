# Closed-Loop Testing & Diagnostics (`02.28+`)

PS Vita Agent Terminal supports **zero-button, zero-popup closed-loop app testing** in two seamlessly compatible modes.

## Mode 1: Universal Unmodified Apps (`*main` `SceShell` Watchdog)

No changes to the target app are required—works on stock homebrew, third-party tools, and `+29 MiB RAM` (`ATTRIBUTE2=12`) native games.

### How it works
1. `ur0:tai/wb_watchdog.suprx` (`8.2 KiB` compressed, zero taiHEN hooks) runs a quiet `16 KiB` background thread (`WbShellWd`) inside `SceShell` (`*main`).
2. When `wb2.py run-test` starts:
   - `INAP00018` snapshots `ux0:data/psp2core-*.psp2dmp`, writes `ux0:/VITA-POC/wb-test-job.txt`, launches the target via `sceAppMgrLaunchAppByUri(0x20000, "psgm:play?titleid=<TITLE>")`, and voluntarily exits so the target owns 100% of foreground RAM/CDRAM/GXM.
   - `WbShellWd` detects the job, waits up to `15 s` for `sceAppMgrGetIdByName` to see the target PID, and logs `ATTACHED mode=shell ...`.
   - Every `250 ms`, it checks for target self-exit, `wb-test-stop.txt`, `--done-file`, `--done-grep`, or monotonic `--duration` expiry (`sceKernelGetProcessTimeWide()`).
   - On trigger, `WbShellWd` removes the one-shot job file, calls `sceAppMgrDestroyAppByName(title)` from inside `SceShell` (**zero `"The following application will close"` popup**), waits for exit, and calls `sceAppMgrLaunchAppByUri(0x20000, "psgm:play?titleid=INAP00018")` to bring back `SSH LISTENING`.
3. `INAP00018` boots, diffs crash dumps, finalizes `app test-status`, and `wb2.py run-test` pulls all requested `--logs` and emits the JSON receipt.

### Checking watchdog health & traces
- Boot proof after cold reboot:
  ```sh
  python -B tools/wb2.py exec "cat /inbox/wb-watchdog-boot.log"
  # Expected: BOOT ok mode=shell ver=02.28
  ```
- Latest run trace (also embedded in `--diag` receipts):
  ```sh
  python -B tools/wb2.py exec "cat /inbox/wb-watchdog-last.log"
  # Expected:
  # ATTACHED mode=shell job=<id> title=<TITLE> seen=1 pid=0x<hex> duration_s=<N>
  # TRIGGERED job=<id> title=<TITLE> reason=<reason> elapsed_s=<N> drc=0x00000000 urc=0x00000000
  ```

### Interpreting `drc` and `urc`
- `drc=0x00000000`: `sceAppMgrDestroyAppByName()` succeeded cleanly.
- `urc=0x00000000`: `sceAppMgrLaunchAppByUri()` relaunched `INAP00018` cleanly (or `INAP00018` was already returning cooperatively).
- If `wb-watchdog-boot.log` is missing after reboot, verify `wb2.py watchdog status` (`config_enabled=1 suprx_match=1`), check `cat ur0:/tai/config.txt` for `ur0:tai/wb_watchdog.suprx` under `*main`, and ensure no overriding `ux0:/tai/config.txt` shadows `ur0:/tai/config.txt`.

## Mode 2: Cooperative Apps (`tools/wb_agent_sdk.h`)

For apps you control the source of, optionally include the single-header helper `tools/wb_agent_sdk.h` for deterministic early exit and synced telemetry (works with or without the `*main` watchdog):

- `wb_agent_logf(path, fmt, ...)` — append + `sceIoSyncByFd` so logs survive abrupt exit or crash.
- `wb_agent_mark_done(done_file, payload)` — write the completion marker watched by `--done-file`.
- `wb_agent_check_deadline(start_us, duration_s)` — check cooperative test deadline.
- `wb_agent_return_to_terminal()` — cooperatively relaunch `psgm:play?titleid=INAP00018` and exit.

When both cooperative return and `*main` watchdog are active, `WbShellWd` observes `!wd_title_running(title)` (`reason=target-exited`), waits `800 ms` for the app's own relaunch, and only calls `LaunchAppByUri` if `INAP00018` is not already running.

## Mode 3: Always-On Authenticated Watchdog Control Plane (`02.30+`, TCP `:2224`)

Even when `INAP00018` is closed, `wb_watchdog.suprx` (`WbShellWake` thread) exposes a fail-closed, mutual-HMAC (`WBWAKE1`) control plane inside `SceShell` on TCP port `2224`:
- **Enrollment:** `wb2.py watchdog enable` generates/reuses a 256-bit random key in `~/.ssh/wb_wake.key` and enrolls it over paired SSH into `ux0:data/INAP00018/wake.key` (protected from raw shell/SFTP reads). If `wake.key` is missing, `:2224` stays closed.
- **Zero-popup App 1 → App 2 switching:** Every `OPEN` and `LAUNCH:<TITLE>` enumerates running non-system user apps via `sceAppMgrGetRunningAppIdListForShell`, cleanly destroys any other running app via `sceAppMgrDestroyAppByName()`, waits until exit + `350 ms` settle, and only then launches the target app (preventing Sony's *"The following application will close"* popup). `--force` additionally restarts the target if it is already running.
- **Verbs:** `OPEN`, `OPEN_FORCE`, `LAUNCH:<TITLE>`, `LAUNCH_FORCE:<TITLE>`, `CLOSE:<TITLE>`, `CLOSE_ALL`, `PS`, `INFO`, `SCREEN_ON`. Rejects `NPXS*` and `INAP00019`.
- **Mutual Auth:** Server sends `WBWAKE1 CHALLENGE <32-hex-nonce>`, verifies client HMAC-SHA256 in constant time, and returns `proof=<32-hex>` HMAC-SHA256 so the PC verifies the Vita's identity before trusting the reply.
- **Boot marker:** `/inbox/wb-watchdog-boot.log` contains both `BOOT ok mode=shell ver=02.30` and `WAKE_LISTEN port=2224 ver=02.30`.

## Crash Detection

`INAP00018` records the newest `ux0:data/psp2core-*.psp2dmp` before launch and checks again upon return. If a new dump appeared during the test window, `test_result.verdict` reports `"crash"` with `crash_dump` set to the dump filename, which you can inspect or pull via `wb2.py pull-any ux0:/data/<dump_name> local/<dump_name>`.
