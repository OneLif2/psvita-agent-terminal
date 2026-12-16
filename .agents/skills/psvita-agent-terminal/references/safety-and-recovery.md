# Safety, Recovery & Troubleshooting

## 1. Single-Slot SSH Server & Reconnect Timing

- The Vita SSH server handles **one authenticated connection at a time**.
- Never launch two `wb2.py` processes concurrently—doing so produces `Error reading SSH protocol banner` or `SSHException: No existing session`.
- Immediately after `wb2.py run-test` or `wb2.py update` closes its session, wait `1–2 s` before issuing the next `wb2.py` command if a fast back-to-back call sees banner EOF.
- Always run `wb2.py` sequentially (`;` in PowerShell, `&&` in POSIX shells).

## 2. Host-Key Pinning & Credential Guardrails

- Configure your local device IP, owner SSH key, and pinned host SHA-256 fingerprint locally; never commit real keys, host fingerprints, or LAN IPs to public repositories.
- Protected paths/titles are enforced on-device by `INAP00018`:
  - `ux0:data/INAP00018/host.private`, `mac-public-pin.txt`
  - Raw shell/SFTP writes to `ur0:/tai`
  - App directories `INAP00018`, `INAP00019`, all `NPXS*`, and `vs0:` titles
- Only `app watchdog enable|disable` (over paired interactive PTY) may atomically edit the single `ur0:tai/wb_watchdog.suprx` line under `*main`, and it permanently preserves an untouched `ur0:tai/config.txt.wb-bak` on first enable.

## 3. SD2Vita Memory-Card Popup ("To use the memory card, you must restart this system")

- On SD2Vita + YAMT devices, Sony's OS occasionally displays *"To use the memory card, you must restart this system. Do you want to restart now? [No / Yes]"* after idle/sleep or if an official Sony memory card in the bottom slot momentarily reconnects.
- **Tap `No`** when `ux0:` is already mounted and `Vita Agent Workbench` is listening on SSH—restarting is unnecessary.
- **Never tap Format** on any memory-card prompt.
- To verify health after tapping `No`, run `python -B tools/wb2.py status` and confirm `ux0:` reports the expected SD2Vita capacity.

## 4. Watchdog Rollback & Disabling

- Clean disable over SSH:
  ```sh
  python -B tools/wb2.py watchdog disable
  ```
  Removes `ur0:tai/wb_watchdog.suprx` and strips its `*main` line from `ur0:tai/config.txt`, restoring exact original bytes and line endings (LF or CRLF).
- Emergency hardware bypass (no SSH required): hold **L** during cold boot to skip taiHEN plugins, or restore `ur0:tai/config.txt.wb-bak` via VitaShell.

## 5. Building `wb_watchdog.suprx` (if modifying the watchdog)

Keep these proven Vita `SceShell` (`*main`) requirements intact:
- **Zero `SceRtcUser` imports:** `SceRtcUser` is not loaded at `*main` plugin init time; hard-linking `-lSceRtc_stub` causes `SceKernelModulemgr` to silently reject the module before `module_start` runs. Use `sceKernelGetProcessTimeWide()` from `SceLibKernel` instead.
- **Weak dynamic stubs:** Link `-lSceAppMgr_stub_weak -lSceNet_stub_weak -lSceNetCtl_stub_weak -lScePower_stub_weak -lSceProcessmgr_stub_weak -lSceSysmodule_stub -lSceIofilemgr_stub -lSceLibKernel_stub`. Never call `sceNetTerm()` inside `SceShell` (`*main`).
- **No `-s` flag on `vita-make-fself`:** Use `vita-make-fself -c` (`authid 0x2f00000000000001`, compressed); `-s` (`0x2f00000000000002`) restricts permissions and breaks plugin loading.
- **Use `-e watchdog.yml` with `vita-elf-create`:** Avoid `vita-elf-create -m ...` on Windows VitaSDK builds (known heap UAF bug in `-m`).
- **Keep `-nostartfiles -fno-builtin -fno-tree-loop-distribute-patterns`:** Prevents `R_ARM_JUMP_SLOT` libc PLT relocations that `vita-elf-create` rejects.

## 6. System-Wide 2-Hour Keepalive & Sleep/Unlock Recovery (`02.33+`)

- **System-wide `< 2 hours` keepalive (`INAP00018` + `*main` `SceShell`):** Both Workbench (`source/wb_sleep_keepalive.h`, plus `wb_op_progress` / `wb_sftp_pace` / VPK install loops) and `*main` `wb_watchdog.suprx` (`source/wb_watchdog_core.h`, `ka=1` in `wb2.py wd info`) keep `SCE_KERNEL_POWER_TICK_DISABLE_AUTO_SUSPEND` active for up to **2 hours** of inactivity so neither large VPK upload/verify/install nor unattended game runs trigger standby. Active closed-loop tests (`wd_run_active_job`) and `wd screen-on` also tick `SCE_KERNEL_POWER_TICK_DEFAULT` so the display stays lit and the OS standby timer resets.
- **Manual Sleep → Unlock (or transient Wi-Fi drop):** Workbench detects suspend/resume via `ScePower` callback flags, RTC wall-clock jumps (`>= 5 s`), and Wi-Fi / dead-socket checks, tears down the stale `:2222` socket (`RECONNECTING WIFI...`), waits for `SceNetCtl` re-association, and cleanly re-binds `:2222` (`SO_REUSEADDR = 1`) back to `AGENT MODE READY` without ever stopping into `NETWORK LOST` or `SSH ERROR`. The `*main` watchdog (`:2224`) likewise re-binds on non-`EWOULDBLOCK` / non-`EINTR` `sceNetAccept` errors and starts a fresh 2-hour keepalive window on Wi-Fi reconnect.
- **Idle `>= 2 hours` with no SSH/SFTP session, no `:2224` RPC, no active job, and no local input:** Both `INAP00018` (`SLEEP IDLE (>2H)`) and `*main` `wb_watchdog.suprx` release `DISABLE_AUTO_SUSPEND` (and `INAP00018` closes `:2222`) so the Vita can sleep and disconnect Wi-Fi to save battery. Any later unlock or local input immediately resets the 2-hour window and recovers `:2222`.

## 7. Persistent Connection-Loss Logging (`02.34+`)

- **On PS Vita (`ux0:/VITA-POC/wb-net-loss.log`, 64 KiB rotation to `wb-net-loss.prev.log`):**
  - Append-only and synced (`sceIoSyncByFd`), surviving app restarts, sleep/unlock, and system reboots.
  - Written by both `INAP00018` (`NET_LOSS` / `NET_RECOVERED` with `reason`, `netctl`, `pwr`, `rtc_jump_ms`, `bat`, `chg`, `idle_ms`, `down_ms`, `recoveries`) and `*main` `SceShell` `wb_watchdog.suprx` (`WD_NET_LOSS` / `WD_NET_RECOVERED` even when `INAP00018` is closed or a game is running).
- **On PC (`logs/wb-connection-loss.jsonl`, overridable via `WB_NET_LOG`):**
  - Automatically records any `wb2.py` connection error (`TimeoutError`, `ConnectionRefusedError`, `ConnectionResetError`, `SSHException`, etc.) with UTC/local timestamps, command, host, port, error details, and a quick `:2224` reachability probe when `:2222` fails.
- **Inspecting or pulling logs:**
  ```sh
  python -B tools/wb2.py net-log --tail 30
  python -B tools/wb2.py net-log --pull out/vita-net-loss.log
  python -B tools/wb2.py net-log --pc-only   # works even while Vita is offline
  ```

## 8. Zero-Popup Switching & `shell_launch=1` Handoff (`02.35+`)

- Before any `wd open`, `wd launch`, or closed-loop `run-test` return, `*main` `SceShell` (`wb_watchdog.suprx`) drains `sceAppMgrGetRunningAppIdListForShell()` to `0` non-target user apps (retrying `sceAppMgrDestroyAppByName()` up to `10 s` for suspended `+29 MiB` games), waits a full `1800 ms` (`02.43+`, increased from `1200 ms`) for Sony's LiveArea card + extended-memory teardown, and fails closed with `ERR BUSY_APP_STILL_RUNNING` rather than firing `sceAppMgrLaunchAppByUri()` into a still-open app.
- For `wb2.py run-test` when `02.35+` watchdog is booted (`BOOT ok mode=shell ver=02.35+`), `INAP00018` writes `shell_launch=1` (`runner=watchdog-shell-launch`) and exits cleanly *before* `SceShell` launches the target game, eliminating the launch-side *"The following application will close: Vita Agent Workbench"* race completely.

## 9. `C2-12828-1` Auto-Recovery, `ux0:` I/O Fault Resilience, AC Keepalive & Error Logging (`02.36–02.39+`)

- **Live `C2-12828-1` detection & zero-button recovery (`02.36+`):** `wd info` reports `cd_state`, `cd_prog`, `cd_done`, and `modal=C2-12828-1|none` via `sceAppMgrGetCoredumpStateForShell`. During closed-loop tests, `wd_run_active_job()` waits for core-dump completion (`.psp2dmp`, never `.tmp`), records `SYS_NOTICE` to `ux0:/VITA-POC/wb-system-notice.log`, and performs a one-shot cold reset + auto-open (`wb-auto-open.txt`) back to `INAP00018`. Both the PS Vita OLED terminal and PC CLI (`wb2.py status`, `wb2.py sys-notice`) print `C2-12828-1` and *"The following application will close"* alerts immediately.
- **RAM-cached `wake.key` & `wb2.py recover` (`02.37+`):** `*main` `SceShell` caches `wake.key` in RAM once loaded so a transient or system-wide `ux0:` `sceIoOpen` fault never closes `:2224` (still fails closed immediately on `0x80010002 ENOENT`). `wd info` exposes `ux0_rc=0x%08X` and `key_cached=0|1`; `app watchdog status` probes `ux0:/` (`ux0_io=ok|err`); SFTP uploads report `io-error` (`WB_SFTP_FAILURE`) instead of misleading `not permitted`; `ERR no-payload` includes `load_rc=0x%08X`. Run `wb2.py recover` to automatically detect `ux0_rc != 0`, `ux0_io=err`, `standing=unknown`, or `C2-12828-1` and recover via `:2224` `REBOOT_OPEN` (or `:2222` `app watchdog reboot` + `:2224` `OPEN`) with zero physical buttons.
- **Always-awake on USB/AC power & `wd keepalive` (`02.38+`):** Both `*main` `SceShell` and `INAP00018` check `scePowerIsPowerOnline()` (even at `100%` full charge where `chg=0`) and hold `DISABLE_AUTO_SUSPEND` indefinitely while plugged in (`pwr_online=1`, `ka_rem_s=inf`). Unplugged, keepalive defaults to 2 hours (extendable up to 12 hours via `wb2.py wd keepalive --hours H` or `--hold`), resets automatically on user-app transitions, and releases at `<=15%` battery to prevent draining flat.
- **Zero false `sleep-unlock` teardowns & persistent dual-sided error log (`02.39+`):** `INAP00018` uses monotonic-aware sleep-gap detection (`(rtc_delta - mono_delta) >= 5s`) and exact `ScePowerCallbackType` hardware suspend/resume bits (`0x00070600`, ignoring initial `0x1080` boot callbacks and 15-minute `APP_SUSPEND`/`APP_RESUMING` OLED-off callbacks) so long `sha256sum`/`install-vpk`/SFTP transfers never tear down `:2222`. Every Vita-side command/watchdog error is logged to `ux0:/VITA-POC/wb-err.log` (64 KiB rotating) and every PC-side error to `logs/wb-errors.jsonl` — inspect both via `wb2.py err-log --tail 30`.

## 10. Remote SSH Display Wake & Sony Lock Screen Overlay (`02.40+`)

- **Direct SSH paired-PTY display wake (`screen-on` / `wake screen` / `wb2.py wake`):** Calls `sceKernelPowerTick(DEFAULT | DISABLE_AUTO_SUSPEND | DISABLE_OLED_OFF)` and `scePowerRequestDisplayOn()` directly from `INAP00018`, resets Workbench's 15-minute `idle_screen` timer for a fresh lit window without dropping SSH, redraws the OLED terminal, and reports live `overlay` and `foreground` status.
- **PC CLI (`wb2.py wake` / `wb2.py status --wake`):** Runs SSH `screen-on` first (zero disconnect); if `:2222` is closed or `overlay=yes` persists, escalates to `:2224` `SCREEN_ON` + `OPEN` (or `OPEN_FORCE` with `--force`) and returns a structured JSON receipt with `ready`, `overlay`, `foreground`, and `focus_reason`.
- **Sony `SceShell` Lock Screen peel caveat:** All `wb2.py` resilient-mode operations (`exec`, `push`, `pull`, `update`, `install-vpk`, `patch-eboot`, `run-test`, `wd launch`) work even while `overlay=yes`. However, Sony's `SceShell` exposes no official SDK API to dismiss its hardware Lock Screen curtain after a cold reboot or display-off standby (and Workbench deliberately never injects fake touch/button input). If an external preflight script strictly requires `overlay=no foreground=ready` across reboots or 15-minute display-off events, either peel the Lock Screen once or install a standalone `*main` `nolockscreen.suprx` plugin in `ur0:tai/config.txt`.

## 11. Single-Slot SSH Liveness & Automatic Recovery When `wb_running=1` (`02.41+`)

- **Zombie / half-open session reclamation (`wb_ssh.c`):** `INAP00018` enables `SO_KEEPALIVE` on accepted client sockets and sends an RFC 4253 `SSH_MSG_IGNORE` liveness probe every `30 s` while idle (or after `3 s` of silence when a new peer is pending on `:2222`). Live peers silently ignore it; dead/half-open peers immediately trigger TCP `RST` / error and free the single SSH slot instead of causing subsequent SSH handshake timeouts.
- **Instant wake from `WB_KA_SLEEP_IDLE` on AC/USB power (`wb_sleep_keepalive.h`):** Plugging in USB/AC power (`pwr_online=1`) immediately transitions `INAP00018` out of 2-hour battery sleep-idle and re-opens `:2222`, and power bit `0x00000080` (emitted by Sony on 15m/35m OLED/battery callbacks with `rtc_jump_ms=0`) no longer triggers false `sleep-unlock` teardowns.
- **Zero raw `:2222` probe sockets & automatic `OPEN_FORCE` escalation (`wb2.py`):** `wd open` and `--auto-wake` never open raw TCP probe sockets to `:2222` (which previously raced single-slot KEX), apply a bounded 1-retry pre-auth backoff on transient `SSHException` (never retrying `TrustRefused`), and automatically escalate `ALREADY_RUNNING` → `OPEN_FORCE` (and use `OPEN_FORCE` in `wb2.py recover` when `wb_running=1` with unreachable `:2222`) to cleanly recover a wedged Workbench in ~9 s with **zero physical buttons and zero cold reboot**.

## 12. Background Mid-Game Read-Only File Listing & Download (`02.42+`)

- **Never close the user's running game just to fetch screenshots, frame-layer dumps, or logs:** `wb_watchdog.suprx` (`02.42+`, TCP `:2224`) supports mutually HMAC-SHA256 authenticated read-only `LS:<PATH>` and `GET:<PATH>` via `wb2.py wd ls`, `wb2.py wd pull`, and `wb2.py wd pull-dir --glob` while the foreground game continues running uninterrupted (0 bytes of game RAM used; `8 KiB` BSS streaming in `SceShell` with `1 ms` yield every `64 KiB` and end-to-end SHA-256 verification).
- **Strict on-device read-only allowlist:** Only `ux0:/VITA-POC` (`/inbox`), `ux0:/picture`, and `ux0:/data/<USER_TITLE>` are readable (max `64 MiB` per file, up to `128` entries per `LS`). `INAP00018`, `INAP00019`, `INAP00021`, `INAP00022`, `NPXS*`, `ux0:/data` root, `ur0:`, `vs0:`, `..` traversal, and credential filenames (`host.private`, `wake.key`, `mac-public-pin`) are strictly rejected on-device.

## 13. `SceShell` LiveArea Modal Blocking Detection & Automatic Zero-Button Clearing (`02.43–02.44+`)

- **Why Sony's LiveArea modal ("The following application will close.") silently stalls `OPEN`:** Sony's Vita OS / VitaSDK exposes **no** API to read raw `SceShell` modal text (only `sceAppMgrGetCoredumpStateForShell` for `C2-12828-1`), and Workbench deliberately **never injects fake touch/button presses** (`SceCtrl`/`SceTouch` UI automation is disallowed). When a LiveArea modal is on screen, `sceAppMgrLaunchAppByUri()` still returns `0`, yet the target app never spawns (`wb_running=0`).
- **Fast `4.5 s` behavioral detection inside `*main` `SceShell` (`wb_watchdog.suprx`):** Every `OPEN`/`LAUNCH` (`urc == 0`) arms `wb_wd_launch_watch`. If the target app still has not appeared after `4.5 s`, `*main` immediately exposes `modal=SHELL_MODAL_BLOCKED` in `wd info`, writes `SYS_NOTICE kind=SHELL_MODAL_BLOCKED` to `ux0:/VITA-POC/wb-system-notice.log` (printed on both the Vita OLED and PC CLI), and logs `wd-launch-stalled` to `wb-err.log`. Auto-clears as soon as the target or any app runs.
- **Automatic zero-button clearing on plain `wd open` & `--auto-wake` (`02.44+`):**
  - `wb2.py wd open` (and `--auto-wake`) polls `:2224` `INFO` for up to `6 s` after `OK LAUNCHED` (and pre-checks `modal=SHELL_MODAL_BLOCKED`). Whenever `INAP00018` is blocked by a LiveArea modal **and zero user apps are running (`apps=-` / `count=0`, guaranteeing zero unsaved game loss)**, it **automatically runs zero-button `REBOOT_OPEN`** (`recovered_from_modal=true`, ~35 s total, `0` buttons) to clear the stuck modal and return straight to verified `SSH LISTENING`. Pass `--no-reboot-on-modal` to fail fast at `6 s` without rebooting.
  - **Game-safety guardrail:** If any foreground user app is still running (`count > 0`), `wb2.py wd open` refuses to auto-reboot unless `--reboot-on-modal` is explicitly passed.
  - **On-device legacy-caller self-healing (`wb_wd_lw_should_auto_reboot_on_open`):** Even if an older `v2.41–v2.43` `wb2.py` sends a second `OPEN` after `SHELL_MODAL_BLOCKED` is set (and `running_count == 0`, `!job_active`, `!cd_active`), `*main` `wb_watchdog.suprx` replies `OK LAUNCHED ... auto_reboot=1` and executes one-shot `REBOOT_OPEN` so legacy callers recover automatically too.
  - `wb2.py recover` likewise escalates stalled `OPEN` / `modal=SHELL_MODAL_BLOCKED` directly to zero-button `REBOOT_OPEN`.
