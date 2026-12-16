---
name: psvita-agent-terminal
description: >-
  Operate a PlayStation Vita running PS Vita Agent Terminal (Workbench 2.0 /
  INAP00018, 02.44+) from a PC terminal over paired, host-pinned SSH, Turbo
  SFTP, and the authenticated *main SceShell watchdog control plane (:2224) via
  tools/wb2.py. Use when downloading screenshots, frame-layer dumps, or logs in
  the background WITHOUT closing the running game (wb2.py wd ls / wd pull /
  wd pull-dir), waking the OLED display over SSH (screen-on / wake screen /
  wb2.py wake), waking/opening, switching, or closing apps with zero popups even
  while Agent Terminal is closed, inspecting running apps/battery/clocks/crashes/
  error logs, extending keepalive, recovering from C2-12828-1, stuck LiveArea
  modals (SHELL_MODAL_BLOCKED), or ux0: I/O faults with zero buttons, browsing
  or pulling Vita files, placing large app data/media into
  ux0:/data/<USER_TITLE>/ (put-data / app data-put), installing or hot-patching
  VPKs/eboots, running zero-popup closed-loop tests on cooperative or unmodified
  apps, or performing zero-button Workbench core updates.
---

# PS Vita Agent Terminal (`psvita-agent-terminal`)

Operate a PlayStation Vita running **PS Vita Agent Terminal (`INAP00018`, `02.44+`)** through the PC-side CLI `tools/wb2.py` over the owner's paired, host-pinned interactive SSH PTY (`:2222`), Turbo SFTP data plane, and the authenticated `*main` (`SceShell`) watchdog control plane (`:2224`, works even when `INAP00018` is closed). `02.44+` upgrades `SceShell` LiveArea modal recovery so **plain `wb2.py wd open` and `--auto-wake` automatically clear stuck LiveArea modals (`SHELL_MODAL_BLOCKED`, e.g. *"The following application will close."*) via zero-button `REBOOT_OPEN` whenever zero user apps are running (`apps=-`, zero risk to unsaved game progress; opt out with `--no-reboot-on-modal`)**, and adds on-device `*main` `SceShell` auto-recovery for legacy `OPEN` retries, building on `02.43`'s `4.5 s` `SHELL_MODAL_BLOCKED` detection + dual-terminal `SYS_NOTICE`, `02.42`'s **background read-only file listing & download while a game keeps running in foreground** (`wb2.py wd ls`, `wb2.py wd pull`, `wb2.py wd pull-dir --glob` over `:2224`, SHA-256 verified, ~1.6 MB/s, zero game interruption), `02.41`'s hardened single-slot SSH liveness (`SO_KEEPALIVE` + `SSH_MSG_IGNORE` zombie-session reclamation, `WB_KA_SLEEP_IDLE` instant wake on AC power, automatic `ALREADY_RUNNING` → `OPEN_FORCE` recovery), `02.40`'s direct SSH display wake (`screen-on` / `wake screen` / `wb2.py wake`), and `02.39`'s zero-popup app switching (`shell_launch=1`), live `C2-12828-1` coredump auto-recovery, dual-terminal system notices, RAM-cached `wake.key`, always-awake AC keepalive, multi-file `head`/`tail`, and persistent dual-sided error & connection-loss logging.

## Standing operational rules

1. **Always verify the pinned SSH host key on the PC side.** `tools/wb2.py` checks and prints `[WB2 PC-PIN VERIFIED]` in the PC terminal (never on the Vita OLED). Never disable host-key pinning, never use `AutoAddPolicy`, and never silently replace a host key.
2. **Never run parallel `wb2.py` commands.** The Vita SSH server is single-connection (`1` active slot). Always run `wb2.py` invocations sequentially and allow `~1–2 s` after a disconnect/handoff before reconnecting.
3. **Respect hard anti-brick & credential guardrails.** Never attempt raw shell/SFTP writes or deletes on `ux0:data/INAP00018/host.private`, `mac-public-pin.txt`, `ur0:/tai`, `INAP00018`/`INAP00019`, `NPXS*`, or `vs0:` system titles. Manage the watchdog strictly through `wb2.py watchdog ...`.
4. **Never claim installation or runtime success without a live device receipt.** A host test or compiled VPK is not hardware proof—require a live `wb2.py` JSON receipt showing the new `run` ID and verified status/verdict.
5. **Avoid unnecessary reboots.** Core self-updates (`wb2.py update`) and closed-loop tests (`wb2.py run-test`) require **zero physical buttons and zero system reboots**. A cold reboot (`wb2.py watchdog reboot`) is only needed once after installing or updating `ur0:tai/wb_watchdog.suprx` so `SceShell` (`*main`) loads it.

## Core workflows

### 1. Always-on watchdog control plane (works even when Agent Terminal is closed!)
```sh
# Inspect live running apps, battery, charging, clocks, uptime, and latest crash dump
python -B tools/wb2.py wd info
python -B tools/wb2.py wd ps

# Remotely open/switch to Vita Agent Workbench (INAP00018) and wait for verified SSH LISTENING (0 buttons, 0 popups)
# Automatically closes any other running user app before switching; in 02.44+, if a Sony LiveArea modal blocks launch while
# no game is running (apps=-), automatically clears it via zero-button REBOOT_OPEN (pass --no-reboot-on-modal to fail fast instead)
python -B tools/wb2.py wd open
python -B tools/wb2.py wd open --no-reboot-on-modal

# Launch or switch directly to any non-system user app from SceShell (0 popups — auto-closes previous app)
python -B tools/wb2.py wd launch <TITLE_ID>
python -B tools/wb2.py wd close <TITLE_ID>
python -B tools/wb2.py wd close-all
python -B tools/wb2.py wd screen-on

# Download screenshots, frame-layer dumps, or logs in the BACKGROUND WITHOUT CLOSING THE RUNNING GAME (02.42+)
# Read-only allowlist: ux0:/VITA-POC (alias /inbox), ux0:/picture, ux0:/data/<USER_TITLE> (blocks INAP00018/19/NPXS*/ur0:/vs0:)
python -B tools/wb2.py wd ls ux0:/picture/SCREENSHOT
python -B tools/wb2.py wd ls ux0:/data/<USER_TITLE>
python -B tools/wb2.py wd pull ux0:/VITA-POC/shot1.png out/shot1.png
python -B tools/wb2.py wd pull-dir ux0:/VITA-POC out/shots --glob "shot*"

# Keep Vita awake during multi-hour PC builds/asset generation (always-on while USB/AC powered; 0..12h on battery)
python -B tools/wb2.py wd keepalive --hours 6
python -B tools/wb2.py wd keepalive --hold --interval 300

# Zero-button cold reboot + auto-open INAP00018 (clears C2-12828-1, stuck modals, or ux0: I/O faults)
python -B tools/wb2.py wd reboot --open
python -B tools/wb2.py recover

# Wake Vita OLED display over SSH without dropping SSH (resets 15m idle_screen timer; optional :2224 fallback)
python -B tools/wb2.py wake
python -B tools/wb2.py status --wake
python -B tools/wb2.py exec "screen-on"   # alias: "wake screen"

# Transparently auto-wake INAP00018 before any SSH command if :2222 is closed
python -B tools/wb2.py --auto-wake status
```

### 2. Check Vita health, storage, and watchdog readiness
```sh
python -B tools/wb2.py status
python -B tools/wb2.py watchdog status
python -B tools/wb2.py apps
```
Confirm `ssh_listener=listening`, `foreground=ready`, `ux0:` free space, and `state=enabled config_valid=1 suprx_match=1 backup_present=1 wake_key=1 wake_port=2224`.

### 3. Run a zero-popup autonomous closed-loop app test (unmodified OR cooperative)
Works on **both** cooperative apps (`tools/wb_agent_sdk.h`) **and** 100% unmodified third-party/homebrew/game titles (including `+29 MiB RAM` `ATTRIBUTE2=12` games):

```sh
# Test an already-installed unmodified app for 10s with full watchdog diagnostics
python -B tools/wb2.py run-test <TITLE_ID> --duration 10 --diag --receipt out/test-receipt.json

# Hot-patch an eboot, run until completion marker or timeout, and pull logs from /inbox or ux0:/data/<TITLE>/
python -B tools/wb2.py run-test <TITLE_ID> \
  --eboot path/to/eboot.bin --ver 01.05 \
  --duration 30 \
  --done-grep ux0:/VITA-POC/app.log "TEST_PASS" \
  --clean-logs app.log \
  --logs ux0:/VITA-POC/app.log ux0:/data/<TITLE_ID>/internal.log \
  --out-dir out/logs --diag --receipt out/test-receipt.json

# Full VPK install + closed-loop run in one command
python -B tools/wb2.py run-test path/to/app.vpk --duration 20 --diag --receipt out/test-receipt.json
```
Verify the returned JSON receipt shows:
- `"physical_buttons_pressed": 0`
- `"test_result": { "verdict": "pass", "target_running": "0", "crash_dump": "-" }`
- In `"runner_diag"` (when `--diag` is passed): `ATTACHED mode=shell ... seen=1` and `TRIGGERED ... drc=0x00000000 urc=0x00000000`.

### 4. Deploy, patch, transfer, or inspect files without running a test
```sh
# Install any non-system user VPK
python -B tools/wb2.py install-vpk path/to/app.vpk

# Atomic eboot hot-patch (automatic backup + SHA-256 readback + rollback on SFO error)
python -B tools/wb2.py patch-eboot <TITLE_ID> path/to/eboot.bin --ver 01.05

# Upload & atomically place data/media (incl. large disc BINs, spaces & parentheses) into ux0:/data/<USER_TITLE>/
# Never requires VitaShell; preserves existing files/save/ untouched; blocks INAP00018/INAP00019/NPXS*/vs0
python -B tools/wb2.py put-data <TITLE_ID> local/file.bin --dest "Track 1 (Japan).bin" --overwrite --verify-sha

# Move an already-uploaded file from /inbox (or /inbox/<subdir>/) into ux0:/data/<USER_TITLE>/ in O(1) time (zero re-upload)
python -B tools/wb2.py exec 'app data-put <TITLE_ID> "/inbox/subdir/file.bin" "file.bin" --overwrite'

# Upload to writable /inbox (ux0:/VITA-POC) via Turbo SFTP + SHA-256 verify
python -B tools/wb2.py push local/file.bin remote_leaf.bin

# Download from /inbox OR from any readable Vita mount (/ux0, /ur0, /uma0, ux0:/data/<TITLE>/...)
python -B tools/wb2.py pull remote_leaf.bin local/file.bin
python -B tools/wb2.py pull-any ux0:/data/<TITLE_ID>/debug.log local/debug.log

# Run any WB_SHELL2 Linux-style command or pipeline over paired PTY
python -B tools/wb2.py exec "ls -lh /inbox && df -h"
python -B tools/wb2.py exec "cat /inbox/wb-watchdog-boot.log"

# Inspect persistent PS Vita & PC error logs, connection-loss logs, and C2-12828-1 / modal system notices
python -B tools/wb2.py err-log --tail 30
python -B tools/wb2.py err-log --pc-only --tail 20
python -B tools/wb2.py net-log --tail 30
python -B tools/wb2.py net-log --pc-only --tail 20
python -B tools/wb2.py sys-notice --tail 20
```

### 5. One-time universal watchdog & wake-key setup (`02.29+`)
Only required once per device (or after upgrading Workbench with a newer embedded `wb_watchdog.suprx`):
```sh
python -B tools/wb2.py watchdog enable   # installs ur0:tai/wb_watchdog.suprx + enrolls ~/.ssh/wb_wake.key
python -B tools/wb2.py watchdog reboot
```
After the cold reboot, `SceShell` loads `wb_watchdog.suprx` and brings `:2224` online automatically (~10–15 s after boot) with **no need to tap Workbench** — run `wb2.py wd info` or `wb2.py wd open` directly from the PC! To cleanly remove both the plugin and `wake.key` and restore `ur0:tai/config.txt`, run `wb2.py watchdog disable`.

### 6. Zero-button Workbench core self-update (`INAP00018`)
```sh
python -B tools/wb2.py update path/to/workbench_XXXX.vpk --receipt out/ACCEPTANCE.json
```
Uploads via Turbo SFTP, verifies WBQ2 stage (`TITLE_ID=INAP00018`, `APP_VER`, full SHA-256), triggers `INAP00019` atomic promote + automatic return to `SSH LISTENING` (`0` buttons), confirms the new `version`, `build`, and `run` ID, and cleans `/inbox`.

## Detailed references

Read these on demand when you need full command details, cooperative SDK integration, or recovery procedures:
- [cli-and-shell-reference.md](references/cli-and-shell-reference.md) — Every `wb2.py` subcommand/flag, `WB_SHELL2` built-ins, pipeline rules, and mount permissions.
- [closed-loop-testing.md](references/closed-loop-testing.md) — `*main` `SceShell` watchdog lifecycle, `tools/wb_agent_sdk.h` API, crash-dump diffing, and receipt diagnostics.
- [safety-and-recovery.md](references/safety-and-recovery.md) — Single-slot SSH retry behavior, SD2Vita memory-card popup handling, `ur0:tai/config.txt.wb-bak` rollback, and `.suprx` build guardrails.
