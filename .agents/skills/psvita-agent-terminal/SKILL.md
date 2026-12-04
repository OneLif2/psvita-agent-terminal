---
name: psvita-agent-terminal
description: >-
  Operate a PlayStation Vita running PS Vita Agent Terminal (Workbench 2.0 /
  INAP00018, 02.28+) from a PC terminal over paired, host-pinned SSH and Turbo
  SFTP via tools/wb2.py. Use when checking Vita health, browsing/pulling Vita
  files or crash dumps, installing or hot-patching VPKs/eboots, running
  zero-popup autonomous closed-loop tests on cooperative or unmodified apps,
  managing the *main SceShell watchdog, or performing zero-button Workbench
  core updates.
---

# PS Vita Agent Terminal (`psvita-agent-terminal`)

Operate a PlayStation Vita running **PS Vita Agent Terminal (`INAP00018`, `02.28+`)** through the PC-side CLI `tools/wb2.py` over the owner's paired, host-pinned interactive SSH PTY and Turbo SFTP data plane.

## Standing operational rules

1. **Always verify the pinned SSH host key on the PC side.** `tools/wb2.py` checks and prints `[WB2 PC-PIN VERIFIED]` in the PC terminal (never on the Vita OLED). Never disable host-key pinning, never use `AutoAddPolicy`, and never silently replace a host key.
2. **Never run parallel `wb2.py` commands.** The Vita SSH server is single-connection (`1` active slot). Always run `wb2.py` invocations sequentially and allow `~1–2 s` after a disconnect/handoff before reconnecting.
3. **Respect hard anti-brick & credential guardrails.** Never attempt raw shell/SFTP writes or deletes on `ux0:data/INAP00018/host.private`, `mac-public-pin.txt`, `ur0:/tai`, `INAP00018`/`INAP00019`, `NPXS*`, or `vs0:` system titles. Manage the watchdog strictly through `wb2.py watchdog ...`.
4. **Never claim installation or runtime success without a live device receipt.** A host test or compiled VPK is not hardware proof—require a live `wb2.py` JSON receipt showing the new `run` ID and verified status/verdict.
5. **Avoid unnecessary reboots.** Core self-updates (`wb2.py update`) and closed-loop tests (`wb2.py run-test`) require **zero physical buttons and zero system reboots**. A cold reboot (`wb2.py watchdog reboot`) is only needed once after installing or updating `ur0:tai/wb_watchdog.suprx` so `SceShell` (`*main`) loads it.

## Core workflows

### 1. Check Vita health, storage, and watchdog readiness
```sh
python -B tools/wb2.py status
python -B tools/wb2.py watchdog status
python -B tools/wb2.py apps
```
Confirm `ssh_listener=listening`, `foreground=ready`, `ux0:` free space, and (for testing unmodified apps) `state=enabled config_valid=1 suprx_match=1 backup_present=1`.

### 2. Run a zero-popup autonomous closed-loop app test (unmodified OR cooperative)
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

### 3. Deploy, patch, transfer, or inspect files without running a test
```sh
# Install any non-system user VPK
python -B tools/wb2.py install-vpk path/to/app.vpk

# Atomic eboot hot-patch (automatic backup + SHA-256 readback + rollback on SFO error)
python -B tools/wb2.py patch-eboot <TITLE_ID> path/to/eboot.bin --ver 01.05

# Upload to writable /inbox (ux0:/VITA-POC) via Turbo SFTP + SHA-256 verify
python -B tools/wb2.py push local/file.bin remote_leaf.bin

# Download from /inbox OR from any readable Vita mount (/ux0, /ur0, /uma0, ux0:/data/<TITLE>/...)
python -B tools/wb2.py pull remote_leaf.bin local/file.bin
python -B tools/wb2.py pull-any ux0:/data/<TITLE_ID>/debug.log local/debug.log

# Run any WB_SHELL2 Linux-style command or pipeline over paired PTY
python -B tools/wb2.py exec "ls -lh /inbox && df -h"
python -B tools/wb2.py exec "cat /inbox/wb-watchdog-boot.log"
```

### 4. One-time universal watchdog setup (`02.28+`)
Only required once per device (or after upgrading Workbench with a newer embedded `wb_watchdog.suprx`):
```sh
python -B tools/wb2.py watchdog enable
python -B tools/wb2.py watchdog reboot
```
Ask the owner to tap **Vita Agent Workbench** once after the cold reboot, then verify `BOOT ok mode=shell ver=02.28` via `wb2.py exec "cat /inbox/wb-watchdog-boot.log"`. To cleanly remove the plugin and restore `ur0:tai/config.txt`, run `wb2.py watchdog disable`.

### 5. Zero-button Workbench core self-update (`INAP00018`)
```sh
python -B tools/wb2.py update path/to/workbench_XXXX.vpk --receipt out/ACCEPTANCE.json
```
Uploads via Turbo SFTP, verifies WBQ2 stage (`TITLE_ID=INAP00018`, `APP_VER`, full SHA-256), triggers `INAP00019` atomic promote + automatic return to `SSH LISTENING` (`0` buttons), confirms the new `version`, `build`, and `run` ID, and cleans `/inbox`.

## Detailed references

Read these on demand when you need full command details, cooperative SDK integration, or recovery procedures:
- [cli-and-shell-reference.md](references/cli-and-shell-reference.md) — Every `wb2.py` subcommand/flag, `WB_SHELL2` built-ins, pipeline rules, and mount permissions.
- [closed-loop-testing.md](references/closed-loop-testing.md) — `*main` `SceShell` watchdog lifecycle, `tools/wb_agent_sdk.h` API, crash-dump diffing, and receipt diagnostics.
- [safety-and-recovery.md](references/safety-and-recovery.md) — Single-slot SSH retry behavior, SD2Vita memory-card popup handling, `ur0:tai/config.txt.wb-bak` rollback, and `.suprx` build guardrails.
