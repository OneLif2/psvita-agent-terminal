# CLI & Shell Reference (`tools/wb2.py` + `WB_SHELL2`)

## `tools/wb2.py` Subcommands

All commands verify the pinned Vita SSH host key on the PC side before authenticating and print `[WB2 PC-PIN VERIFIED]` in the PC terminal. Run commands **sequentially** (the Vita SSH server accepts one connection at a time).

| Subcommand | Syntax | Purpose |
|---|---|---|
| `status` | `wb2.py status` | Identity (`version`, `build`, `run`), `wb-status`, `df -h`, `uptime`, `free -h`. |
| `apps` | `wb2.py apps` | List all installed user titles in `ux0:/app` (`title`, `app_ver`, `name`). |
| `exec` | `wb2.py exec [--timeout N] "<cmd>"` | Run a `WB_SHELL2` command, chain (`;`, `&&`), or pipeline over paired PTY. |
| `push` | `wb2.py push <local> [remote_leaf]` | Turbo SFTP upload into writable `/inbox` (`ux0:/VITA-POC`) + SHA-256 readback verify. |
| `pull` | `wb2.py pull <remote_leaf> <local>` | Turbo SFTP download from `/inbox`. |
| `pull-any` | `wb2.py pull-any <remote_path> <local>` | Stage any readable Vita file (`/ux0`, `/ur0`, `/uma0`, `ux0:/data/<TITLE>/...`) into `/inbox`, download via Turbo SFTP, verify SHA-256, and clean the temp copy. |
| `install-vpk` | `wb2.py install-vpk [--keep] [--timeout N] <vpk>` | Upload & install any non-system user VPK via `ScePromoterUtil`. Refuses `INAP00018`, `INAP00019`, `NPXS*`, and `vs0:` titles. |
| `put-data` | `wb2.py put-data <TITLE_ID> <local> [--dest REL] [--overwrite] [--verify-sha] [--receipt FILE]` | Stream-upload any file (incl. >400 MiB media, spaces/parentheses, nested subdirs) via Turbo SFTP (`keepalive=15s`, `600s` `CLOSE` timeout) and atomically move into `ux0:/data/<TITLE_ID>/<REL>` via O(1) `app data-put` without touching `save/` or opening VitaShell. Refuses `INAP00018`, `INAP00019`, `NPXS*`, and `vs0:`. |
| `patch-eboot` | `wb2.py patch-eboot [--ver XX.YY] [--keep] <TITLE_ID> <eboot.bin>` | Atomic `eboot.bin` hot-patch with backup, SHA-256 verification, optional `param.sfo` `APP_VER` update, and rollback on failure. |
| `close-app` | `wb2.py close-app <TITLE_ID>` | Terminate another running non-protected user title by `TITLE_ID`. |
| `watchdog` | `wb2.py watchdog [status\|enable\|disable\|reboot]` | Inspect, install/enable (`*main` in `ur0:tai/config.txt` with `config.txt.wb-bak` + enrolls `~/.ssh/wb_wake.key` -> `ux0:data/INAP00018/wake.key`), disable/remove, or trigger a one-time cold reboot to reload taiHEN. |
| `wd` | `wb2.py wd {open,launch,close,close-all,ps,info,screen-on}` | Authenticated `*main` `SceShell` control plane over TCP `:2224` (`WBWAKE1` mutual HMAC-SHA256) — works even when `INAP00018` is closed. |
| `--auto-wake` | `wb2.py --auto-wake <subcommand>` | Global flag: if `:2222` is closed/unreachable, automatically wakes `INAP00018` via `:2224`, verifies pinned SSH host key on `:2222`, and executes `<subcommand>`. |
| `test-status` | `wb2.py test-status [--diag]` | Read the latest autonomous test-runner verdict (`--diag` includes `wb-watchdog-last.log`). |
| `run-test` | `wb2.py run-test <TITLE_OR_VPK> [options]` | End-to-end closed-loop install/patch -> launch -> monitor -> zero-popup close -> return to `SSH LISTENING` -> pull logs -> save JSON receipt. |
| `update` | `wb2.py update [--build-tag TAG] [--receipt FILE] [vpk]` | Zero-button Workbench core self-update (`WBQ2` stage -> `INAP00019` atomic promote -> reconnect verify -> `/inbox` cleanup). |

### `wb2.py run-test` Options

- `target`: 9-char `TITLE_ID` (e.g., `VITASHELL`, `SOTNPERF1`) or local `.vpk` path.
- `--vpk VPK`: Optional local `.vpk` to install before launching.
- `--eboot EBOOT`: Optional local `eboot.bin` to hot-patch before launching.
- `--ver XX.YY`: Optional `APP_VER` update when using `--eboot`.
- `--duration N`: Max runtime in seconds (`1..600`, default `30`) before automatic termination and return.
- `--done-file REMOTE_PATH`: Return early as soon as this file exists (e.g., `ux0:/VITA-POC/done.txt`).
- `--keep-done-file`: Do not pre-delete `--done-file` in `/inbox` before launch.
- `--done-grep REMOTE_FILE SUBSTRING`: Return early when `REMOTE_FILE` contains `SUBSTRING`.
- `--clean-logs [LEAF ...]`: Delete stale `/inbox` files before launch.
- `--logs [REMOTE_PATH ...]`: Pull remote log/CSV files from `/inbox` or `ux0:/data/<TITLE>/...` after return.
- `--out-dir DIR`: Local directory where pulled `--logs` are saved.
- `--diag`: Include `wb-watchdog-last.log` trace (`ATTACHED` / `TRIGGERED` / `drc` / `urc`) in the receipt.
- `--receipt FILE`: Write the complete JSON acceptance receipt to disk.

## `WB_SHELL2` Interactive Commands & Filesystem Scope

- **Readable mounts:** `/ux0` (`ux0:/`), `/ur0` (`ur0:/`), `/uma0` (`uma0:/`), and virtual `/` root. Both Linux paths (`/ur0/tai/config.txt`) and Vita paths (`ur0:tai/config.txt`, `ux0:/app`) are supported.
- **Writable path:** `/inbox` (`ux0:/VITA-POC`) only for raw shell/SFTP writes.
- **Hidden / denied paths:** `ux0:data/INAP00018/host.private`, `mac-public-pin.txt`, raw writes to `ur0:/tai`, `INAP00018`/`INAP00019`, `NPXS*`, and `vs0:`.
- **Built-in commands:** `ls` (`-la`, `-lh`, `-1`), `ll`, `cd` (`~`, `-`, `/`), `pwd`, `cat`, `head [-N]`, `tail [-N]`, `grep [-n]`, `find`, `hexdump`/`xxd`, `sha256sum`, `stat`, `cp` (cross-mount staging into `/inbox`), `rm` (`/inbox` only), `touch` (`/inbox` only), `du -h`, `df -h`, `free -h`, `uptime`, `uname -a`, `date`, `id`, `whoami`, `hostname`, `echo [-n]`, `true`, `false`, `history`, `clear`.
- **Chaining & pipelines:** `;`, `&&`, and `| grep`, `| head`, `| tail`, `| wc`, `| sort`, `| uniq`.
- **Crash inspection:** `crash index` (lists recent `ux0:data/psp2core-*.psp2dmp` dumps with timestamps and byte sizes).
