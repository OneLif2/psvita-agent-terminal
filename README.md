# PS Vita Agent Terminal (`psvita-agent-terminal`)

*Formerly `vita-agent-workbench`.*

Agent-operated, Linux-style SSH terminal, verified OTA deployment environment, and **zero-popup universal closed-loop app testing workbench** for PlayStation Vita.
Reference development release: **`02.31` / `02.31-auto-test`** (source-only research snapshot — **no VPK, precompiled library, private key, or game package is distributed**).

## Highlights

- **Universal Zero-Popup Closed-Loop App Testing (`02.31`, `tools/wb2.py run-test` + `ur0:tai/wb_watchdog.suprx`):**
  - Run **both cooperative apps (`tools/wb_agent_sdk.h`) AND 100% unmodified third-party/homebrew/game apps** (including `+29 MiB RAM` `ATTRIBUTE2=12` native games) in a single agent command: install/hot-patch (`--vpk` / `--eboot`), launch, capture logs (both `/inbox` and app-private `ux0:/data/<TITLE>/...` via `wb2.py pull-any`), automatically terminate the target cleanly with **zero Sony "The following application will close" popups and zero physical buttons**, and return straight to `SSH LISTENING`.
  - Powered by a tiny (`13.0 KiB` compressed), zero-hook `*main` (`SceShell`) background daemon (`source/watchdog_main.c`, `source/wb_watchdog_core.h`) managed safely via paired-owner `app watchdog [status|enable|disable|reboot]` with a permanent untouched backup (`ur0:tai/config.txt.wb-bak`) and SHA-256 atomic swaps (`source/wb_tai_config.h`, `source/wb_tai_watchdog_vita.h`).
  - Zero `SceRtcUser` dependency (monotonic `sceKernelGetProcessTimeWide()` from `SceLibKernel`), weak `SceAppMgrUser` linkage (`-lSceAppMgr_stub_weak`), no taiHEN function hooks, and zero target-app modification.
- **Linux-Style Interactive SSH Terminal (`WB_SHELL2`):**
  - Dynamic ANSI-colored prompt (`pi@vita:/ux0$ `) that updates live on `cd` (`cd ux0:/VITA-POC`, `cd /ur0/tai`, `cd /`, `cd -`, `cd ~`).
  - Interactive readline editing (`↑`/`↓` 32-entry history, `←`/`→`/`Home`/`End`, `Ctrl-A`/`E`/`K`/`W`/`L`), bash-style multi-match Tab completion, command chaining (`;`, `&&`), and pipelines (`| grep`, `| head`, `| tail`, `| wc`, `| sort`, `| uniq`).
  - Multi-mount read-only browsing (`/ux0`, `/ur0`, `/uma0`) with a dedicated writable `/inbox` (`ux0:/VITA-POC`), plus built-in `ls`, `ll`, `ls -lh`, `cat`, `head`, `tail`, `grep`, `find`, `hexdump`/`xxd`, `sha256sum`, `cp`, `rm`, `touch`, `du -h`, `df -h`, `free -h`, `uptime`, `uname -a`, `history`, and `clear`.
- **Live GitHub-Dark OLED Terminal Mirror (`960×544`):**
  - `#0d1117` dark terminal window on the Vita OLED with `#161b22` titlebar, `• SSH ONLINE` / `BASH` status badges, full 16-color ANSI SGR rendering, solid green block cursor, and D-pad viewport scroll/pan.
  - Real-time **`0%–100%`** progress bars with `MB/total`, `MB/s`, and `ETA` for `SFTP PUT`, `SFTP GET`, `VERIFY`, `APP COPY`, `VALIDATE`, `EXTRACT`, `APPROVE`, `INSTALL`, `PATCH`, and `COPY`.
  - SSH host-key verification runs strictly on the PC terminal (`tools/wb2.py`), keeping the Vita screen clean.
- **Hyper-SFTP File Transfer Plane:**
  - `2 MiB` `SceNet` network pool + `512 KiB` TCP buffers + `TCP_NODELAY`, `444 MHz` ARM / `222 MHz` Bus boost during active transfers, `250 ms` OLED refresh pacing, pipelined SFTP reply coalescing, `256 KiB` SFTP GET read-ahead cache, and Core-1 overlapped async disk writer + SHA-256 (`8 × 256 KiB` ring buffer).
  - Verified live on PS Vita 2.4 GHz Wi-Fi with `-O3 -mcpu=cortex-a9` `libssh`/`libmbedcrypto`: **`2.97 MiB/s`** encrypted upload stream (`1.68 MiB/s` end-to-end incl. `sceIoSyncByFd` + SD readback SHA-256) and **`1.97 MiB/s`** download (`SFTP GET`).
- **Bounded Startup Wi-Fi Readiness (`source/wb_net_ready.h`):**
  - Bounded `41`-attempt (`10.0 s`) startup readiness check preserving exact expected-IP/netmask equality while gracefully handling post-game `SceNetCtl` Wi-Fi re-association (`17/17` synthetic host cases in `tests/net_ready/run.py`).
- **Zero-Button Verified Self-Updates (`tools/wb2.py update`):**
  - Owner-key paired SSH + WBQ2 SHA-256 stage verification (`INAP00018`), followed by `update apply` (`INAP00019` atomic promote + automatic `return-intent` relaunch directly back to `SSH LISTENING` with **0 physical Vita button presses**).
- **Safe User App-Data Placement (`02.31`, `wb2.py put-data` + `app data-put`):**
  - Stream-uploads files (incl. >400 MiB disc BINs via 32 KiB streaming + `keepalive=15s` + `600s` `CLOSE` timeout) and moves them atomically into `ux0:/data/<MUTABLE_USER_TITLE>/<DEST_REL>` via O(1) `sceIoRename()` — supporting spaces, parentheses, nested subdirs, and already-staged `/inbox/<subdir>/<file>` sources without VitaShell or touching `save/`. Strictly blocks `INAP00018`, `INAP00019`, `NPXS*`, and `vs0:` titles.
- **App Lifecycle & Hard Guardrails:**
  - `app ls`, `app install-vpk`, atomic `app patch-eboot` (with backup/rollback), `app approve` / `app prune` (64-row runtime approval table), and a **9-bit Huffman `-O3`** inflate engine with `128 KiB` Vita I/O buffers + `-O3 -funroll-loops` SHA-256.
  - Hard anti-brick and credential guardrails blocking raw shell/SFTP overwrite or uninstall of Workbench's SSH identity (`host.private`, `mac-public-pin.txt`), `ur0:/tai`, `INAP00018`, `INAP00019`, and Sony system titles (`NPXS*`).

## Verified Reference Build vs This Public Export

The privately configured **`02.31` (`02.31-auto-test`)** reference build was compiled on Jetson (ARM32 VitaSDK) and verified live on a physical PS Vita:
- **Host gates:** `12/12` focused pin/security suites + `97/97` host regression suites passed (including `tai_watchdog`, `net_ready`, `linux_shell2`, `large_zip` 250 differential + 2,000 fuzz streams, `app_approve_native`, `sftp_interop`, `scp_stock`, and `WBQ2`).
- **Live hardware (`0` physical buttons, `0` popups):**
  - Authenticated `*main` `SceShell` watchdog control plane (`WBWAKE1` mutual HMAC-SHA256 on TCP `:2224`): passed `8/8` live tests while `INAP00018` was closed (`wd screen-on`, `wd info` reporting `wb_running=0`/battery/clocks/uptime/crash, `wd launch VITASHELL`, `wd ps` showing `VITASHELL@0x...`, `wd close VITASHELL` with `0` popups, `wd open` launching `INAP00018` to verified `:2222` in `5.69 s`, and `wb2.py --auto-wake status`), plus direct zero-popup App 1 -> App 2 switching (`VITASHELL -> SOTNPERF1 -> INAP00018 -> VITASHELL -> INAP00018`, `closed=1 drc=0x00000000 urc=0x00000000`).
  - Zero-button self-update `02.30 -> 02.31` completed in `12.14 s`.
  - Unmodified `VITASHELL` (`--duration 8`): `ATTACHED mode=shell`, `drc=0x00000000`, `urc=0x00000000`, `target_running=0`, `verdict=pass`, `roundtrip_s=13.05 s`.
  - Unmodified `SOTNPERF1` (`+29 MiB RAM` native game, `--duration 10`): `ATTACHED mode=shell`, `drc=0x00000000`, `urc=0x00000000`, `target_running=0`, `verdict=pass`, `roundtrip_s=17.53 s`.
  - See [docs/VALIDATION.md](docs/VALIDATION.md).

This public export omits personal provisioning, private release ledgers, machine-specific build scripts, and precompiled archives/binaries. Configuration slots (`HOST_SHA256`, `OWNER_SHA256`, `SIGNER_SHA256`, `SEC1_PUBLIC_KEY`, and `192.0.2.x` TEST-NET addresses) are intentionally fail-closed and must be configured locally.

## Running Host-Only Verification Tests (No Vita Needed)

```sh
python -B tests/tai_watchdog/run.py
python -B tests/net_ready/run.py
python -B tests/linux_shell2/run.py
python -B tests/shell_engine/run.py
python -B tests/sftp_ro_engine/run.py
python -B tests/sftp_interop/run.py
python -B tests/scp_stock/run.py
python -B tests/app_running/run.py
python -B tests/app_running_table/run.py
python -B tests/font_atlas/run.py
```

## Building, Agent Skill & Security

- AI Agent Skill (auto-discovered by Antigravity/Codex): [.agents/skills/psvita-agent-terminal/SKILL.md](.agents/skills/psvita-agent-terminal/SKILL.md)
- Build prerequisites and frozen-input notes: [docs/BUILDING.md](docs/BUILDING.md)
- Handover & architecture notes: [HANDOVER.md](HANDOVER.md)
- Security & trust boundary: [SECURITY.md](SECURITY.md)
- Publication scope: [docs/PUBLICATION_SCOPE.md](docs/PUBLICATION_SCOPE.md)

## License

Original code: **Apache-2.0**. Third-party exceptions include GPLv3 VitaShell template material, JetBrains Mono SIL OFL 1.1 bitmap data, and external MicroPython MIT notices; **this is not an Apache-only tree**. Read [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [NOTICE](NOTICE), and [LICENSES/](LICENSES/) before reusing or distributing combined binaries.

Not affiliated with or endorsed by Sony, VitaShell, VitaSDK, JetBrains, or MicroPython.
