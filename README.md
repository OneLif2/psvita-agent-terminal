# PS Vita Agent Terminal (`02.44`)

Operate a PlayStation Vita running **PS Vita Agent Terminal (Workbench 2.0 / `INAP00018`, `02.44`)** from a PC terminal or AI coding agent over paired, host-pinned SSH (`:2222`), Turbo SFTP, and the authenticated `*main` (`SceShell`) watchdog control plane (`:2224`).

> **Repository scope:** This repository publishes the **PC client CLI (`tools/wb2.py`)**, optional **app test SDK header (`tools/wb_agent_sdk.h`)**, **AI Agent Skill (`.agents/skills/psvita-agent-terminal/`)**, and documentation. The PS Vita on-device core application and `*main` watchdog sources are closed-source and not published here.

## Highlights (`02.44`)
- **Automatic zero-button clearing of stuck `SceShell` LiveArea modals on plain `wb2.py wd open` & `--auto-wake` (`02.44`):** Whenever Sony's *"The following application will close."* dialog or a LiveArea modal blocks `INAP00018` (`SHELL_MODAL_BLOCKED`) **and zero user apps are running (`apps=-` / `count=0`, guaranteeing zero unsaved game loss)**, plain `wb2.py wd open` and `--auto-wake` automatically clear it via zero-button `REBOOT_OPEN` (~35 s, `recovered_from_modal=true`, `0` buttons; opt out via `--no-reboot-on-modal`; fails closed if a foreground game is running unless `--reboot-on-modal` is explicit). On-device `*main` `SceShell` also self-heals legacy `OPEN` retries via one-shot `REBOOT_OPEN` (`auto_reboot=1`) under the same strict `running_count == 0 && !job_active && !cd_active` safety guard.
- **Background mid-game screenshot & file download (`02.42`, `wb2.py wd ls` / `wb2.py wd pull` / `wb2.py wd pull-dir --glob`):** List and download screenshots, frame-layer dumps, and logs directly from `*main` (`SceShell`) over mutually HMAC-SHA256 authenticated `:2224` **without pausing or closing the running foreground game** (~1.6 MB/s, 0 bytes of game RAM, end-to-end SHA-256 verified, strict read-only allowlist for `ux0:/VITA-POC`, `ux0:/picture`, and `ux0:/data/<USER_TITLE>`).
- **Hardened single-slot SSH liveness & automatic recovery (`02.41`):** `SO_KEEPALIVE` + RFC 4253 `SSH_MSG_IGNORE` zombie-session reclamation, instant wake from 2-hour battery `WB_KA_SLEEP_IDLE` on AC/USB power, zero false `0x80` `sleep-unlock` teardowns, bounded pre-auth retry, and automatic `ALREADY_RUNNING` → `OPEN_FORCE` recovery in `wd open` / `--auto-wake` / `recover`.
- **Direct SSH remote display wake (`02.40`, `screen-on` / `wake screen` / `wb2.py wake` / `wb2.py status --wake`):** Wakes the PS Vita OLED display directly from paired SSH PTY via `ScePower` and resets Workbench's 15-minute `idle_screen` timer without dropping SSH.
- **Zero-popup app switching & closed-loop testing (`wb2.py wd`, `wb2.py run-test`), dual-sided Error & Net-Loss Logs (`wb2.py err-log`, `wb2.py net-log`), always-awake AC keepalive (`wb2.py wd keepalive`), `ux0:` I/O fault resilience, and `C2-12828-1` auto-recovery.**

## Quick Start (PC Client)

1. Configure your Vita's LAN IP, SSH owner key, wake key (`~/.ssh/wb_wake.key`), and pinned host SHA-256 fingerprint in `tools/wb2.py` and `tools/wbterm.py` (replace the placeholder `192.0.2.10` / `HOST_SHA256` slots locally; never commit real device values).
2. Install Python dependency:
   ```sh
   pip install paramiko
   ```
3. Run commands sequentially (single-slot Vita SSH server):
   ```sh
   # Download screenshots/logs in background WITHOUT closing the running game!
   python -B tools/wb2.py wd ls ux0:/picture/SCREENSHOT
   python -B tools/wb2.py wd pull ux0:/VITA-POC/shot1.png out/shot1.png
   python -B tools/wb2.py wd pull-dir ux0:/VITA-POC out/shots --glob "shot*"

   # Open Workbench (auto-clears stuck LiveArea modals when apps=-; pass --no-reboot-on-modal to opt out)
   python -B tools/wb2.py wd open
   python -B tools/wb2.py --auto-wake status

   # Standard Workbench control & zero-button recovery
   python -B tools/wb2.py wd info
   python -B tools/wb2.py wake
   python -B tools/wb2.py status --wake
   python -B tools/wb2.py recover
   ```

## AI Agent Skill

Install or reference [.agents/skills/psvita-agent-terminal/SKILL.md](.agents/skills/psvita-agent-terminal/SKILL.md) (with [safety-and-recovery.md](.agents/skills/psvita-agent-terminal/references/safety-and-recovery.md)) so your coding agent knows all `wb2.py` workflows, automatic LiveArea modal recovery, background mid-game download commands, single-slot SSH sequencing, and anti-brick guardrails.

## License

Original PC client tools, SDK header, AI Agent Skill, and documentation in this repository are licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [docs/PUBLICATION_SCOPE.md](docs/PUBLICATION_SCOPE.md).
