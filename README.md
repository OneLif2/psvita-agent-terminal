# PS Vita Agent Terminal (`02.40`)

Operate a PlayStation Vita running **PS Vita Agent Terminal (Workbench 2.0 / `INAP00018`, `02.40`)** from a PC terminal or AI coding agent over paired, host-pinned SSH (`:2222`), Turbo SFTP, and the authenticated `*main` (`SceShell`) watchdog control plane (`:2224`).

> **Repository scope:** This repository publishes the **PC client CLI (`tools/wb2.py`)**, optional **app test SDK header (`tools/wb_agent_sdk.h`)**, **AI Agent Skill (`.agents/skills/psvita-agent-terminal/`)**, and documentation. The PS Vita on-device core application and `*main` watchdog sources are closed-source and not published here.

## Highlights (`02.40`)
- **Direct SSH remote display wake (`screen-on` / `wake screen` / `wb2.py wake` / `wb2.py status --wake`):** Wakes the PS Vita OLED display directly from paired SSH PTY via `ScePower`, resets Workbench's 15-minute `idle_screen` timer without dropping SSH, redraws the terminal, and reports live `overlay` / `foreground` status (with optional `:2224` `SCREEN_ON` + `OPEN` fallback).
- **Zero-popup app switching & closed-loop testing (`wb2.py wd`, `wb2.py run-test`):** Wake, open, switch, or close non-system user apps (including `+29 MiB` extended-memory titles) with `0` physical buttons and `0` Sony *"The following application will close"* popups via `shell_launch=1` handoff.
- **Persistent dual-sided Workbench Error Log (`wb2.py err-log`):** Records every Vita-side command error (`ux0:/VITA-POC/wb-err.log`, 64 KiB rotating), `*main` watchdog error (`WD_ERR`), and PC CLI error (`logs/wb-errors.jsonl`) across restarts and reboots.
- **Zero false `sleep-unlock` disconnects:** Monotonic-aware sleep-gap filtering (`(rtc_delta - mono_delta) >= 5 s`) and exact `ScePowerCallbackType` hardware suspend/resume filtering keep `:2222` rock-solid through long `sha256sum`, `install-vpk`, `patch-eboot`, and SFTP transfers.
- **Always-awake on USB/AC power + `wd keepalive`:** `scePowerIsPowerOnline()` keeps both `SceShell` (`:2224`) and `INAP00018` (`:2222`) awake indefinitely while plugged in (`pwr_online=1`, `ka_rem_s=inf`, even at `100%` full charge where `chg=0`), with a battery-safe 2-hour default (extendable up to 12 hours via `wb2.py wd keepalive`) and automatic `<=15%` low-battery cutoff when unplugged.
- **`ux0:` I/O fault resilience & zero-button recovery (`wb2.py recover`):** `*main` watchdog caches `wake.key` in RAM so `:2224` stays online through `ux0:` `sceIoOpen` faults (failing closed on `ENOENT`), reports `ux0_rc` / `ux0_io` / `load_rc`, and recovers automatically via `wb2.py recover`.
- **`C2-12828-1` crash-dialog detection & auto-recovery (`wb2.py sys-notice`, `wb2.py wd reboot --open`):** Detects active core dumps, waits for `.psp2dmp` completion, cold-reboots back to `INAP00018`, and prints both `C2-12828-1` and close-app modal notices on the Vita OLED and PC CLI.
- **Shell & file-transfer ergonomics:** Multi-file `head`/`tail [-n N|-N] FILE [FILE...]` with POSIX `==> path <==` headers, O(1) `put-data` into `ux0:/data/<USER_TITLE>/`, quiet `tree-stat` optional-log probes, and automatic inbox prefix normalization on `wb2.py pull`.

## Quick Start (PC Client)

1. Configure your Vita's LAN IP, SSH owner key, wake key (`~/.ssh/wb_wake.key`), and pinned host SHA-256 fingerprint in `tools/wb2.py` and `tools/wbterm.py` (replace the placeholder `192.0.2.10` / `HOST_SHA256` slots locally; never commit real device values).
2. Install Python dependency:
   ```sh
   pip install paramiko
   ```
3. Run commands sequentially (single-slot Vita SSH server):
   ```sh
   python -B tools/wb2.py wd info
   python -B tools/wb2.py wake
   python -B tools/wb2.py status --wake
   python -B tools/wb2.py err-log --tail 30
   python -B tools/wb2.py net-log --tail 30
   python -B tools/wb2.py wd keepalive --hours 6
   python -B tools/wb2.py recover
   ```

## AI Agent Skill

Install or reference [.agents/skills/psvita-agent-terminal/SKILL.md](.agents/skills/psvita-agent-terminal/SKILL.md) (with [safety-and-recovery.md](.agents/skills/psvita-agent-terminal/references/safety-and-recovery.md)) so your coding agent knows all `wb2.py` workflows, single-slot SSH sequencing, and anti-brick guardrails.

## License

Original PC client tools, SDK header, AI Agent Skill, and documentation in this repository are licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [docs/PUBLICATION_SCOPE.md](docs/PUBLICATION_SCOPE.md).
