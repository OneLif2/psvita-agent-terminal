# Publication Scope (`02.39`)

This repository is the **closed-core** public distribution for **PS Vita Agent Terminal (`02.39`)** (`OneLif2/psvita-agent-terminal`).

## Included
- PC-side CLI & transport client (`tools/wb2.py`, `tools/wbterm.py`, `tools/pinned_check.py`, `tools/stage_review.py`, `tools/wb_tree.py`, `tools/check_in_place.py`, `tools/space_budget.py`)
- Optional cooperative Vita app test-harness header (`tools/wb_agent_sdk.h`)
- AI Agent Skill (`.agents/skills/psvita-agent-terminal/`)
- Operational documentation & release notes (`README.md`, `HANDOVER.md`, `SECURITY.md`)

## Intentionally Excluded
- PS Vita on-device core C source (`INAP00018`), atomic updater (`INAP00019`), payload module, `*main` `SceShell` watchdog source, and internal build/test suites
- Personal SSH/host pins, private LAN IP literals, owner credentials, and device-specific compiled `.vpk` artifacts
