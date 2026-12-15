# Release `02.42` Summary (`02.42-auto-test`)

- **Release:** PS Vita Agent Terminal `02.42` (live hardware verified with `0` physical buttons, `109/109` internal host/pin tests passing, live mid-game background download verified while `SOTNSAT01` ran continuously with unchanged PID, `2.35 MB` image pulled @ `1.596 MB/s` SHA-256 verified, `5/5` security denials blocked).
- **Key additions in `02.42`:**
  1. **Background mid-game read-only `LS:<PATH>` & `GET:<PATH>` on `:2224` (`WBWAKE1`):** Streams allowlisted files (`ux0:/VITA-POC`, `ux0:/picture`, `ux0:/data/<USER_TITLE>`, max `64 MiB`) in `8 KiB` BSS chunks with `1 ms` yield every `64 KiB`, mutual HMAC-SHA256 authentication, and end-to-end SHA-256 verification without touching game RAM or closing the foreground game. Strictly denies `INAP00018/19/21/22`, `NPXS*`, `ux0:/data` root, `ur0:`, `vs0:`, `..` traversal, and credential filenames.
  2. **PC CLI (`tools/wb2.py`):** Added `wb2.py wd ls [DIR]`, `wb2.py wd pull <REMOTE> [LOCAL]`, and `wb2.py wd pull-dir <REMOTE_DIR> <LOCAL_DIR> [--glob PATTERN]`.
- **Previous releases (`02.36–02.41`):**
  - Single-slot SSH liveness (`SO_KEEPALIVE` + `SSH_MSG_IGNORE`), instant `WB_KA_SLEEP_IDLE` AC wake, automatic `ALREADY_RUNNING` → `OPEN_FORCE` recovery, direct SSH display wake (`screen-on` / `wb2.py wake`), dual-sided error log, always-awake AC keepalive, RAM-cached `wake.key` + `wb2.py recover`, and `C2-12828-1` auto-recovery.
