# Release `02.41` Summary (`02.41-auto-test`)

- **Release:** PS Vita Agent Terminal `02.41` (live hardware verified with `0` physical buttons, `109/109` internal host/pin tests passing, `6/6` live SSH stress & liveness checks passing).
- **Key fixes in `02.41`:**
  1. **Half-open / zombie single-slot SSH session reclamation:** Enabled `SO_KEEPALIVE` + RFC 4253 `SSH_MSG_IGNORE` liveness probing every `30 s` idle (or `3 s` when a new peer is pending on `:2222`), freeing dead sessions cleanly instead of causing SSH handshake timeouts while `wb_running=1`.
  2. **Instant `WB_KA_SLEEP_IDLE` wake on AC/USB power & zero false `0x80` teardowns:** Plugging in power (`pwr_online=1`) immediately re-opens `:2222` from battery sleep-idle, and Sony's `0x00800080` / `0x80400080` OLED/battery callbacks (`rtc_jump_ms=0`) no longer trigger false `sleep-unlock` teardowns.
  3. **Zero raw `:2222` probe sockets & automatic `OPEN_FORCE` escalation (`tools/wb2.py`):** Removed raw TCP probes that raced single-slot KEX, added bounded pre-auth retry (never retrying `TrustRefused`), and auto-escalated `ALREADY_RUNNING` → `OPEN_FORCE` in `wd open` / `--auto-wake` / `recover` (~9 s zero-button recovery without cold reboot).
  4. **Cleaner error logs:** Suppressed empty-close `:2224` probe `ERR DENIED` noise in `wb-err.log` and de-duplicated `:2224` reachability probes in `wb2.py`.
- **Previous releases (`02.36–02.40`):**
  - Direct SSH display wake (`screen-on` / `wake screen` / `wb2.py wake` / `wb2.py status --wake`), dual-sided error log (`wb2.py err-log`), always-awake AC keepalive (`wb2.py wd keepalive`), RAM-cached `wake.key` + `wb2.py recover`, and `C2-12828-1` auto-recovery + dual-terminal notices.
