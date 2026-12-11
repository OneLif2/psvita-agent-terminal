# Release `02.39` Summary (`02.39-auto-test`)

- **Release:** PS Vita Agent Terminal `02.39` (live hardware verified with `0` physical buttons, `109/109` internal host/pin tests passing, `9/9` live hardware checks passing).
- **Key additions in `02.36–02.39`:**
  1. **Persistent dual-sided Workbench Error Log (`02.39`):** Vita `ux0:/VITA-POC/wb-err.log` (64 KiB rotation from core + `*main` watchdog) + PC `logs/wb-errors.jsonl` + `wb2.py err-log`.
  2. **Zero false `sleep-unlock` disconnects (`02.39`):** Monotonic-aware `(rtc_delta - mono_delta) >= 5 s` sleep gap + exact `ScePowerCallbackType` hardware suspend/resume mask.
  3. **Multi-file `head`/`tail` & `pull` inbox path normalization (`02.39`):** POSIX `==> path <==` headers for 2+ files; `wb2.py pull` strips `ux0:/VITA-POC/`, `ux0:VITA-POC/`, `/ux0/VITA-POC/`, and `/inbox/`.
  4. **Always-awake on USB/AC power & `wd keepalive` (`02.38`):** `scePowerIsPowerOnline()` (`pwr_online=1` → `ka_rem_s=inf`), running-app transition activity sync, `<=15%` unplugged battery cutoff, and `wb2.py wd keepalive [--seconds|--hours|--hold]`.
  5. **`ux0:` I/O fault resilience & `wb2.py recover` (`02.37`):** RAM-cached `wake.key` in `*main` watchdog (`ux0_rc`, `key_cached`), `ux0_io` in `app watchdog status`, `load_rc` on `ERR no-payload`, SFTP `io-error` vs `path-denied` separation, and zero-button `wb2.py recover`.
  6. **`C2-12828-1` detection, auto-recovery & dual-terminal notices (`02.36`):** Live coredump telemetry (`cd_state`/`cd_prog`/`cd_done`/`modal`), authenticated `:2224` `REBOOT`/`REBOOT_OPEN`, automatic crash-dialog recovery, and OLED + PC CLI `SYS_NOTICE` alerts (`wb2.py sys-notice`).
