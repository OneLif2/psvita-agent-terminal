# Release `02.40` Summary (`02.40-auto-test`)

- **Release:** PS Vita Agent Terminal `02.40` (live hardware verified with `0` physical buttons, `109/109` internal host/pin tests passing, `9/9` live hardware checks passing).
- **Key additions in `02.40`:**
  1. **Direct SSH paired-PTY display wake (`screen-on` / `wake screen` / `wake-screen` / `display-on`):** Calls `sceKernelPowerTick(DEFAULT | DISABLE_AUTO_SUSPEND | DISABLE_OLED_OFF)` and `scePowerRequestDisplayOn()` from `INAP00018`, resets Workbench's 15-minute `idle_screen` timer for a fresh lit window without dropping SSH, forces an immediate OLED redraw, absorbs benign display-wake callbacks, and reports live `overlay` / `foreground` / `focus_reason`.
  2. **PC CLI `wb2.py wake` (`screen-on`) & `wb2.py status --wake`:** Wakes the OLED display over SSH first (`0` disconnect) and optionally escalates to `:2224` `SCREEN_ON` + `OPEN` / `OPEN_FORCE`, returning a structured JSON receipt.
  3. **Enhanced `:2224` `SCREEN_ON`:** Ticks `DEFAULT | DISABLE_AUTO_SUSPEND | DISABLE_OLED_OFF` alongside `scePowerRequestDisplayOn()`.
  4. **Sony Lock Screen peel note (verified on hardware):** All `wb2.py` resilient-mode operations work even while `overlay=yes`; Sony's `SceShell` exposes no official SDK API to peel its hardware Lock Screen curtain after a cold reboot or display-off standby (use a standalone `*main` `nolockscreen.suprx` plugin if external scripts require `overlay=no` across reboots).
- **Key additions in `02.36–02.39`:**
  - Persistent dual-sided Workbench Error Log (`wb2.py err-log`), monotonic-aware sleep-gap filtering (zero false `sleep-unlock` teardowns), multi-file `head`/`tail`, quiet `tree-stat` probes, always-awake on USB/AC power + `wd keepalive`, RAM-cached `wake.key` + `wb2.py recover`, and `C2-12828-1` auto-recovery + dual-terminal notices.
