# Safety, Recovery & Troubleshooting

## 1. Single-Slot SSH Server & Reconnect Timing

- The Vita SSH server handles **one authenticated connection at a time**.
- Never launch two `wb2.py` processes concurrently—doing so produces `Error reading SSH protocol banner` or `SSHException: No existing session`.
- Immediately after `wb2.py run-test` or `wb2.py update` closes its session, wait `1–2 s` before issuing the next `wb2.py` command if a fast back-to-back call sees banner EOF.
- Always run `wb2.py` sequentially (`;` in PowerShell, `&&` in POSIX shells).

## 2. Host-Key Pinning & Credential Guardrails

- Configure your local device IP, owner SSH key, and pinned host SHA-256 fingerprint locally; never commit real keys, host fingerprints, or LAN IPs to public repositories.
- Protected paths/titles are enforced on-device by `INAP00018`:
  - `ux0:data/INAP00018/host.private`, `mac-public-pin.txt`
  - Raw shell/SFTP writes to `ur0:/tai`
  - App directories `INAP00018`, `INAP00019`, all `NPXS*`, and `vs0:` titles
- Only `app watchdog enable|disable` (over paired interactive PTY) may atomically edit the single `ur0:tai/wb_watchdog.suprx` line under `*main`, and it permanently preserves an untouched `ur0:tai/config.txt.wb-bak` on first enable.

## 3. SD2Vita Memory-Card Popup ("To use the memory card, you must restart this system")

- On SD2Vita + YAMT devices, Sony's OS occasionally displays *"To use the memory card, you must restart this system. Do you want to restart now? [No / Yes]"* after idle/sleep or if an official Sony memory card in the bottom slot momentarily reconnects.
- **Tap `No`** when `ux0:` is already mounted and `Vita Agent Workbench` is listening on SSH—restarting is unnecessary.
- **Never tap Format** on any memory-card prompt.
- To verify health after tapping `No`, run `python -B tools/wb2.py status` and confirm `ux0:` reports the expected SD2Vita capacity.

## 4. Watchdog Rollback & Disabling

- Clean disable over SSH:
  ```sh
  python -B tools/wb2.py watchdog disable
  ```
  Removes `ur0:tai/wb_watchdog.suprx` and strips its `*main` line from `ur0:tai/config.txt`, restoring exact original bytes and line endings (LF or CRLF).
- Emergency hardware bypass (no SSH required): hold **L** during cold boot to skip taiHEN plugins, or restore `ur0:tai/config.txt.wb-bak` via VitaShell.

## 5. Building `wb_watchdog.suprx` (if modifying the watchdog)

Keep these proven Vita `SceShell` (`*main`) requirements intact:
- **Zero `SceRtcUser` imports:** `SceRtcUser` is not loaded at `*main` plugin init time; hard-linking `-lSceRtc_stub` causes `SceKernelModulemgr` to silently reject the module before `module_start` runs. Use `sceKernelGetProcessTimeWide()` from `SceLibKernel` instead.
- **Weak dynamic stubs:** Link `-lSceAppMgr_stub_weak -lSceNet_stub_weak -lSceNetCtl_stub_weak -lScePower_stub_weak -lSceSysmodule_stub -lSceIofilemgr_stub -lSceLibKernel_stub`. Never call `sceNetTerm()` inside `SceShell` (`*main`).
- **No `-s` flag on `vita-make-fself`:** Use `vita-make-fself -c` (`authid 0x2f00000000000001`, compressed); `-s` (`0x2f00000000000002`) restricts permissions and breaks plugin loading.
- **Use `-e watchdog.yml` with `vita-elf-create`:** Avoid `vita-elf-create -m ...` on Windows VitaSDK builds (known heap UAF bug in `-m`).
- **Keep `-nostartfiles -fno-builtin -fno-tree-loop-distribute-patterns`:** Prevents `R_ARM_JUMP_SLOT` libc PLT relocations that `vita-elf-create` rejects.
