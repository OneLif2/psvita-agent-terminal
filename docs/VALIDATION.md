# Validation scope (`02.31-auto-test`)

## Reference build validation (private hardware & Jetson cross-build)

- **Host verification:** `12/12` focused pin/security suites + `97/97` host regression suites passed against the exact frozen `02.31` source tree, including:
  - `tai_watchdog`: `*main` `config.txt` migration/enable/disable/CRLF preservation, fail-closed malformed input checks, and monotonic + RTC job evaluation.
  - `net_ready`: `17/17` synthetic startup Wi-Fi readiness & recovery cases with expected-IP/netmask validation intact.
  - `linux_shell2`: dynamic `pi@vita:/path$ ` prompt, `cd`/`~`/`-`/`/`, ANSI SGR 16-color OLED mirror, SFTP `ATTR_SIZE`/`fstat` total progress, `wb_xfer_format_pct`, `app prune`.
  - `large_zip`: 9-bit Huffman lookup table `-O3` inflate verified against 250 differential `zlib` streams, 250 trailing-byte rejections, and 2,000 malformed fuzz streams.
  - `app_approve_native`, `sftp_interop`, `scp_stock`, `sftp_ro_engine`, `sftp_ro_vita`, `sftp_admission`, `WBQ2`.
- **Cross-build verification:** ARM32 SELF (`authid 0x2f00000000000001`), 3-member CRC, compressed/uncompressed ELF segment identity proof, and `INAP00018 02.31` / payload `01.22-p2.1` checks passed. Reference VPK (`997,650 B`, SHA-256 `0aa1b7eef69695fa39c79751687e758dbc3f779fa283ec3c7a6bb362d145efd3`) is **not distributed**.
- **Live PS Vita hardware verification (`0` physical buttons, `0` popups):**
  - Zero-button WBQ2 self-update `02.30 -> 02.31` completed in `12.14 s` with pinned host key verified on PC terminal only.
  - `wb_watchdog.suprx` (`13,323 B`, `*main` zero-hook `SceShell` daemon) booted cleanly (`BOOT ok mode=shell ver=02.31`).
  - Live unmodified **`VITASHELL`** closed-loop run (`--duration 8`): `ATTACHED mode=shell seen=1`, `TRIGGERED reason=watchdog-timeout drc=0x00000000 urc=0x00000000`, `target_running=0`, `verdict=pass`, `roundtrip_s=13.05 s`, returned straight to `SSH LISTENING`.
  - Live unmodified **`SOTNPERF1`** (`+29 MiB RAM` native game, `--duration 10`): `ATTACHED mode=shell seen=1`, `TRIGGERED reason=watchdog-timeout drc=0x00000000 urc=0x00000000`, `target_running=0`, `verdict=pass`, `roundtrip_s=17.53 s`, returned straight to `SSH LISTENING`.
  - Live `8 MiB` `wb2.py` Turbo SFTP PUT reached **`2.974 MiB/s`** wire stream / **`1.681 MiB/s`** end-to-end PUT and **`1.972 MiB/s`** GET end-to-end.
  - All anti-brick and credential protections verified live (`host.private`, `mac-public-pin.txt`, raw `ur0:/tai` writes, `INAP00018`/`INAP00019`/`NPXS*` removal all denied).

## Public-export host verification

Selected host-only C/SDK-stub tests are re-run directly on this sanitized public tree (no Vita or network I/O) before publication.
