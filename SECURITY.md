# Security Policy

- Always pin your PlayStation Vita's SSH host key SHA-256 fingerprint on the PC side (`tools/wb2.py` prints `[WB2 PC-PIN VERIFIED]` in the PC terminal). Never disable host-key pinning or use `AutoAddPolicy`.
- Never commit private SSH keys, wake keys (`~/.ssh/wb_wake.key`), device host fingerprints, or private LAN IP addresses.
- Protected Vita paths (`ux0:data/INAP00018/host.private`, `mac-public-pin.txt`, `wake.key`, raw `ur0:/tai`, `INAP00018`/`INAP00019`, `NPXS*`, and `vs0:` titles) are enforced on-device across both `:2222` SSH/SFTP and `:2224` read-only watchdog `LS`/`GET`.
- Report security issues privately to the repository owner before publishing sensitive device logs or credentials.
