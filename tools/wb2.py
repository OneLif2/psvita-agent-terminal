"""Workbench 2.0 (02.23+) PC-Side Agent-Operated CLI & Autonomous Test Runner.

- Always verifies the pinned Vita SSH host key on the PC side and prints it
  in the PC terminal (never on the Vita OLED screen).
- Zero-button self-update: `wb2.py update [vpk]` uploads via Turbo SFTP,
  verifies WBQ2 stage (`install ... --no-reload`), runs `update apply`
  (`INAP00019` atomic promote + auto-relaunch with zero button presses),
  waits for reconnect, verifies the new build & run ID, and cleans up `/inbox`.
- Autonomous closed-loop app testing (`02.23+`):
  `wb2.py run-test <TITLE_OR_VPK> [--eboot ...] [--duration N] [--done-file ...] [--done-grep FILE PAT] [--logs ...]`
  installs/patches the app, launches it via `INAP00021`/`INAP00022` (`gdc`/`gdd`
  background watchdog), monitors completion/exit/crash/timeout while the game
  owns 100% of foreground RAM/CDRAM/GXM, automatically closes the app and
  returns to `PS Vita Agent Terminal` (`SSH LISTENING`) with zero physical
  button presses, and pulls app logs/CSVs from `/inbox` or `ux0:/data/<TITLE>/`.
- Generic agent app commands: `apps`, `patch-eboot`, `install-vpk`, `close-app`,
  `test-status`, `pull-any`, `push`, `pull`, `exec`.
"""
from __future__ import annotations
import argparse, hashlib, hmac, io, json, os, re, secrets, socket, struct, sys, time, zipfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import paramiko
import pinned_check as pin
import stage_review as F
import wbterm as W

HOST, PORT, USER = W.HOST, W.PORT, W.USER
WAKE_PORT = 2224
WAKE_KEY_PATH = Path.home() / ".ssh" / "wb_wake.key"
PIN = "HOST_SHA256"
DEFAULT_VPK = ROOT / "build/workbench_0231.vpk"
DEFAULT_BUILD_TAG = "02.31-auto-test"
ANSI_SGR = re.compile(r"\x1b\[[0-9;]*m")
ANSI_SGR_B = re.compile(rb"\x1b\[[0-9;]*m")
PROMPT_RE = re.compile(rb"(?:pi@vita:[^\r\n]*\$ |(?:ux0|ur0|uma0):[^\r\n]*> )$")
PROMPT_STR_RE = re.compile(r"(?:pi@vita:[^\r\n]*\$ |(?:ux0|ur0|uma0):[^\r\n]*> )$")


def need(ok: bool, msg: str):
    if not ok:
        raise RuntimeError(msg)


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def safe_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_bytes(data)
    for attempt in range(6):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 5:
                try:
                    tmp.unlink()
                except OSError:
                    pass
                raise
            time.sleep(0.08)


def safe_write_json(path: Path, obj: dict) -> None:
    safe_write_bytes(path, (json.dumps(obj, indent=2) + "\n").encode("utf8"))


def parse_sfo_title_id(sfo: bytes) -> str:
    need(len(sfo) >= 20 and sfo[:4] == b"\x00PSF", "Invalid param.sfo header")
    _, keyofs, valofs, count = struct.unpack_from("<4I", sfo, 4)
    for i in range(count):
        ko, fmt, length, cap, vo = struct.unpack_from("<HHIII", sfo, 20 + i * 16)
        end = sfo.index(b"\x00", keyofs + ko)
        key = sfo[keyofs + ko:end].decode("ascii", "replace")
        if key == "TITLE_ID" and fmt == 0x0204:
            return sfo[valofs + vo:valofs + vo + length].rstrip(b"\x00").decode("ascii")
    raise RuntimeError("TITLE_ID not found in VPK sce_sys/param.sfo")


def read_vpk_title_id(vpk_path: Path) -> str:
    with zipfile.ZipFile(vpk_path, "r") as zf:
        return parse_sfo_title_id(zf.read("sce_sys/param.sfo"))


def verify_and_print_pin(quiet: bool = False) -> tuple[Path, str]:
    pf, h = pin.canonical_saved(pin.pin_path(HOST, PORT), HOST, PORT)
    need(hmac.compare_digest(h, PIN), f"Saved host pin mismatch: {h}")
    if not quiet:
        print(f"[WB2 PC-PIN VERIFIED] {USER}@{HOST}:{PORT} host_key_sha256={h}", file=sys.stderr, flush=True)
    return pf, h


def pty_cmd(t, cmd: str, timeout: float = 60.0) -> list[str]:
    t.ch.settimeout(timeout)
    t.ch.sendall((cmd + "\r").encode("ascii"))
    buf = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = t.ch.recv(16384)
        if not chunk:
            break
        buf += chunk
        if PROMPT_RE.search(ANSI_SGR_B.sub(b"", buf)):
            break
    text = ANSI_SGR.sub("", buf.decode("utf8", "replace"))
    text = PROMPT_STR_RE.sub("", text)
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    if lines and lines[0].strip() == cmd.strip():
        lines = lines[1:]
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return lines


def handoff_reply(t, cmd: str) -> list[str]:
    """Send a voluntary handoff command (update apply / app test-run) whose reply
    is immediately followed by sceKernelExitProcess(0) + TCP close on the Vita."""
    t.ch.settimeout(4.0)
    t.ch.sendall(cmd.encode("ascii") + b"\n")
    buf = b""
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            chunk = t.ch.recv(16384)
            if not chunk:
                break
            buf += chunk
            clean = ANSI_SGR_B.sub(b"", buf)
            if b"ssh will drop" in clean and clean.find(b"\n", clean.find(b"ssh will drop")) != -1:
                break
            if b"ERR " in clean and clean.find(b"\n", clean.find(b"ERR ")) != -1:
                break
        except OSError:
            break
    text = ANSI_SGR.sub("", buf.decode("utf8", "replace"))
    text = PROMPT_STR_RE.sub("", text)
    out = []
    for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        s = ln.strip()
        if not s or s == cmd.strip():
            continue
        out.append(s)
    return out


def open_sftp(quiet: bool = False):
    _, expected = verify_and_print_pin(quiet=quiet)
    owner = Path(os.environ.get("WB_KEY", str(Path.home() / ".ssh/id_ecdsa_wb")))
    sock = socket.create_connection((HOST, PORT), timeout=8)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 524288)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
    tr = paramiko.Transport(sock)
    tr.default_window_size = 4 * 1024 * 1024
    tr.default_max_packet_size = 65536
    tr.start_client(timeout=8)
    key = tr.get_remote_server_key()
    need(key.get_name() == pin.ALGO and hmac.compare_digest(pin.digest(key.asbytes()), expected), "Live SSH host key mismatch")
    tr.auth_publickey(USER, paramiko.ECDSAKey.from_private_key_file(str(owner)))
    need(tr.is_authenticated() and tr.is_active(), "Owner ECDSA key rejected")
    tr.set_keepalive(15)
    sftp = paramiko.SFTPClient.from_transport(tr)
    sftp.get_channel().settimeout(600.0)
    return tr, sftp


def sftp_push(local: Path, remote_leaf: str, quiet: bool = False) -> dict:
    total = local.stat().st_size
    h = hashlib.sha256()
    with local.open("rb") as f:
        while True:
            blk = f.read(1048576)
            if not blk:
                break
            h.update(blk)
    sha = h.hexdigest()
    t0 = time.perf_counter()
    tr, sftp = open_sftp(quiet=quiet)
    meter = None if quiet else W.TransferMeter()
    try:
        t_xfer = time.perf_counter()
        attr = paramiko.SFTPAttributes()
        attr.st_size = total
        flags = paramiko.sftp.SFTP_FLAG_WRITE | paramiko.sftp.SFTP_FLAG_CREATE | paramiko.sftp.SFTP_FLAG_TRUNC
        t_code, msg = sftp._request(paramiko.sftp.CMD_OPEN, "/" + remote_leaf, flags, attr)
        need(t_code == paramiko.sftp.CMD_HANDLE, f"SFTP OPEN rejected: code={t_code}")
        handle = msg.get_binary()
        with paramiko.SFTPFile(sftp, handle, "wb", -1) as dst:
            dst.set_pipelined(True)
            t_wr = time.perf_counter()
            if meter:
                meter.update("SFTP PUT", 0, total)
            sent = 0
            with local.open("rb") as src:
                while True:
                    chunk = src.read(32768)
                    if not chunk:
                        break
                    dst.write(chunk)
                    sent += len(chunk)
                    if meter:
                        meter.update("SFTP PUT", sent, total)
            dt_wr = max(time.perf_counter() - t_wr, 1e-6)
        dt = max(time.perf_counter() - t_xfer, 1e-6)
        sftp.close()
    finally:
        if meter:
            meter.finish()
        tr.close()
        time.sleep(0.3)
    return {
        "remote": f"ux0:/VITA-POC/{remote_leaf}",
        "bytes": total,
        "sha256": sha,
        "stream_mb_s": round((total / 1048576) / dt_wr, 3),
        "mb_s": round((total / 1048576) / dt, 3),
        "transfer_s": round(dt, 3),
        "total_s": round(time.perf_counter() - t0, 3),
    }


def sftp_pull(remote_leaf: str, local: Path, quiet: bool = False) -> dict:
    t0 = time.perf_counter()
    tr, sftp = open_sftp(quiet=quiet)
    meter = None if quiet else W.TransferMeter()
    try:
        t_xfer = time.perf_counter()
        rpath = "/" + remote_leaf.lstrip("/")
        st = sftp.stat(rpath)
        total = int(st.st_size) if st and st.st_size is not None else None
        chunks = []
        done = 0
        with sftp.open(rpath, "rb") as src:
            src.prefetch(total)
            if meter:
                meter.update("SFTP GET", 0, total)
            while True:
                blk = src.read(32768)
                if not blk:
                    break
                chunks.append(blk)
                done += len(blk)
                if meter:
                    meter.update("SFTP GET", done, total)
        data = b"".join(chunks)
        dt = max(time.perf_counter() - t_xfer, 1e-6)
        sftp.close()
    finally:
        if meter:
            meter.finish()
        tr.close()
        time.sleep(0.25)
    safe_write_bytes(local, data)
    return {
        "remote": f"ux0:/VITA-POC/{remote_leaf.lstrip('/')}",
        "local": str(local),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "mb_s": round((len(data) / 1048576) / dt, 3),
        "total_s": round(time.perf_counter() - t0, 3),
    }


def _is_inbox_path(remote_path: str) -> tuple[bool, str]:
    if remote_path.startswith("ux0:/VITA-POC/"):
        return True, remote_path[len("ux0:/VITA-POC/"):]
    if remote_path.startswith("/inbox/"):
        return True, remote_path[len("/inbox/"):]
    if ":" not in remote_path and not remote_path.startswith(("/ux0/", "/ur0/", "/uma0/")):
        return True, remote_path.lstrip("/")
    return False, ""


def pull_any_remote(remote_path: str, local: Path, quiet: bool = False) -> dict:
    in_inbox, leaf = _is_inbox_path(remote_path)
    if in_inbox:
        return sftp_pull(leaf, local, quiet=quiet)

    stage_leaf = f"wb2-pull-{os.getpid()}-{int(time.time() * 1000) % 1000000}.tmp"
    stage_remote = f"ux0:/VITA-POC/{stage_leaf}"
    cp_sha = None
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        cp_out = pty_cmd(t, f'cp "{remote_path}" "{stage_remote}"', timeout=180)
        ok_line = next((ln for ln in cp_out if ln.startswith("OK cp ")), None)
        if not ok_line:
            raise FileNotFoundError(f"Cannot stage remote file {remote_path}: {cp_out}")
        m = re.search(r"\bsha256=([0-9a-f]{64})\b", ok_line)
        if m:
            cp_sha = m.group(1)
    try:
        pulled = sftp_pull(stage_leaf, local, quiet=quiet)
        if cp_sha:
            need(pulled["sha256"] == cp_sha, f"Pull SHA-256 mismatch: {pulled['sha256']} != {cp_sha}")
        pulled["remote"] = remote_path
        pulled["staged_via"] = stage_remote
        return pulled
    finally:
        try:
            with W.paired_terminal() as t:
                t.check()
                pty_cmd(t, f'rm "{stage_remote}"', timeout=30)
        except Exception:
            pass


def _install_vpk_internal(vpk_arg: str, keep: bool = False, timeout: float = 1800.0, quiet: bool = True) -> dict:
    cleanup = False
    if vpk_arg.startswith("ux0:/VITA-POC/") or vpk_arg.startswith("/inbox/"):
        remote = vpk_arg.replace("/inbox/", "ux0:/VITA-POC/", 1)
        up = {"method": "on-device", "remote": remote}
    else:
        lp = Path(vpk_arg).resolve()
        need(lp.is_file(), f"Missing local VPK: {lp}")
        leaf = f"app-{lp.stem}-{int(time.time())}.vpk"
        up = sftp_push(lp, leaf, quiet=quiet)
        remote = up["remote"]
        cleanup = not keep
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        res = pty_cmd(t, f'app install-vpk "{remote}"', timeout=timeout)
        if cleanup:
            pty_cmd(t, f'rm "{remote}"')
    ok_line = next((x for x in res if x.startswith("OK app-install-vpk ")), None)
    need(ok_line is not None, f"install-vpk failed: {res}")
    tm = re.search(r"\btitle=([A-Z0-9]{9})\b", ok_line)
    return {"identity": ident, "upload": up, "install": res, "title": tm.group(1) if tm else None}


def _patch_eboot_internal(title: str, eboot_arg: str, ver: str | None = None, keep: bool = False, quiet: bool = True) -> dict:
    cleanup = False
    if eboot_arg.startswith("ux0:/VITA-POC/") or eboot_arg.startswith("/inbox/"):
        remote = eboot_arg.replace("/inbox/", "ux0:/VITA-POC/", 1)
        up = {"method": "on-device", "remote": remote}
    else:
        lp = Path(eboot_arg).resolve()
        need(lp.is_file(), f"Missing local eboot: {lp}")
        leaf = f"patch-{title}-{int(time.time())}.bin"
        up = sftp_push(lp, leaf, quiet=quiet)
        remote = up["remote"]
        cleanup = not keep
    ver_arg = f" --ver {ver}" if ver else ""
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        res = pty_cmd(t, f'app patch-eboot {title} "{remote}"{ver_arg}', timeout=120)
        if cleanup:
            pty_cmd(t, f'rm "{remote}"')
    need(any(x.startswith("OK app-patch-eboot ") for x in res), f"patch-eboot failed: {res}")
    return {"identity": ident, "upload": up, "patch": res}


def parse_test_status_lines(lines: list[str]) -> dict:
    parsed: dict[str, object] = {"raw": lines}
    fields: dict[str, str] = {}
    diag_lines: list[str] = []
    in_diag = False
    for ln in lines:
        if ln == "--- runner-diag ---":
            in_diag = True
            continue
        if ln == "END app-test-status":
            in_diag = False
            continue
        if in_diag:
            diag_lines.append(ln)
            continue
        if ln.startswith("OK app-test-status"):
            for tok in ln.split()[2:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    fields[k] = v
            continue
        if "=" in ln and not ln.startswith("ERR "):
            k, v = ln.split("=", 1)
            fields[k] = v
    parsed["fields"] = fields
    if diag_lines:
        parsed["runner_diag"] = diag_lines
    return parsed


def cmd_status(_args):
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        out = {
            "identity": ident,
            "wb_status": pty_cmd(t, "wb status"),
            "df_h": pty_cmd(t, "df -h"),
            "uptime": pty_cmd(t, "uptime"),
            "free_h": pty_cmd(t, "free -h"),
        }
    print(json.dumps(out, indent=2))


def cmd_apps(_args):
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        lines = pty_cmd(t, "app ls", timeout=60)
    print(json.dumps({"identity": ident, "apps": lines}, indent=2))


def cmd_exec(args):
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        for line in pty_cmd(t, args.command, timeout=args.timeout):
            print(line)


def cmd_push(args):
    local = Path(args.local).resolve()
    need(local.is_file(), f"Missing local file: {local}")
    leaf = args.remote_leaf or f"{local.stem}-{int(time.time())}{local.suffix}"
    res = sftp_push(local, leaf)
    with W.paired_terminal() as t:
        t.check()
        chk = pty_cmd(t, f'sha256sum "{res["remote"]}"')
    res["device_sha256_check"] = chk
    need(any(res["sha256"] in x for x in chk), f"Device SHA-256 mismatch: {chk}")
    print(json.dumps(res, indent=2))


def cmd_pull(args):
    res = sftp_pull(args.remote_leaf, Path(args.local).resolve())
    print(json.dumps(res, indent=2))


def cmd_pull_any(args):
    verify_and_print_pin()
    res = pull_any_remote(args.remote_path, Path(args.local).resolve(), quiet=False)
    print(json.dumps(res, indent=2))


def cmd_update(args):
    verify_and_print_pin()
    vpk = Path(args.vpk).resolve() if args.vpk else DEFAULT_VPK
    need(vpk.is_file(), f"Missing VPK: {vpk}")
    sha = sha256_file(vpk)
    build_tag = args.build_tag or DEFAULT_BUILD_TAG
    pkg = F.package(SimpleNamespace(vpk=vpk, sha256=sha, build=build_tag))
    target_ver = pkg["version"]
    leaf = f"workbench_{target_ver.replace('.', '')}-{sha[:12]}.vpk"
    remote = f"ux0:/VITA-POC/{leaf}"
    q = W.quoted_path(remote)

    with W.paired_terminal() as t:
        before_ident = t.check()
        need(before_ident["host_sha256"] == PIN, "Host pin mismatch")
        stat = F.reply(t, f"tree-stat {q}")

    if stat == ["TTY1 OK ABSENT"]:
        up = sftp_push(vpk, leaf, quiet=True)
    elif stat == ["TTY1 OK FILE"]:
        up = {"method": "reused-existing", "remote": remote, "bytes": pkg["size"], "sha256": sha}
    else:
        raise RuntimeError(f"Unexpected destination state: {stat}")

    with W.paired_terminal() as t:
        t.ch.settimeout(60)
        t.check()
        insp = F.reply(t, f"inspect {q}")
        expected_insp = [
            f"file bytes={pkg['size']} sha256={sha}",
            *pkg["members"],
            f"title_id=INAP00018 app_ver={target_ver} title=Vita Agent Workbench",
        ]
        need(sorted(insp) == sorted(expected_insp), f"Vita inspect mismatch: {insp}")
        pend0 = F.reply(t, "pending")
        if pend0 != [f"pending-core: {pkg['receipt']}"]:
            ack = F.reply(t, f"install {q} sha256={sha} --no-reload")
            need(any(x.startswith(f"OK install version={target_ver} title=INAP00018 ") for x in ack) and
                 not any(x.startswith(("ERR", "WARN")) for x in ack), f"Stage failed: {ack}")
        else:
            ack = ["reused-existing-stage"]
        pend1 = F.reply(t, "pending")
        need(pend1 == [f"pending-core: {pkg['receipt']}"], f"Pending mismatch: {pend1}")
        apply_out = handoff_reply(t, "update apply")
        err_apply = next((x for x in apply_out if x.startswith("ERR ")), None)
        need(err_apply is None, f"update apply refused: {apply_out}")

    t_wait = time.monotonic()
    deadline = t_wait + 150
    attempts = []
    after_ident = None
    time.sleep(4.0)
    while time.monotonic() < deadline:
        try:
            with W.paired_terminal() as t:
                t.ch.settimeout(20)
                cur = t.check()
                if cur["version"] != target_ver or cur["run"] == before_ident["run"]:
                    attempts.append({"seen": cur["version"], "run": cur["run"]})
                    time.sleep(2.0)
                    continue
                need(cur["build"] == build_tag and cur["host_sha256"] == PIN, f"Unexpected post-update identity: {cur}")
                pend_post = F.reply(t, "pending")
                need(pend_post == ["pending-core: no"], f"Queue not cleared: {pend_post}")
                wbs = pty_cmd(t, "wb status")
                rm_out = pty_cmd(t, f"rm {q}")
                after_ident = cur
                break
        except Exception as exc:
            attempts.append({"wait": repr(exc)})
            time.sleep(2.0)

    need(after_ident is not None, f"Timed out waiting for {target_ver} auto-return: {attempts[-4:]}")
    receipt = {
        "utc": F.utc(),
        "mode": "ZERO_BUTTON_AGENT_UPDATE",
        "physical_buttons_pressed": 0,
        "before": before_ident,
        "upload": up,
        "stage_ack": ack,
        "apply_reply": apply_out,
        "after": after_ident,
        "reboot_s": round(time.monotonic() - t_wait, 2),
        "wb_status": wbs,
        "inbox_cleanup": rm_out,
        "vpk_sha256": sha,
    }
    if args.receipt:
        safe_write_json(Path(args.receipt).resolve(), receipt)
    print(json.dumps(receipt, indent=2))


def cmd_patch_eboot(args):
    verify_and_print_pin()
    out = _patch_eboot_internal(args.title, args.eboot, ver=args.ver, keep=args.keep, quiet=True)
    print(json.dumps(out, indent=2))


def cmd_install_vpk(args):
    verify_and_print_pin()
    out = _install_vpk_internal(args.vpk, keep=args.keep, timeout=args.timeout, quiet=True)
    print(json.dumps(out, indent=2))


def cmd_put_data(args):
    verify_and_print_pin()
    local = Path(args.local).resolve()
    need(local.is_file(), f"Missing local file: {local}")
    tid = args.title.upper()
    need(bool(re.fullmatch(r"[A-Z0-9]{9}", tid)), f"Invalid 9-char TITLE_ID: {args.title!r}")
    dest_rel = (args.dest or local.name).replace("\\", "/").lstrip("/")
    need(bool(dest_rel) and '"' not in dest_rel and len(dest_rel) < 104,
         f"Invalid destination relative path: {dest_rel!r}")

    t0 = time.monotonic()
    stage_leaf = f"wb-data-{os.getpid()}-{int(time.time() * 1000) % 1000000}.tmp"
    up = sftp_push(local, stage_leaf)
    dest_full = f"ux0:/data/{tid}/{dest_rel}"
    ov_flag = " --overwrite" if args.overwrite else ""
    verify_out = None
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        put_out = pty_cmd(t, f'app data-put {tid} "/inbox/{stage_leaf}" "{dest_rel}"{ov_flag}', timeout=60)
        ok_line = next((ln for ln in put_out if ln.startswith("OK app-data-put ")), None)
        if not ok_line:
            # Clean up staged temp file if placement failed
            try:
                pty_cmd(t, f'rm "/inbox/{stage_leaf}"', timeout=15)
            except Exception:
                pass
            raise RuntimeError(f"app data-put failed: {put_out}")
        if args.verify_sha:
            sha_timeout = max(120.0, (up["bytes"] / 2_000_000.0) + 90.0)
            verify_out = pty_cmd(t, f'sha256sum "{dest_full}"', timeout=sha_timeout)
            got = next((ln.split()[0].lower() for ln in verify_out if re.match(r"^[0-9a-fA-F]{64}\s", ln)), None)
            need(got == up["sha256"], f"Post-move SHA-256 mismatch: expected {up['sha256']}, got {verify_out}")
    receipt = {
        "utc": F.utc(),
        "mode": "VERIFIED_APP_DATA_PUT",
        "identity": ident,
        "title": tid,
        "local": str(local),
        "destination": dest_full,
        "bytes": up["bytes"],
        "sha256": up["sha256"],
        "upload": up,
        "place_reply": put_out,
        "device_sha256_verify": verify_out,
        "total_s": round(time.monotonic() - t0, 2),
    }
    if args.receipt:
        safe_write_json(Path(args.receipt).resolve(), receipt)
    print(json.dumps(receipt, indent=2))


def cmd_close_app(args):
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        res = pty_cmd(t, f"app close {args.title}", timeout=30)
    print(json.dumps({"identity": ident, "close": res}, indent=2))


def _load_or_create_wake_key(create: bool = False) -> tuple[bytes, str]:
    p = WAKE_KEY_PATH
    if p.is_file():
        raw = p.read_text(encoding="utf8").strip().lower()
        need(bool(re.fullmatch(r"[0-9a-f]{64}", raw)) and int(raw, 16) != 0,
             f"Invalid wake key file: {p}")
        return bytes.fromhex(raw), raw
    if not create:
        raise RuntimeError(f"Missing wake key {p}; run `wb2.py watchdog enable` over paired SSH first")
    p.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_hex(32)
    p.write_text(raw + "\n", encoding="utf8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return bytes.fromhex(raw), raw


def wd_rpc(verb: str, timeout: float = 15.0) -> dict:
    """Mutual-HMAC WBWAKE1 client against *main SceShell watchdog on TCP :2224."""
    key_bytes, _ = _load_or_create_wake_key(create=False)
    with socket.create_connection((HOST, WAKE_PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        buf = bytearray()
        while b"\n" not in buf and len(buf) < 256:
            chunk = sock.recv(128)
            if not chunk:
                break
            buf.extend(chunk)
        greet = buf.decode("ascii", "replace").strip()
        m = re.fullmatch(r"WBWAKE1 CHALLENGE ([0-9a-f]{32})", greet)
        need(m is not None, f"Unexpected WBWAKE1 challenge from {HOST}:{WAKE_PORT}: {greet!r}")
        nonce = m.group(1)

        mac = hmac.new(key_bytes, f"WBWAKE1|REQ|{nonce}|{verb}".encode("ascii"), hashlib.sha256).hexdigest()
        sock.sendall(f"AUTH {verb} {mac}\n".encode("ascii"))

        rbuf = bytearray()
        while b"\n" not in rbuf and len(rbuf) < 1024:
            chunk = sock.recv(512)
            if not chunk:
                break
            rbuf.extend(chunk)
        reply = rbuf.decode("ascii", "replace").strip()
        need(reply.startswith("OK "), f"WBWAKE1 rejected {verb}: {reply!r}")
        pm = re.search(r"\bproof=([0-9a-f]{32})\b", reply)
        need(pm is not None, f"WBWAKE1 missing mutual-auth proof: {reply!r}")
        expected_proof = hmac.new(
            key_bytes, f"WBWAKE1|ACK|{nonce}|{verb}".encode("ascii"), hashlib.sha256
        ).hexdigest()[:32]
        need(hmac.compare_digest(pm.group(1), expected_proof), "WBWAKE1 server proof mismatch")

        fields: dict[str, str] = {}
        tokens = reply.split()
        status_word = tokens[1] if len(tokens) > 1 else ""
        for tok in tokens[2:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k != "proof":
                    fields[k] = v
        out = {
            "host": HOST,
            "wake_port": WAKE_PORT,
            "verb": verb,
            "status": status_word,
            "mutual_auth_verified": True,
            "fields": fields,
            "raw": reply,
        }
        if "apps" in fields:
            apps_raw = fields["apps"]
            parsed_apps = []
            if apps_raw and apps_raw != "-":
                for item in apps_raw.split(","):
                    if "@0x" in item:
                        nm, pid = item.split("@0x", 1)
                        parsed_apps.append({"title": nm, "pid": "0x" + pid})
                    else:
                        parsed_apps.append({"title": item})
            out["running_apps"] = parsed_apps
        return out


def _wait_for_ssh_ready(timeout_s: float = 25.0) -> tuple[dict, list[str]]:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            with W.paired_terminal() as t:
                t.ch.settimeout(15)
                ident = t.check()
                need(ident["host_sha256"] == PIN, f"Unexpected host key after wake: {ident}")
                wbs = pty_cmd(t, "wb status", timeout=15)
                return ident, wbs
        except Exception as exc:
            last_err = repr(exc)
            time.sleep(1.5)
    raise RuntimeError(f"Timed out after {timeout_s:.0f}s waiting for INAP00018 SSH LISTENING ({last_err})")


def ensure_ssh_awake(force: bool = False, timeout_s: float = 25.0) -> dict | None:
    """If SSH :2222 is closed, wake INAP00018 via authenticated WBWAKE1 :2224."""
    try:
        with socket.create_connection((HOST, PORT), timeout=2.0):
            return None
    except OSError:
        pass
    verb = "OPEN_FORCE" if force else "OPEN"
    wd = wd_rpc(verb)
    ident, _ = _wait_for_ssh_ready(timeout_s=timeout_s)
    return {"wake": wd, "identity": ident}


def cmd_watchdog(args):
    verify_and_print_pin()
    act = args.action or "status"
    wake_enroll_reply = None
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        if act == "reboot":
            res = handoff_reply(t, "app watchdog reboot")
        else:
            res = pty_cmd(t, f"app watchdog {act}", timeout=30)
            if act == "enable":
                _, key_hex = _load_or_create_wake_key(create=True)
                wake_enroll_reply = pty_cmd(t, f"app watchdog wake-key {key_hex}", timeout=30)
    out = {"identity": ident, "action": act, "reply": res}
    if wake_enroll_reply is not None:
        out["wake_key_enroll"] = wake_enroll_reply
    print(json.dumps(out, indent=2))


def cmd_wd(args):
    sub = args.wd_cmd
    if sub == "open":
        t0 = time.monotonic()
        # Fast-path check if SSH is already listening
        already = False
        try:
            with socket.create_connection((HOST, PORT), timeout=2.0):
                already = True
        except OSError:
            already = False
        if already and not args.force:
            verify_and_print_pin()
            ident, wbs = _wait_for_ssh_ready(timeout_s=10.0)
            receipt = {
                "utc": F.utc(),
                "mode": "AUTHENTICATED_WATCHDOG_OPEN",
                "physical_buttons_pressed": 0,
                "already_listening": True,
                "wake_rpc": None,
                "identity": ident,
                "wb_status": wbs,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        else:
            verb = "OPEN_FORCE" if args.force else "OPEN"
            wd = wd_rpc(verb)
            verify_and_print_pin()
            ident, wbs = _wait_for_ssh_ready(timeout_s=args.timeout)
            receipt = {
                "utc": F.utc(),
                "mode": "AUTHENTICATED_WATCHDOG_OPEN",
                "physical_buttons_pressed": 0,
                "already_listening": False,
                "wake_rpc": wd,
                "identity": ident,
                "wb_status": wbs,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        if args.receipt:
            safe_write_json(Path(args.receipt).resolve(), receipt)
        print(json.dumps(receipt, indent=2))
        return

    if sub == "launch":
        tid = args.title.upper()
        need(bool(re.fullmatch(r"[A-Z0-9]{9}", tid)), f"Invalid 9-char TITLE_ID: {args.title!r}")
        verb = f"LAUNCH_FORCE:{tid}" if args.force else f"LAUNCH:{tid}"
        print(json.dumps(wd_rpc(verb), indent=2))
        return

    if sub == "close":
        tid = args.title.upper()
        need(bool(re.fullmatch(r"[A-Z0-9]{9}", tid)), f"Invalid 9-char TITLE_ID: {args.title!r}")
        print(json.dumps(wd_rpc(f"CLOSE:{tid}"), indent=2))
        return

    if sub == "close-all":
        print(json.dumps(wd_rpc("CLOSE_ALL"), indent=2))
        return

    if sub == "ps":
        print(json.dumps(wd_rpc("PS"), indent=2))
        return

    if sub == "info":
        print(json.dumps(wd_rpc("INFO"), indent=2))
        return

    if sub == "screen-on":
        print(json.dumps(wd_rpc("SCREEN_ON"), indent=2))
        return

    raise RuntimeError(f"Unknown wd subcommand: {sub}")


def cmd_test_status(args):
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        cmd = "app test-status --diag" if args.diag else "app test-status"
        lines = pty_cmd(t, cmd, timeout=30)
    out = parse_test_status_lines(lines)
    out["identity"] = ident
    print(json.dumps(out, indent=2))


def cmd_run_test(args):
    verify_and_print_pin()
    t_overall = time.monotonic()
    deploy_step = None
    target_arg = args.target

    # Allow passing either a 9-char TITLE_ID OR a local .vpk path directly as target!
    vpk_to_install = args.vpk
    if not re.fullmatch(r"[A-Z0-9]{9}", target_arg):
        cand = Path(target_arg).resolve()
        need(cand.is_file() and cand.suffix.lower() == ".vpk",
             f"Target must be a 9-char uppercase TITLE_ID or an existing local .vpk file: {target_arg}")
        title = read_vpk_title_id(cand)
        vpk_to_install = str(cand)
    else:
        title = target_arg

    need(not (vpk_to_install and args.eboot), "Specify at most one of --vpk or --eboot")
    need(1 <= args.duration <= 600, "--duration must be 1..600 seconds")

    if vpk_to_install:
        deploy_step = {"kind": "install-vpk", **_install_vpk_internal(vpk_to_install, keep=False, quiet=True)}
        if deploy_step.get("title"):
            title = deploy_step["title"]
    elif args.eboot:
        deploy_step = {"kind": "patch-eboot", **_patch_eboot_internal(title, args.eboot, ver=args.ver, keep=False, quiet=True)}

    clean_targets = list(args.clean_logs or [])
    if args.done_file and not args.keep_done_file:
        in_inb, leaf = _is_inbox_path(args.done_file)
        if in_inb and leaf:
            clean_targets.append(f"ux0:/VITA-POC/{leaf}")

    cleaned = []
    with W.paired_terminal() as t:
        before_ident = t.check()
        need(before_ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        for cpath in dict.fromkeys(clean_targets):
            in_inb, leaf = _is_inbox_path(cpath)
            if in_inb and leaf:
                r = pty_cmd(t, f'rm "ux0:/VITA-POC/{leaf}"', timeout=20)
                cleaned.append({"path": f"ux0:/VITA-POC/{leaf}", "reply": r})

        cmd_parts = ["app", "test-run", title, "--duration", str(args.duration)]
        if args.done_file:
            cmd_parts.extend(["--done-file", f'"{args.done_file}"'])
        if args.done_grep:
            gfile, gpat = args.done_grep
            need('"' not in gpat, '--done-grep pattern must not contain double quotes')
            cmd_parts.extend(["--done-grep", f'"{gfile}"', f'"{gpat}"'])
        run_cmd_str = " ".join(cmd_parts)
        dispatch_out = handoff_reply(t, run_cmd_str)

    err_line = next((x for x in dispatch_out if x.startswith("ERR ")), None)
    need(err_line is None, f"app test-run failed: {dispatch_out}")
    ok_line = next((x for x in dispatch_out if x.startswith("OK app-test-run ")), None)
    job_id = None
    if ok_line:
        jm = re.search(r"\bjob=([0-9a-f]{16})\b", ok_line)
        if jm:
            job_id = jm.group(1)

    # Poll until INAP00022 closes the target app and relaunches INAP00018 (SSH LISTENING)
    t_wait = time.monotonic()
    wait_budget = max(90.0, float(args.duration) + 75.0)
    deadline = t_wait + wait_budget
    attempts = []
    after_ident = None
    status_lines: list[str] = []
    crashes_lines: list[str] = []
    time.sleep(3.0)
    while time.monotonic() < deadline:
        try:
            with W.paired_terminal() as t:
                t.ch.settimeout(20)
                cur = t.check()
                if cur["run"] == before_ident["run"]:
                    attempts.append({"same_run": cur["run"]})
                    time.sleep(1.5)
                    continue
                need(cur["host_sha256"] == PIN, f"Unexpected host key after return: {cur}")
                st_cmd = "app test-status --diag" if args.diag else "app test-status"
                status_lines = pty_cmd(t, st_cmd, timeout=30)
                crashes_lines = pty_cmd(t, "diag crashes --limit 5", timeout=30)
                after_ident = cur
                break
        except Exception as exc:
            attempts.append({"wait": type(exc).__name__})
            time.sleep(2.0)

    need(after_ident is not None,
         f"Timed out after {wait_budget:.0f}s waiting for PS Vita Agent Terminal auto-return (job={job_id})")

    parsed_status = parse_test_status_lines(status_lines)
    fields = parsed_status.get("fields", {})
    need(isinstance(fields, dict) and fields.get("source_run") == before_ident["run"],
         f"Returned test-status source_run mismatch (expected {before_ident['run']}): {status_lines}")
    if job_id is not None:
        need(fields.get("job_id") == job_id,
             f"Returned test-status job mismatch (expected {job_id}): {status_lines}")
    else:
        job_id = fields.get("job_id")
    need(bool(job_id), f"Missing job_id in test-status: {status_lines}")

    pulled_logs = []
    if args.logs:
        out_dir = Path(args.out_dir).resolve() if args.out_dir else (Path.cwd() / f"test-logs-{title.lower()}")
        out_dir.mkdir(parents=True, exist_ok=True)
        used_names: set[str] = set()
        for rlog in args.logs:
            base = Path(rlog.replace(":", "/")).name or "output.log"
            lname = base
            idx = 2
            while lname in used_names:
                lname = f"{idx}_{base}"
                idx += 1
            used_names.add(lname)
            ldst = out_dir / lname
            try:
                info = pull_any_remote(rlog, ldst, quiet=True)
                info["status"] = "ok"
                if info["bytes"] <= 262144:
                    raw = ldst.read_bytes()
                    if b"\x00" not in raw[:1024]:
                        txt_lines = raw.decode("utf8", "replace").splitlines()
                        info["preview_tail"] = txt_lines[-20:]
                        info["line_count"] = len(txt_lines)
                pulled_logs.append(info)
            except Exception as exc:
                pulled_logs.append({"remote": rlog, "local": str(ldst), "status": "missing_or_error", "error": str(exc)})

    receipt = {
        "utc": F.utc(),
        "mode": "AUTONOMOUS_CLOSED_LOOP_APP_TEST",
        "physical_buttons_pressed": 0,
        "title": title,
        "job_id": job_id,
        "deploy": deploy_step,
        "cleaned_before_run": cleaned,
        "before": before_ident,
        "dispatch_reply": dispatch_out,
        "after": after_ident,
        "roundtrip_s": round(time.monotonic() - t_wait, 2),
        "total_workflow_s": round(time.monotonic() - t_overall, 2),
        "test_result": fields,
        "runner_diag": parsed_status.get("runner_diag"),
        "crash_index_top5": crashes_lines,
        "logs": pulled_logs,
    }
    if args.receipt:
        safe_write_json(Path(args.receipt).resolve(), receipt)
    print(json.dumps(receipt, indent=2))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--auto-wake", action="store_true",
                    help="If INAP00018 :2222 is closed, wake it via authenticated *main watchdog :2224 first")
    sub = ap.add_subparsers(dest="sub", required=True)

    sub.add_parser("status", help="Show PC-verified host key + Vita status, storage, RAM & clocks")
    sub.add_parser("apps", help="List all installed user applications on ux0:/app")

    p_ex = sub.add_parser("exec", help="Execute a shell command/pipeline over paired PTY")
    p_ex.add_argument("command")
    p_ex.add_argument("--timeout", type=float, default=60.0)

    p_up = sub.add_parser("update", help="Zero-button Workbench core update via Turbo SFTP + WBQ2 + INAP00019")
    p_up.add_argument("vpk", nargs="?", help="Path to workbench_XXXX.vpk")
    p_up.add_argument("--build-tag", default=DEFAULT_BUILD_TAG)
    p_up.add_argument("--receipt", help="Optional JSON receipt output path")

    p_pu = sub.add_parser("push", help="Upload file to /inbox via Turbo SFTP + verify SHA-256")
    p_pu.add_argument("local")
    p_pu.add_argument("remote_leaf", nargs="?")

    p_pl = sub.add_parser("pull", help="Download file from /inbox via Turbo SFTP")
    p_pl.add_argument("remote_leaf")
    p_pl.add_argument("local")

    p_pa = sub.add_parser("pull-any", help="Download any readable Vita file (/inbox, ux0:/data/<TITLE>/..., ur0:/...)")
    p_pa.add_argument("remote_path")
    p_pa.add_argument("local")

    p_pe = sub.add_parser("patch-eboot", help="Generic atomic eboot patch for any user title")
    p_pe.add_argument("title")
    p_pe.add_argument("eboot")
    p_pe.add_argument("--ver", help="Optional XX.YY APP_VER update in param.sfo")
    p_pe.add_argument("--keep", action="store_true")

    p_iv = sub.add_parser("install-vpk", help="Install any non-system user VPK")
    p_iv.add_argument("vpk")
    p_iv.add_argument("--keep", action="store_true")
    p_iv.add_argument("--timeout", type=float, default=1800.0)

    p_pd = sub.add_parser("put-data", help="Upload and atomically place a file into ux0:/data/<USER_TITLE>/<DEST>")
    p_pd.add_argument("title", help="9-char mutable user TITLE_ID (e.g. SOTNPERF2)")
    p_pd.add_argument("local", help="Local file path on PC")
    p_pd.add_argument("--dest", help="Relative destination path under ux0:/data/<TITLE>/ (default: local filename)")
    p_pd.add_argument("--overwrite", action="store_true", help="Atomically replace existing destination file")
    p_pd.add_argument("--verify-sha", action="store_true", help="Run post-move on-Vita sha256sum verification")
    p_pd.add_argument("--receipt", help="Optional JSON receipt output path")

    p_cl = sub.add_parser("close-app", help="Destroy a running background/other user title by TITLE_ID")
    p_cl.add_argument("title")

    p_wd = sub.add_parser("watchdog", help="Inspect, enable (+enroll wake key), disable, or reload-reboot the *main watchdog")
    p_wd.add_argument("action", nargs="?", default="status", choices=["status", "enable", "disable", "reboot"])

    p_wctl = sub.add_parser("wd", help="Authenticated *main SceShell watchdog control plane (works even when INAP00018 is closed)")
    wsub = p_wctl.add_subparsers(dest="wd_cmd", required=True)
    p_wo = wsub.add_parser("open", help="Open Vita Agent Workbench (INAP00018) and wait for verified SSH LISTENING")
    p_wo.add_argument("--force", action="store_true", help="Cleanly close any running foreground user app first")
    p_wo.add_argument("--timeout", type=float, default=25.0)
    p_wo.add_argument("--receipt", help="Optional JSON receipt output path")
    p_wl = wsub.add_parser("launch", help="Launch any non-system user app directly from SceShell")
    p_wl.add_argument("title", help="9-char TITLE_ID (e.g. SOTNPERF1, VITASHELL)")
    p_wl.add_argument("--force", action="store_true", help="Cleanly close any running foreground user app first")
    p_wc = wsub.add_parser("close", help="Cleanly close a running non-system user app (0 popups)")
    p_wc.add_argument("title", help="9-char TITLE_ID")
    wsub.add_parser("close-all", help="Cleanly close any running foreground user app (returns to LiveArea)")
    wsub.add_parser("ps", help="List currently running apps + PIDs from SceShell")
    wsub.add_parser("info", help="Collect live Vita telemetry: running apps, battery, clocks, uptime, latest crash dump")
    wsub.add_parser("screen-on", help="Wake Vita OLED display via ScePower")

    p_ts = sub.add_parser("test-status", help="Read latest autonomous test-runner result from Vita")
    p_ts.add_argument("--diag", action="store_true", help="Include INAP00021/INAP00022 runner diagnostic log")

    p_rt = sub.add_parser("run-test", help="End-to-end closed-loop install/patch -> launch -> watch -> close -> return -> pull logs")
    p_rt.add_argument("target", help="9-char TITLE_ID (e.g. SOTNPERF1) or local .vpk path")
    p_rt.add_argument("--vpk", help="Optional local .vpk to install before launching")
    p_rt.add_argument("--eboot", help="Optional local eboot.bin to hot-patch before launching")
    p_rt.add_argument("--ver", help="Optional XX.YY version when using --eboot")
    p_rt.add_argument("--duration", type=int, default=30, help="Max runtime in seconds before auto-close (1..600, default 30)")
    p_rt.add_argument("--done-file", help="Stop & return early as soon as this Vita file exists (e.g. ux0:/VITA-POC/done.txt)")
    p_rt.add_argument("--keep-done-file", action="store_true", help="Do not pre-delete --done-file in /inbox before launch")
    p_rt.add_argument("--done-grep", nargs=2, metavar=("REMOTE_FILE", "SUBSTRING"),
                      help="Stop & return early when REMOTE_FILE contains SUBSTRING (e.g. ux0:/VITA-POC/app.log DONE:)")
    p_rt.add_argument("--clean-logs", nargs="*", help="Optional /inbox files to delete before launching")
    p_rt.add_argument("--logs", nargs="*", help="Remote log/CSV files (/inbox or ux0:/data/<TITLE>/...) to pull after return")
    p_rt.add_argument("--out-dir", help="Local directory for pulled --logs")
    p_rt.add_argument("--diag", action="store_true", help="Include INAP00021/INAP00022 watchdog trace in receipt")
    p_rt.add_argument("--receipt", help="Optional path to save full JSON receipt")

    args = ap.parse_args()
    if getattr(args, "auto_wake", False) and args.sub != "wd":
        ensure_ssh_awake()
    {
        "status": cmd_status,
        "apps": cmd_apps,
        "exec": cmd_exec,
        "update": cmd_update,
        "push": cmd_push,
        "pull": cmd_pull,
        "pull-any": cmd_pull_any,
        "patch-eboot": cmd_patch_eboot,
        "install-vpk": cmd_install_vpk,
        "put-data": cmd_put_data,
        "close-app": cmd_close_app,
        "watchdog": cmd_watchdog,
        "wd": cmd_wd,
        "test-status": cmd_test_status,
        "run-test": cmd_run_test,
    }[args.sub](args)


if __name__ == "__main__":
    main()
