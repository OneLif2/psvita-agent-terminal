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
DEFAULT_VPK = ROOT / "build/workbench_0244.vpk"
DEFAULT_BUILD_TAG = "02.44-auto-test"
VITA_NET_LOSS_REMOTE = "/inbox/wb-net-loss.log"
VITA_NET_LOSS_LEAF = "wb-net-loss.log"
VITA_ERR_LOG_REMOTE = "/inbox/wb-err.log"
VITA_ERR_LOG_LEAF = "wb-err.log"
VITA_SYS_NOTICE_REMOTE = "/inbox/wb-system-notice.log"
VITA_SYS_NOTICE_LEAF = "wb-system-notice.log"


def parse_sys_notice_line(line: str) -> dict | None:
    s = line.strip()
    if not s.startswith("SYS_NOTICE "):
        return None
    msg = ""
    head = s
    if " msg=" in s:
        head, msg = s.split(" msg=", 1)
    fields = {}
    for tok in head.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            fields[k] = v
    if msg:
        fields["msg"] = msg
    fields["raw"] = s
    return fields


def emit_pc_system_notices(lines: list[str], *, stream=None) -> list[dict]:
    out_stream = stream if stream is not None else sys.stderr
    parsed = []
    for ln in lines or []:
        rec = parse_sys_notice_line(ln)
        if not rec:
            continue
        parsed.append(rec)
        kind = rec.get("kind", "NOTICE")
        msg = rec.get("msg") or rec.get("raw", "")
        print(f"[WB2 VITA SYSTEM NOTICE] [{kind}] {msg}", file=out_stream)
    return parsed


def emit_wd_info_modal_warning(info: dict, *, stream=None) -> None:
    out_stream = stream if stream is not None else sys.stderr
    f = (info or {}).get("fields") or {}
    ux0_rc = f.get("ux0_rc", "0x00000000")
    if ux0_rc and ux0_rc.lower() != "0x00000000":
        kc = f.get("key_cached", "0")
        print(
            f"[WB2 VITA UX0 I/O FAULT] SceShell watchdog detected ux0: sceIoOpen failure "
            f"(ux0_rc={ux0_rc}, key_cached={kc}; :2224 kept alive on RAM-cached key). "
            f"Run `wb2.py recover` (or `wb2.py wd reboot --open`) for zero-button cold reboot recovery.",
            file=out_stream,
        )
    modal = f.get("modal", "none")
    cd_done = f.get("cd_done", "0")
    cd_prog = f.get("cd_prog", "0")
    crash = f.get("crash", "-")
    if modal == "C2-12828-1" or cd_done == "1" or (cd_prog.isdigit() and int(cd_prog) > 0):
        print(
            f"[WB2 VITA SYSTEM NOTICE] [C2-12828-1] An error has occurred in the following application. "
            f"(C2-12828-1) Saved Core File Succeeded. ux0:data/{crash} "
            f"(cd_done={cd_done} cd_prog={cd_prog}% — run `wb2.py wd reboot --open` to clear modal)",
            file=out_stream,
        )
    elif modal == "SHELL_MODAL_BLOCKED":
        print(
            "[WB2 VITA SYSTEM NOTICE] [SHELL_MODAL_BLOCKED] SceShell accepted a launch (urc=0) "
            "but the app never started — likely blocked by Sony's 'The following application will close.' "
            "dialog, an SD2Vita popup, or Lock Screen. Tap OK/No on Vita or run `wb2.py recover` / "
            "`wb2.py wd reboot --open` for zero-button recovery.",
            file=out_stream,
        )


def _inbox_file_exists(t, leaf: str) -> bool:
    """Quietly check ux0:/VITA-POC/<leaf> via tree-stat (TTY1 OK FILE vs TTY1 OK ABSENT)
    so probing optional files never prints red ERR messages on the Vita OLED or wb-err.log."""
    clean = leaf.lstrip("/")
    q = W.quoted_path(f"ux0:/VITA-POC/{clean}")
    st = pty_cmd(t, f"tree-stat {q}", timeout=15)
    return any(ln.strip() == "TTY1 OK FILE" for ln in st)


def _fetch_vita_sys_notices(t, tail_n: int = 5) -> list[dict]:
    if not _inbox_file_exists(t, VITA_SYS_NOTICE_LEAF):
        return []
    lines = pty_cmd(t, f"tail -{tail_n} {VITA_SYS_NOTICE_REMOTE}", timeout=15)
    if not lines or any(ln.startswith("ERR ") for ln in lines):
        return []
    return emit_pc_system_notices(lines)


def pc_net_loss_log_path() -> Path:
    env = os.environ.get("WB_NET_LOG", "").strip()
    if env:
        return Path(env)
    base = ROOT.parent if re.fullmatch(r"v\d+\.\d+", ROOT.name) else ROOT
    return base / "logs" / "wb-connection-loss.jsonl"


def pc_err_log_path() -> Path:
    env = os.environ.get("WB_ERR_LOG", "").strip()
    if env:
        return Path(env)
    base = ROOT.parent if re.fullmatch(r"v\d+\.\d+", ROOT.name) else ROOT
    return base / "logs" / "wb-errors.jsonl"


def record_pc_error(cmd_argv: list[str], phase: str, kind: str, message: str,
                    *, port: int | None = None, probe_2224: bool = False,
                    wd_2224_ok: bool | None = None) -> Path:
    now_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    now_local = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime())
    entry = {
        "utc": now_utc,
        "local": now_local,
        "cmd": cmd_argv,
        "host": HOST,
        "phase": phase,
        "kind": kind,
        "error": str(message)[:400],
    }
    if port is not None:
        entry["port"] = port
    if wd_2224_ok is not None:
        entry["wd_2224_reachable"] = bool(wd_2224_ok)
    elif probe_2224 and port == PORT:
        entry["wd_2224_reachable"] = _probe_tcp(WAKE_PORT, timeout=1.5)
    p = pc_err_log_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return p


def _probe_tcp(port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((HOST, port), timeout=timeout):
            return True
    except OSError:
        return False


def record_pc_connection_loss(cmd_argv: list[str], phase: str, port: int, exc: BaseException,
                              *, probe_2224: bool = True, wd_2224_ok: bool | None = None) -> Path:
    now_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    now_local = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime())
    entry = {
        "utc": now_utc,
        "local": now_local,
        "cmd": cmd_argv,
        "host": HOST,
        "port": port,
        "phase": phase,
        "error_type": type(exc).__name__,
        "error": str(exc),
    }
    if wd_2224_ok is not None:
        entry["wd_2224_reachable"] = bool(wd_2224_ok)
    elif probe_2224 and port == PORT:
        entry["wd_2224_reachable"] = _probe_tcp(WAKE_PORT, timeout=1.5)
    p = pc_net_loss_log_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print(f"[WB2 NET-LOSS LOGGED] {p} ({entry['error_type']}: {entry['error']})", file=sys.stderr)
    return p


def _is_connection_loss_exc(exc: BaseException) -> bool:
    if isinstance(exc, (OSError, TimeoutError, ConnectionError, paramiko.SSHException)):
        return True
    if isinstance(exc, RuntimeError):
        msg = str(exc).lower()
        return any(k in msg for k in (
            "timed out", "timeout", "connection", "banner", "reset", "refused",
            "unreachable", "broken pipe", "eof", "not listening", "network"
        ))
    return False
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


def _normalize_inbox_leaf(remote_leaf: str) -> str:
    s = remote_leaf.strip()
    for pfx in ("ux0:/VITA-POC/", "ux0:VITA-POC/", "/ux0/VITA-POC/", "/inbox/"):
        if s.startswith(pfx):
            return s[len(pfx):].lstrip("/")
    return s.lstrip("/")


def sftp_pull(remote_leaf: str, local: Path, quiet: bool = False) -> dict:
    remote_leaf = _normalize_inbox_leaf(remote_leaf)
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
    for pfx in ("ux0:/VITA-POC/", "ux0:VITA-POC/", "/ux0/VITA-POC/", "/inbox/"):
        if remote_path.startswith(pfx):
            return True, remote_path[len(pfx):].lstrip("/")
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


def parse_wb_status_fields(lines: list[str]) -> dict[str, str]:
    """Parse key=value fields from `wb status` output lines."""
    fields: dict[str, str] = {}
    for ln in lines or []:
        s = ln.strip()
        if not s or s.startswith("END "):
            continue
        for tok in s.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                fields[k] = v
    return fields


def parse_screen_on_line(lines: list[str]) -> dict[str, str]:
    """Parse key=value fields from `screen-on` / `wake screen` output."""
    fields: dict[str, str] = {}
    for ln in lines or []:
        s = ln.strip()
        if s.startswith("OK screen-on "):
            fields["ok"] = "1"
            for tok in s.split()[2:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    fields[k] = v
            return fields
        if s.startswith("ERR "):
            fields["ok"] = "0"
            fields["error"] = s
    return fields


def cmd_status(args):
    verify_and_print_pin()
    auto_woke = False
    screen_on_out = None
    with open_paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        wbs = pty_cmd(t, "wb status")
        if getattr(args, "wake", False):
            wf = parse_wb_status_fields(wbs)
            if wf.get("overlay") != "no" or wf.get("foreground") != "ready":
                screen_on_out = pty_cmd(t, "screen-on", timeout=15)
                auto_woke = True
                wbs = pty_cmd(t, "wb status")
        out = {
            "identity": ident,
            "wb_status": wbs,
            "df_h": pty_cmd(t, "df -h"),
            "uptime": pty_cmd(t, "uptime"),
            "free_h": pty_cmd(t, "free -h"),
            "system_notices": _fetch_vita_sys_notices(t, tail_n=5),
        }
        if auto_woke:
            out["auto_woke"] = True
            out["screen_on"] = screen_on_out
    print(json.dumps(out, indent=2))


def cmd_wake(args):
    """Wake Vita OLED display & bring Workbench foreground-ready over SSH (with optional :2224 fallback)."""
    t0 = time.monotonic()
    timeout_s = float(getattr(args, "timeout", 25.0))
    no_wd = bool(getattr(args, "no_wd_fallback", False))
    force_open = bool(getattr(args, "force", False))
    require_ready = bool(getattr(args, "require_ready", False))

    ident = None
    screen_on_lines = None
    screen_on_fields: dict[str, str] = {}
    wbs = None
    wb_fields: dict[str, str] = {}
    ssh_err = None
    wd_screen_on = None
    wd_open = None
    wd_err = None
    method = "ssh_screen_on"

    # Tier 1: Direct paired-SSH `screen-on` (zero disconnect, zero app restart).
    try:
        verify_and_print_pin()
        with open_paired_terminal() as t:
            t.ch.settimeout(min(12.0, timeout_s))
            ident = t.check()
            need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
            screen_on_lines = pty_cmd(t, "screen-on", timeout=15)
            screen_on_fields = parse_screen_on_line(screen_on_lines)
            wbs = pty_cmd(t, "wb status", timeout=15)
            wb_fields = parse_wb_status_fields(wbs)
    except Exception as exc:
        ssh_err = f"{type(exc).__name__}: {exc}"

    ready = (wb_fields.get("overlay") == "no" and wb_fields.get("foreground") == "ready")

    # Tier 2: If SSH was unreachable OR overlay=yes persisted (e.g. LiveArea covering WB),
    # wake OLED via :2224 SCREEN_ON + bring INAP00018 to foreground via OPEN / OPEN_FORCE,
    # then confirm over SSH `screen-on` + `wb status`.
    if not ready and not no_wd:
        try:
            wd_screen_on = wd_rpc("SCREEN_ON", timeout=6.0)
            wd_info = wd_rpc("INFO", timeout=6.0)
            wb_running = (wd_info.get("fields") or {}).get("wb_running", "0") == "1"
            if ssh_err is not None or not wb_running or wb_fields.get("overlay") == "yes":
                verb = "OPEN_FORCE" if force_open else "OPEN"
                wd_open = wd_rpc(verb, timeout=12.0)
                method = f"wd_{verb.lower()}+ssh_screen_on"
            else:
                method = "wd_screen_on+ssh_screen_on"
            ident, wbs = _wait_for_ssh_ready(timeout_s=timeout_s)
            with W.paired_terminal() as t:
                t.ch.settimeout(min(12.0, timeout_s))
                ident = t.check()
                need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
                screen_on_lines = pty_cmd(t, "screen-on", timeout=15)
                screen_on_fields = parse_screen_on_line(screen_on_lines)
                wbs = pty_cmd(t, "wb status", timeout=15)
                wb_fields = parse_wb_status_fields(wbs)
            ready = (wb_fields.get("overlay") == "no" and wb_fields.get("foreground") == "ready")
        except Exception as exc:
            wd_err = f"{type(exc).__name__}: {exc}"

    out = {
        "utc": F.utc(),
        "mode": "SSH_WAKE",
        "method": method,
        "ready": ready,
        "overlay": wb_fields.get("overlay", screen_on_fields.get("overlay", "unknown")),
        "foreground": wb_fields.get("foreground", screen_on_fields.get("foreground", "unknown")),
        "focus_reason": wb_fields.get("focus_reason", screen_on_fields.get("focus_reason", "unknown")),
        "was_idle_off": screen_on_fields.get("was_idle_off", "unknown"),
        "display_rc": screen_on_fields.get("rc", "unknown"),
        "identity": ident,
        "screen_on": screen_on_lines,
        "wb_status": wbs,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    if wd_screen_on is not None:
        out["wd_screen_on"] = wd_screen_on
    if wd_open is not None:
        out["wd_open"] = wd_open
    if ssh_err is not None:
        out["initial_ssh_error"] = ssh_err
    if wd_err is not None:
        out["wd_fallback_error"] = wd_err
    if not ready:
        out["note"] = (
            "Display wake was issued, but Vita still reports overlay!=no or foreground!=ready "
            "(for example, Sony's hardware Lock Screen peel after sleep/reboot may still be up)."
        )
    print(json.dumps(out, indent=2))
    if require_ready and not ready:
        raise SystemExit(1)
    if screen_on_lines is None and wd_screen_on is None:
        raise RuntimeError(f"Unable to wake Vita over SSH ({ssh_err}) or :2224 ({wd_err})")


def cmd_apps(_args):
    verify_and_print_pin()
    with open_paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        lines = pty_cmd(t, "app ls", timeout=60)
    print(json.dumps({"identity": ident, "apps": lines}, indent=2))


def cmd_exec(args):
    verify_and_print_pin()
    with open_paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        lines = pty_cmd(t, args.command, timeout=args.timeout)
        for line in lines:
            print(line)
        err_lines = [ln for ln in lines if ln.startswith("ERR ")]
        if err_lines:
            record_pc_error(sys.argv[1:], "cmd:exec", "RemoteCommandError", err_lines[0], port=PORT)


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


def _is_transient_preauth_ssh_err(exc: BaseException) -> bool:
    """True for transient single-slot close/banner race errors; NEVER for TrustRefused."""
    if isinstance(exc, getattr(W, "TrustRefused", ())):
        return False
    if isinstance(exc, (paramiko.SSHException, ConnectionResetError, EOFError)):
        return True
    return False


import contextlib


@contextlib.contextmanager
def open_paired_terminal(retries: int = 1, backoff_s: float = 1.5):
    """Open W.paired_terminal() with bounded pre-auth retry for single-slot close races.

    Never retries TrustRefused (host-key mismatch) or post-connect command errors.
    """
    attempt = 0
    while True:
        cm = W.paired_terminal()
        try:
            term = cm.__enter__()
        except BaseException as exc:
            if attempt < retries and _is_transient_preauth_ssh_err(exc):
                attempt += 1
                time.sleep(backoff_s)
                continue
            raise
        try:
            yield term
        except BaseException:
            if not cm.__exit__(*sys.exc_info()):
                raise
        else:
            cm.__exit__(None, None, None)
        return


def _try_ssh_status_once(timeout_s: float = 8.0) -> tuple[dict, list[str]] | None:
    """Single real paired-SSH status check (never opens a raw probe socket to :2222)."""
    try:
        with open_paired_terminal(retries=1, backoff_s=1.2) as t:
            t.ch.settimeout(timeout_s)
            ident = t.check()
            need(ident["host_sha256"] == PIN, f"Unexpected host key: {ident}")
            wbs = pty_cmd(t, "wb status", timeout=timeout_s)
            return ident, wbs
    except W.TrustRefused:
        raise
    except Exception:
        return None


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
        except W.TrustRefused:
            raise
        except Exception as exc:
            last_err = repr(exc)
            time.sleep(1.5)
    raise RuntimeError(f"Timed out after {timeout_s:.0f}s waiting for INAP00018 SSH LISTENING ({last_err})")


def _should_auto_reboot_on_modal(info_doc: dict | None, *, explicit_reboot: bool, no_reboot: bool) -> tuple[bool, str]:
    """Decide whether a SceShell LiveArea modal block should auto-trigger REBOOT_OPEN.

    02.44 default: automatically reboot-open whenever NO user app is running
    (apps=- / count=0, so zero unsaved game progress can be lost), unless the
    caller opted out with --no-reboot-on-modal. If a foreground game IS running,
    fail closed unless --reboot-on-modal was passed explicitly.
    """
    if no_reboot:
        return False, "disabled_by_flag"
    fields = (info_doc or {}).get("fields") or {}
    running_apps = (info_doc or {}).get("running_apps") or []
    try:
        cnt = int(fields.get("count", "0") or "0")
    except ValueError:
        cnt = 1
    apps_str = (fields.get("apps") or "-").strip()
    has_running_app = bool(running_apps) or cnt > 0 or (apps_str not in ("", "-"))
    if explicit_reboot:
        return True, "explicit_flag"
    if not has_running_app:
        return True, "safe_no_running_apps"
    return False, f"running_app_present({apps_str})"


def _reboot_open_for_modal(timeout_s: float = 55.0) -> tuple[dict, dict, list[str]]:
    """Cold-reboot Vita via :2224 REBOOT_OPEN to clear a stuck LiveArea modal and wait for SSH."""
    wd_rb = wd_rpc("REBOOT_OPEN", timeout=8.0)
    marker_ok = (wd_rb.get("fields") or {}).get("marker_ok", "1")
    time.sleep(14.0)
    wait_budget = max(55.0, float(timeout_s))
    if marker_ok == "0":
        wd_deadline = time.monotonic() + wait_budget
        while time.monotonic() < wd_deadline:
            try:
                post_info = wd_rpc("INFO", timeout=4.0)
                if (post_info.get("fields") or {}).get("wb_running") == "0":
                    wd_rb["post_reboot_open"] = wd_rpc("OPEN", timeout=8.0)
                break
            except Exception:
                time.sleep(2.0)
    ident, wbs = _wait_for_ssh_ready(timeout_s=wait_budget)
    return wd_rb, ident, wbs


def ensure_ssh_awake(force: bool = False, timeout_s: float = 25.0) -> dict | None:
    """If SSH :2222 is unreachable or wedged, wake/relaunch INAP00018 via authenticated :2224."""
    if not force:
        live = _try_ssh_status_once(timeout_s=6.0)
        if live is not None:
            return None
    verb = "OPEN_FORCE" if force else "OPEN"
    wd = wd_rpc(verb)
    if not force and wd.get("status") == "ALREADY_RUNNING":
        live = _try_ssh_status_once(timeout_s=5.0)
        if live is not None:
            return {"wake": wd, "identity": live[0]}
        wd_force = wd_rpc("OPEN_FORCE")
        ident, _ = _wait_for_ssh_ready(timeout_s=timeout_s)
        return {"wake": wd, "escalated_open_force": wd_force, "identity": ident}
    if (wd.get("fields") or {}).get("auto_reboot") == "1":
        print(
            "[WB2 VITA MODAL RECOVERY] Watchdog 02.44 initiated zero-button REBOOT_OPEN for SHELL_MODAL_BLOCKED; waiting for SSH...",
            file=sys.stderr,
        )
        time.sleep(14.0)
        ident, _ = _wait_for_ssh_ready(timeout_s=max(55.0, timeout_s))
        return {"wake": wd, "recovered_from_modal": True, "identity": ident}
    started, info_chk = _wait_wb_process_started(wait_s=min(6.0, float(timeout_s)))
    if not started:
        if info_chk is not None:
            emit_wd_info_modal_warning(info_chk)
        do_rb, rb_why = _should_auto_reboot_on_modal(info_chk, explicit_reboot=False, no_reboot=False)
        if do_rb:
            print(
                f"[WB2 VITA MODAL RECOVERY] INAP00018 stalled after OPEN ({rb_why}); "
                "auto-clearing stuck LiveArea modal via zero-button REBOOT_OPEN...",
                file=sys.stderr,
            )
            wd_rb, ident, _ = _reboot_open_for_modal(timeout_s=max(55.0, timeout_s))
            return {"wake": wd, "modal_recovery_reboot": wd_rb, "recovered_from_modal": True, "identity": ident}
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


def _wait_wb_process_started(wait_s: float = 6.0) -> tuple[bool, dict | None]:
    """Poll :2224 INFO for up to wait_s seconds to confirm INAP00018 actually spawned.
    Detects SceShell modal blocks (e.g. 'The following application will close.') in ~6s
    instead of waiting 25-32s for SSH ConnectionRefusedError."""
    deadline = time.monotonic() + max(1.0, wait_s)
    last_info = None
    while time.monotonic() < deadline:
        try:
            last_info = wd_rpc("INFO", timeout=4.0)
            if (last_info.get("fields") or {}).get("wb_running") == "1":
                return True, last_info
        except Exception:
            pass
        time.sleep(1.0)
    return False, last_info


def cmd_wd(args):
    sub = args.wd_cmd
    if sub == "open":
        t0 = time.monotonic()
        verify_and_print_pin()
        # Real paired-SSH check first (never open a raw probe socket to single-slot :2222).
        live = None if args.force else _try_ssh_status_once(timeout_s=8.0)
        if live is not None:
            ident, wbs = live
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
            explicit_rb = bool(getattr(args, "reboot_on_modal", False))
            no_rb = bool(getattr(args, "no_reboot_on_modal", False))
            recovered_from_modal = False
            pre_info = None
            try:
                pre_info = wd_rpc("INFO", timeout=4.0)
                emit_wd_info_modal_warning(pre_info)
            except Exception:
                pre_info = None
            pre_f = (pre_info or {}).get("fields") or {}
            if (not args.force and pre_f.get("wb_running") == "0"
                    and pre_f.get("modal") == "SHELL_MODAL_BLOCKED"):
                do_rb, rb_why = _should_auto_reboot_on_modal(
                    pre_info, explicit_reboot=explicit_rb, no_reboot=no_rb
                )
                if do_rb:
                    print(
                        f"[WB2 VITA MODAL RECOVERY] Watchdog already reports modal=SHELL_MODAL_BLOCKED ({rb_why}); "
                        "auto-clearing stuck LiveArea modal via zero-button REBOOT_OPEN...",
                        file=sys.stderr,
                    )
                    wd_rb, ident, wbs = _reboot_open_for_modal(timeout_s=max(55.0, float(args.timeout)))
                    wd = {"pre_info": pre_info, "modal_recovery_reboot": wd_rb}
                    recovered_from_modal = True
                    receipt = {
                        "utc": F.utc(),
                        "mode": "AUTHENTICATED_WATCHDOG_OPEN",
                        "physical_buttons_pressed": 0,
                        "already_listening": False,
                        "recovered_from_modal": True,
                        "wake_rpc": wd,
                        "identity": ident,
                        "wb_status": wbs,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                    }
                    if args.receipt:
                        safe_write_json(Path(args.receipt).resolve(), receipt)
                    print(json.dumps(receipt, indent=2))
                    return
            verb = "OPEN_FORCE" if args.force else "OPEN"
            wd = wd_rpc(verb)
            if not args.force and wd.get("status") == "ALREADY_RUNNING":
                recheck = _try_ssh_status_once(timeout_s=5.0)
                if recheck is not None:
                    ident, wbs = recheck
                    receipt = {
                        "utc": F.utc(),
                        "mode": "AUTHENTICATED_WATCHDOG_OPEN",
                        "physical_buttons_pressed": 0,
                        "already_listening": True,
                        "wake_rpc": wd,
                        "identity": ident,
                        "wb_status": wbs,
                        "elapsed_s": round(time.monotonic() - t0, 2),
                    }
                    if args.receipt:
                        safe_write_json(Path(args.receipt).resolve(), receipt)
                    print(json.dumps(receipt, indent=2))
                    return
                wd_force = wd_rpc("OPEN_FORCE")
                wd = {"initial_open": wd, "escalated_open_force": wd_force}
            if (wd.get("fields") or {}).get("auto_reboot") == "1":
                print(
                    "[WB2 VITA MODAL RECOVERY] Watchdog 02.44 initiated zero-button REBOOT_OPEN for SHELL_MODAL_BLOCKED; waiting for SSH...",
                    file=sys.stderr,
                )
                time.sleep(14.0)
                ident, wbs = _wait_for_ssh_ready(timeout_s=max(55.0, float(args.timeout)))
                recovered_from_modal = True
            else:
                started, info_chk = _wait_wb_process_started(wait_s=min(6.0, float(args.timeout)))
                if not started:
                    if info_chk is not None:
                        emit_wd_info_modal_warning(info_chk)
                    modal_val = ((info_chk or {}).get("fields") or {}).get("modal", "none")
                    do_rb, rb_why = _should_auto_reboot_on_modal(
                        info_chk, explicit_reboot=explicit_rb, no_reboot=no_rb
                    )
                    print(
                        f"[WB2 VITA MODAL BLOCKED] INAP00018 never started (wb_running=0, modal={modal_val}) "
                        "within 6s after SceShell OPEN (urc=0x00000000). SceShell is blocked by a LiveArea dialog "
                        "(e.g. 'The following application will close.' or SD2Vita prompt) or Lock Screen.",
                        file=sys.stderr,
                    )
                    if do_rb:
                        print(
                            f"[WB2 VITA MODAL RECOVERY] Auto-clearing stuck LiveArea modal via zero-button REBOOT_OPEN ({rb_why})...",
                            file=sys.stderr,
                        )
                        wd_rb, ident, wbs = _reboot_open_for_modal(timeout_s=max(55.0, float(args.timeout)))
                        wd = {"initial_open": wd, "modal_recovery_reboot": wd_rb}
                        recovered_from_modal = True
                    else:
                        raise RuntimeError(
                            f"SHELL_MODAL_BLOCKED: INAP00018 did not start (wb_running=0, modal={modal_val}, "
                            f"auto_reboot_skipped={rb_why}) after SceShell OPEN; likely blocked by "
                            "'The following application will close.' or LiveArea dialog. "
                            "Tap OK/No on Vita or run `wb2.py recover` / `wb2.py wd open --reboot-on-modal`."
                        )
                else:
                    try:
                        ident, wbs = _wait_for_ssh_ready(timeout_s=args.timeout)
                    except Exception as open_exc:
                        info_after = None
                        try:
                            info_after = wd_rpc("INFO", timeout=4.0)
                            emit_wd_info_modal_warning(info_after)
                        except Exception:
                            pass
                        f_after = (info_after or {}).get("fields") or {}
                        if f_after.get("wb_running") == "0":
                            do_rb, rb_why = _should_auto_reboot_on_modal(
                                info_after, explicit_reboot=explicit_rb, no_reboot=no_rb
                            )
                            print(
                                "[WB2 VITA MODAL BLOCKED] INAP00018 exited or did not stay running (wb_running=0): "
                                "SceShell may be blocked by a C2-12828-1 or 'The following application will close' modal.",
                                file=sys.stderr,
                            )
                            if do_rb:
                                print(
                                    f"[WB2 VITA MODAL RECOVERY] Auto-clearing stuck LiveArea modal via zero-button REBOOT_OPEN ({rb_why})...",
                                    file=sys.stderr,
                                )
                                wd_rb, ident, wbs = _reboot_open_for_modal(timeout_s=max(55.0, float(args.timeout)))
                                wd = {"initial_open": wd, "modal_recovery_reboot": wd_rb}
                                recovered_from_modal = True
                            else:
                                raise open_exc
                        else:
                            raise open_exc
            receipt = {
                "utc": F.utc(),
                "mode": "AUTHENTICATED_WATCHDOG_OPEN",
                "physical_buttons_pressed": 0,
                "already_listening": False,
                "recovered_from_modal": recovered_from_modal,
                "wake_rpc": wd,
                "identity": ident,
                "wb_status": wbs,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        if args.receipt:
            safe_write_json(Path(args.receipt).resolve(), receipt)
        print(json.dumps(receipt, indent=2))
        return

    if sub == "reboot":
        t0 = time.monotonic()
        auto_open = bool(getattr(args, "open", False))
        verb = "REBOOT_OPEN" if auto_open else "REBOOT"
        wd = wd_rpc(verb, timeout=8.0)
        out = {
            "utc": F.utc(),
            "mode": "AUTHENTICATED_WATCHDOG_REBOOT",
            "physical_buttons_pressed": 0,
            "auto_open": auto_open,
            "wake_rpc": wd,
        }
        if auto_open:
            marker_ok = (wd.get("fields") or {}).get("marker_ok", "1")
            time.sleep(14.0)
            verify_and_print_pin()
            timeout_s = float(getattr(args, "timeout", 55.0))
            if marker_ok == "0":
                wd_deadline = time.monotonic() + timeout_s
                while time.monotonic() < wd_deadline:
                    try:
                        post_info = wd_rpc("INFO", timeout=4.0)
                        if (post_info.get("fields") or {}).get("wb_running") == "0":
                            out["post_reboot_open"] = wd_rpc("OPEN", timeout=8.0)
                        break
                    except Exception:
                        time.sleep(2.0)
            ident, wbs = _wait_for_ssh_ready(timeout_s=timeout_s)
            with W.paired_terminal() as t:
                notices = _fetch_vita_sys_notices(t, tail_n=5)
            out["identity"] = ident
            out["wb_status"] = wbs
            out["system_notices"] = notices
            out["elapsed_s"] = round(time.monotonic() - t0, 2)
        print(json.dumps(out, indent=2))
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
        info = wd_rpc("INFO")
        emit_wd_info_modal_warning(info)
        print(json.dumps(info, indent=2))
        return

    if sub == "screen-on":
        print(json.dumps(wd_rpc("SCREEN_ON"), indent=2))
        return

    if sub == "keepalive":
        secs = getattr(args, "seconds", None)
        hrs = getattr(args, "hours", None)
        need(not (secs is not None and hrs is not None), "Specify at most one of --seconds or --hours")
        if hrs is not None:
            secs = int(round(float(hrs) * 3600.0))
        if secs is not None:
            need(0 <= int(secs) <= 43200, "keepalive window must be 0..43200 seconds (0..12 hours)")
            verb = f"KEEPALIVE:{int(secs)}"
        else:
            verb = "KEEPALIVE"
        if getattr(args, "hold", False):
            interval = max(15.0, float(getattr(args, "interval", 300.0)))
            print(f"[WB2 KEEPALIVE HOLD] Pinging :2224 with {verb} every {interval:.0f}s (Ctrl+C to stop)...", flush=True)
            try:
                while True:
                    res = wd_rpc(verb)
                    f = res.get("fields") or {}
                    print(
                        f"[{time.strftime('%H:%M:%S')}] ka={f.get('ka')} pwr_online={f.get('pwr_online')} "
                        f"bat={f.get('bat')}% chg={f.get('chg')} rem_s={f.get('rem_s')}",
                        flush=True,
                    )
                    time.sleep(interval)
            except KeyboardInterrupt:
                print("[WB2 KEEPALIVE HOLD] Stopped.", flush=True)
            return
        print(json.dumps(wd_rpc(verb), indent=2))
        return

    if sub == "ls":
        rdir = getattr(args, "remote_dir", None) or "ux0:/VITA-POC"
        print(json.dumps(wd_ls(rdir, timeout=float(getattr(args, "timeout", 15.0))), indent=2))
        return

    if sub == "pull":
        rpath = args.remote_path
        norm = _normalize_wd_ro_path(rpath)
        lpath = Path(args.local) if args.local else Path(norm.rsplit("/", 1)[-1])
        print(json.dumps(wd_pull(rpath, lpath, timeout=float(getattr(args, "timeout", 45.0))), indent=2))
        return

    if sub == "pull-dir":
        import fnmatch
        rdir = args.remote_dir
        ldir = Path(args.local_dir).resolve()
        ldir.mkdir(parents=True, exist_ok=True)
        pat = getattr(args, "glob", None) or "*"
        timeout_s = float(getattr(args, "timeout", 45.0))
        listing = wd_ls(rdir, timeout=min(20.0, timeout_s))
        pulled = []
        for ent in listing["entries"]:
            if ent["type"] != "file":
                continue
            if not fnmatch.fnmatch(ent["name"], pat):
                continue
            pulled.append(wd_pull(ent["path"], ldir / ent["name"], timeout=timeout_s))
        print(json.dumps({
            "mode": "WATCHDOG_BACKGROUND_PULL_DIR",
            "remote_dir": listing["path"],
            "local_dir": str(ldir),
            "glob": pat,
            "pulled_count": len(pulled),
            "files": pulled,
        }, indent=2))
        return

    raise RuntimeError(f"Unknown wd subcommand: {sub}")


def _normalize_wd_ro_path(path: str) -> str:
    """Normalize inbox/ux0 aliases to canonical ux0:/... for :2224 read-only LS/GET."""
    s = (path or "").strip()
    if s == "/inbox" or s == "/inbox/":
        return "ux0:/VITA-POC"
    if s.startswith("/inbox/"):
        return "ux0:/VITA-POC/" + s[7:].lstrip("/")
    if s.startswith("/ux0/"):
        return "ux0:/" + s[5:].lstrip("/")
    if s.lower().startswith("ux0:") and not s.lower().startswith("ux0:/"):
        return "ux0:/" + s[4:].lstrip("/")
    return s.rstrip("/") if len(s) > 5 else s


def _sock_read_line(sock: socket.socket, buf: bytearray, max_len: int = 1024) -> str:
    while b"\n" not in buf:
        need(len(buf) < max_len, f"WBWAKE1 line exceeded {max_len} bytes")
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    nl = buf.find(b"\n")
    if nl < 0:
        line = bytes(buf)
        buf.clear()
    else:
        line = bytes(buf[:nl])
        del buf[: nl + 1]
    return line.decode("ascii", "replace").rstrip("\r\n")


def _wd_open_authed(verb: str, timeout: float = 15.0) -> tuple[socket.socket, bytearray, str, str]:
    key_bytes, _ = _load_or_create_wake_key(create=False)
    sock = socket.create_connection((HOST, WAKE_PORT), timeout=timeout)
    try:
        sock.settimeout(timeout)
        buf = bytearray()
        greet = _sock_read_line(sock, buf, max_len=256)
        m = re.fullmatch(r"WBWAKE1 CHALLENGE ([0-9a-f]{32})", greet)
        need(m is not None, f"Unexpected WBWAKE1 challenge from {HOST}:{WAKE_PORT}: {greet!r}")
        nonce = m.group(1)
        mac = hmac.new(key_bytes, f"WBWAKE1|REQ|{nonce}|{verb}".encode("ascii"), hashlib.sha256).hexdigest()
        sock.sendall(f"AUTH {verb} {mac}\n".encode("ascii"))
        expected_proof = hmac.new(
            key_bytes, f"WBWAKE1|ACK|{nonce}|{verb}".encode("ascii"), hashlib.sha256
        ).hexdigest()[:32]
        return sock, buf, nonce, expected_proof
    except BaseException:
        sock.close()
        raise


def wd_ls(remote_dir: str, timeout: float = 15.0) -> dict:
    """List an allowlisted read-only Vita directory via :2224 without stopping the running game."""
    rpath = _normalize_wd_ro_path(remote_dir)
    verb = f"LS:{rpath}"
    sock, buf, _, expected_proof = _wd_open_authed(verb, timeout=timeout)
    with sock:
        hdr = _sock_read_line(sock, buf, max_len=512)
        need(hdr.startswith("OK LS "), f"WBWAKE1 LS rejected for {rpath}: {hdr!r}")
        pm = re.search(r"\bproof=([0-9a-f]{32})\b", hdr)
        need(pm is not None and hmac.compare_digest(pm.group(1), expected_proof),
             f"WBWAKE1 LS server proof mismatch: {hdr!r}")
        entries = []
        truncated = False
        while True:
            ln = _sock_read_line(sock, buf, max_len=512)
            need(bool(ln), "Unexpected EOF during WBWAKE1 LS listing")
            if ln.startswith("END LS "):
                truncated = "truncated=1" in ln
                break
            parts = ln.split(" ", 2)
            need(len(parts) == 3 and parts[0] in ("F", "D"), f"Malformed WBWAKE1 LS entry: {ln!r}")
            entries.append({
                "type": "dir" if parts[0] == "D" else "file",
                "bytes": int(parts[1]),
                "name": parts[2],
                "path": f"{rpath}/{parts[2]}",
            })
        return {
            "host": HOST,
            "wake_port": WAKE_PORT,
            "mode": "WATCHDOG_BACKGROUND_LS",
            "mutual_auth_verified": True,
            "path": rpath,
            "count": len(entries),
            "truncated": truncated,
            "entries": entries,
        }


def wd_pull(remote_path: str, local_path: Path, timeout: float = 45.0) -> dict:
    """Download an allowlisted read-only Vita file via :2224 without stopping the running game."""
    t0 = time.monotonic()
    rpath = _normalize_wd_ro_path(remote_path)
    verb = f"GET:{rpath}"
    sock, buf, _, expected_proof = _wd_open_authed(verb, timeout=timeout)
    with sock:
        hdr = _sock_read_line(sock, buf, max_len=512)
        need(hdr.startswith("OK GET "), f"WBWAKE1 GET rejected for {rpath}: {hdr!r}")
        pm = re.search(r"\bproof=([0-9a-f]{32})\b", hdr)
        need(pm is not None and hmac.compare_digest(pm.group(1), expected_proof),
             f"WBWAKE1 GET server proof mismatch: {hdr!r}")
        bm = re.search(r"\bbytes=(\d+)\b", hdr)
        need(bm is not None, f"WBWAKE1 GET missing bytes header: {hdr!r}")
        expected_bytes = int(bm.group(1))

        h = hashlib.sha256()
        data = bytearray()
        if buf:
            take = min(len(buf), expected_bytes)
            chunk = bytes(buf[:take])
            del buf[:take]
            data.extend(chunk)
            h.update(chunk)
        while len(data) < expected_bytes:
            need_n = min(65536, expected_bytes - len(data))
            chunk = sock.recv(need_n)
            need(bool(chunk), f"Truncated WBWAKE1 GET stream ({len(data)}/{expected_bytes} bytes)")
            data.extend(chunk)
            h.update(chunk)

        trailer = _sock_read_line(sock, buf, max_len=512)
        need(trailer.startswith("END GET "), f"Missing WBWAKE1 GET trailer: {trailer!r}")
        sm = re.search(r"\bsha256=([0-9a-f]{64})\b", trailer)
        need(sm is not None, f"Malformed WBWAKE1 GET trailer: {trailer!r}")
        local_sha = h.hexdigest()
        remote_sha = sm.group(1)
        need(hmac.compare_digest(local_sha, remote_sha),
             f"WBWAKE1 GET SHA-256 mismatch: local={local_sha} remote={remote_sha}")

    dst = Path(local_path).resolve()
    safe_write_bytes(dst, bytes(data))
    dt_s = max(0.001, time.monotonic() - t0)
    return {
        "host": HOST,
        "wake_port": WAKE_PORT,
        "mode": "WATCHDOG_BACKGROUND_PULL",
        "mutual_auth_verified": True,
        "remote": rpath,
        "local": str(dst),
        "bytes": expected_bytes,
        "sha256": local_sha,
        "elapsed_s": round(dt_s, 3),
        "mb_s": round((expected_bytes / (1024 * 1024)) / dt_s, 3),
    }


def _wait_for_wd_online(timeout_s: float = 65.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return wd_rpc("INFO", timeout=4.0)
        except Exception as exc:
            last_err = repr(exc)
            time.sleep(2.0)
    raise RuntimeError(f"Timed out after {timeout_s:.0f}s waiting for :2224 watchdog after reboot ({last_err})")


def cmd_recover(args):
    """Zero-button self-recovery from ux0: I/O fault, standing=unknown, C2-12828-1, or stuck overlay."""
    t0 = time.monotonic()
    timeout_s = float(getattr(args, "timeout", 90.0))
    force = bool(getattr(args, "force", False))

    wd_info = None
    wd_err = None
    try:
        wd_info = wd_rpc("INFO", timeout=4.0)
        emit_wd_info_modal_warning(wd_info)
    except Exception as exc:
        wd_err = f"{type(exc).__name__}: {exc}"

    ssh_status = None
    ssh_wd_status = None
    ssh_err = None
    try:
        verify_and_print_pin()
        with W.paired_terminal() as t:
            t.ch.settimeout(12)
            ident = t.check()
            need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
            ssh_status = pty_cmd(t, "wb status", timeout=15)
            ssh_wd_status = pty_cmd(t, "app watchdog status", timeout=15)
    except Exception as exc:
        ssh_err = f"{type(exc).__name__}: {exc}"

    reasons: list[str] = []
    wf = (wd_info or {}).get("fields") or {}
    if wf.get("ux0_rc", "0x00000000").lower() != "0x00000000":
        reasons.append(f"wd_ux0_rc={wf.get('ux0_rc')}")
    if wf.get("modal", "none") != "none" or wf.get("cd_state", "0") not in ("", "0"):
        reasons.append(f"wd_modal={wf.get('modal', 'none')}/cd_state={wf.get('cd_state', '0')}")
    st_text = "\n".join(ssh_status or [])
    wds_text = "\n".join(ssh_wd_status or [])
    if "ux0_io=err" in wds_text:
        reasons.append("ssh_ux0_io=err")
    if "standing=unknown" in st_text:
        reasons.append("standing=unknown")
    if wd_info is None and ssh_status is not None:
        reasons.append(f"wd_2224_unreachable({wd_err})")
    if ssh_status is None and wd_info is not None:
        reasons.append(f"ssh_2222_unreachable({ssh_err})")

    if not reasons and not force:
        print(json.dumps({
            "utc": F.utc(),
            "mode": "ZERO_BUTTON_RECOVER",
            "recovered": False,
            "status": "already_healthy",
            "wd_info": wd_info,
            "wb_status": ssh_status,
            "app_watchdog_status": ssh_wd_status,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }, indent=2))
        return

    if (not force and wd_info is not None and ssh_status is None
            and all(r.startswith("ssh_2222_unreachable") for r in reasons)):
        wb_up = wf.get("wb_running", "0") == "1"
        open_verb = "OPEN_FORCE" if wb_up else "OPEN"
        open_res = wd_rpc(open_verb, timeout=12.0)
        started, _ = _wait_wb_process_started(wait_s=6.0)
        if started:
            ident, wbs = _wait_for_ssh_ready(timeout_s=min(30.0, timeout_s))
            print(json.dumps({
                "utc": F.utc(),
                "mode": "ZERO_BUTTON_RECOVER",
                "recovered": True,
                "method": f"wd_{open_verb.lower()}",
                "reasons": reasons,
                "wake_rpc": open_res,
                "identity": ident,
                "wb_status": wbs,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }, indent=2))
            return
        # INAP00018 did not spawn within 6s -> SceShell is blocked by a LiveArea modal
        # (e.g. 'The following application will close.'); escalate to REBOOT_OPEN below.
        reasons.append("shell_modal_blocked_after_open")

    need(wd_info is not None or ssh_status is not None,
         f"Both :2224 ({wd_err}) and :2222 ({ssh_err}) are unreachable; cannot trigger remote reboot")

    method = ""
    reboot_reply = None
    marker_ok = "0"
    if wd_info is not None:
        method = "wd_2224_reboot_open"
        reboot_reply = wd_rpc("REBOOT_OPEN", timeout=8.0)
        marker_ok = (reboot_reply.get("fields") or {}).get("marker_ok", "1")
    else:
        method = "ssh_2222_watchdog_reboot"
        with W.paired_terminal() as t:
            t.check()
            reboot_reply = handoff_reply(t, "app watchdog reboot")

    time.sleep(15.0)
    post_info = _wait_for_wd_online(timeout_s=timeout_s)
    post_open = None
    if (post_info.get("fields") or {}).get("wb_running") == "0":
        if marker_ok == "1":
            time.sleep(4.0)
            post_info = wd_rpc("INFO", timeout=4.0)
        if (post_info.get("fields") or {}).get("wb_running") == "0":
            post_open = wd_rpc("OPEN", timeout=8.0)

    verify_and_print_pin()
    ident, wbs = _wait_for_ssh_ready(timeout_s=max(30.0, timeout_s / 2.0))
    with W.paired_terminal() as t:
        post_wd_status = pty_cmd(t, "app watchdog status", timeout=15)
        notices = _fetch_vita_sys_notices(t, tail_n=5)

    print(json.dumps({
        "utc": F.utc(),
        "mode": "ZERO_BUTTON_RECOVER",
        "physical_buttons_pressed": 0,
        "recovered": True,
        "method": method,
        "reasons": reasons or ["forced"],
        "reboot_reply": reboot_reply,
        "post_reboot_wd_info": post_info,
        "post_reboot_open": post_open,
        "identity": ident,
        "wb_status": wbs,
        "app_watchdog_status": post_wd_status,
        "system_notices": notices,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }, indent=2))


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
                if _inbox_file_exists(t, leaf):
                    r = pty_cmd(t, f'rm "ux0:/VITA-POC/{leaf}"', timeout=20)
                else:
                    r = ["already-absent"]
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

    sys_notices = []
    try:
        with W.paired_terminal() as t:
            sys_notices = _fetch_vita_sys_notices(t, tail_n=5)
    except Exception:
        pass
    if fields.get("verdict") == "crash" and fields.get("crash_dump", "-") != "-":
        print(
            f"[WB2 VITA SYSTEM NOTICE] [C2-12828-1] An error has occurred in the following application. "
            f"(C2-12828-1) Saved Core File Succeeded. ux0:data/{fields.get('crash_dump')}",
            file=sys.stderr,
        )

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
        "system_notices": sys_notices,
        "logs": pulled_logs,
    }
    if args.receipt:
        safe_write_json(Path(args.receipt).resolve(), receipt)
    print(json.dumps(receipt, indent=2))


def cmd_net_log(args):
    tail_n = max(1, int(args.tail or 30))
    pc_path = pc_net_loss_log_path()
    pc_entries = []
    if pc_path.is_file():
        lines = [ln for ln in pc_path.read_text(encoding="utf8", errors="replace").splitlines() if ln.strip()]
        for ln in lines[-tail_n:]:
            try:
                pc_entries.append(json.loads(ln))
            except Exception:
                pc_entries.append({"raw": ln})

    result = {
        "pc_log_path": str(pc_path),
        "pc_entries_count": len(pc_entries),
        "pc_entries": pc_entries,
    }
    if not args.pc_only:
        verify_and_print_pin()
        with W.paired_terminal() as t:
            ident = t.check()
            need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
            result["vita_identity"] = ident
            result["vita_log_path"] = VITA_NET_LOSS_REMOTE
            exists = _inbox_file_exists(t, VITA_NET_LOSS_LEAF)
            if not exists:
                result["vita_entries"] = []
                result["vita_note"] = "absent"
            else:
                vita_lines = pty_cmd(t, f"tail -{tail_n} {VITA_NET_LOSS_REMOTE}", timeout=20)
                if any(ln.startswith("ERR ") for ln in vita_lines):
                    result["vita_entries"] = []
                    result["vita_note"] = vita_lines[0]
                else:
                    result["vita_entries"] = vita_lines
                if args.clear_vita:
                    result["vita_cleared"] = pty_cmd(t, f"rm {VITA_NET_LOSS_REMOTE}", timeout=15)
        if args.pull:
            dst = Path(args.pull).resolve()
            result["pulled"] = sftp_pull(VITA_NET_LOSS_LEAF, dst)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_err_log(args):
    tail_n = max(1, int(args.tail or 30))
    pc_path = pc_err_log_path()
    pc_entries = []
    if pc_path.is_file():
        lines = [ln for ln in pc_path.read_text(encoding="utf8", errors="replace").splitlines() if ln.strip()]
        for ln in lines[-tail_n:]:
            try:
                pc_entries.append(json.loads(ln))
            except Exception:
                pc_entries.append({"raw": ln})

    result = {
        "pc_err_log_path": str(pc_path),
        "pc_entries_count": len(pc_entries),
        "pc_entries": pc_entries,
    }
    if not args.pc_only:
        verify_and_print_pin()
        with W.paired_terminal() as t:
            ident = t.check()
            need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
            result["vita_identity"] = ident
            result["vita_err_log_path"] = VITA_ERR_LOG_REMOTE
            exists = _inbox_file_exists(t, VITA_ERR_LOG_LEAF)
            if not exists:
                result["vita_entries"] = []
                result["vita_note"] = "absent"
            else:
                vita_lines = pty_cmd(t, f"tail -{tail_n} {VITA_ERR_LOG_REMOTE}", timeout=20)
                if any(ln.startswith("ERR ") for ln in vita_lines):
                    result["vita_entries"] = []
                    result["vita_note"] = vita_lines[0]
                else:
                    result["vita_entries"] = vita_lines
                if args.clear_vita:
                    result["vita_cleared"] = pty_cmd(t, f"rm {VITA_ERR_LOG_REMOTE}", timeout=15)
        if args.pull:
            dst = Path(args.pull).resolve()
            result["pulled"] = sftp_pull(VITA_ERR_LOG_LEAF, dst)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_sys_notice(args):
    tail_n = max(1, int(args.tail or 20))
    verify_and_print_pin()
    with W.paired_terminal() as t:
        ident = t.check()
        need(ident["host_sha256"] == PIN, "Terminal host pin mismatch")
        exists = _inbox_file_exists(t, VITA_SYS_NOTICE_LEAF)
        lines = pty_cmd(t, f"tail -{tail_n} {VITA_SYS_NOTICE_REMOTE}", timeout=20) if exists else []
        notices = [] if (not lines or any(ln.startswith("ERR ") for ln in lines)) else emit_pc_system_notices(lines)
        cleared = None
        if args.clear and exists:
            cleared = pty_cmd(t, f"rm {VITA_SYS_NOTICE_REMOTE}", timeout=15)
    out = {
        "identity": ident,
        "vita_notice_path": VITA_SYS_NOTICE_REMOTE,
        "count": len(notices),
        "notices": notices,
    }
    if cleared is not None:
        out["cleared"] = cleared
    print(json.dumps(out, indent=2, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--auto-wake", action="store_true",
                    help="If INAP00018 :2222 is closed, wake it via authenticated *main watchdog :2224 first")
    sub = ap.add_subparsers(dest="sub", required=True)

    p_st = sub.add_parser("status", help="Show PC-verified host key + Vita status, storage, RAM & clocks")
    p_st.add_argument("--wake", action="store_true",
                      help="If overlay=yes or foreground=blocked, run SSH `screen-on` and refresh `wb status`")

    for _wake_name in ("wake", "screen-on"):
        p_wk = sub.add_parser(_wake_name,
                              help="Wake PS Vita OLED display over SSH (`screen-on`, with optional :2224 fallback) and verify foreground=ready")
        p_wk.add_argument("--no-wd-fallback", action="store_true",
                          help="Use SSH `screen-on` only; do not fall back to :2224 watchdog")
        p_wk.add_argument("--force", action="store_true",
                          help="If :2224 fallback is needed, use OPEN_FORCE to close any other foreground app")
        p_wk.add_argument("--require-ready", action="store_true",
                          help="Exit non-zero if overlay=no foreground=ready is not achieved")
        p_wk.add_argument("--timeout", type=float, default=25.0,
                          help="Max wait seconds for SSH readiness during :2224 fallback (default 25)")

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
    p_wo.add_argument("--reboot-on-modal", action="store_true", help="Force REBOOT_OPEN on LiveArea modal block even if another app is listed")
    p_wo.add_argument("--no-reboot-on-modal", action="store_true", help="Fail fast on LiveArea modal block instead of auto-running REBOOT_OPEN when apps=-")
    p_wo.add_argument("--timeout", type=float, default=25.0)
    p_wo.add_argument("--receipt", help="Optional JSON receipt output path")
    p_wl = wsub.add_parser("launch", help="Launch any non-system user app directly from SceShell")
    p_wl.add_argument("title", help="9-char TITLE_ID (e.g. SOTNPERF1, VITASHELL)")
    p_wl.add_argument("--force", action="store_true", help="Cleanly close any running foreground user app first")
    p_wc = wsub.add_parser("close", help="Cleanly close a running non-system user app (0 popups)")
    p_wc.add_argument("title", help="9-char TITLE_ID")
    wsub.add_parser("close-all", help="Cleanly close any running foreground user app (returns to LiveArea)")
    wsub.add_parser("ps", help="List currently running apps + PIDs from SceShell")
    wsub.add_parser("info", help="Collect live Vita telemetry: running apps, battery, clocks, uptime, coredump/modal, latest crash dump")
    wsub.add_parser("screen-on", help="Wake Vita OLED display via ScePower")
    p_wka = wsub.add_parser("keepalive", help="Reset/extend SceShell keepalive window (always-on while USB/AC powered; 0..12h on battery)")
    p_wka.add_argument("--seconds", type=int, default=None, help="Set battery keepalive window in seconds (0..43200)")
    p_wka.add_argument("--hours", type=float, default=None, help="Set battery keepalive window in hours (0..12)")
    p_wka.add_argument("--hold", action="store_true", help="Continuously ping :2224 during long PC builds/asset generation")
    p_wka.add_argument("--interval", type=float, default=300.0, help="Ping interval in seconds for --hold (default 300)")
    p_wrb = wsub.add_parser("reboot", help="Cold-reboot Vita via *main SceShell watchdog (:2224) to clear C2-12828-1 or stuck modals")
    p_wrb.add_argument("--open", action="store_true", help="Auto-open INAP00018 after reboot and wait for verified SSH LISTENING")
    p_wrb.add_argument("--timeout", type=float, default=55.0)
    p_wls = wsub.add_parser("ls", help="List allowlisted Vita directory in background while game keeps running (ux0:/VITA-POC, ux0:/picture, ux0:/data/<USER_TITLE>)")
    p_wls.add_argument("remote_dir", nargs="?", default="ux0:/VITA-POC")
    p_wls.add_argument("--timeout", type=float, default=15.0)
    p_wpl = wsub.add_parser("pull", help="Download allowlisted Vita file (screenshot/layer dump/log) in background without stopping the running game")
    p_wpl.add_argument("remote_path")
    p_wpl.add_argument("local", nargs="?")
    p_wpl.add_argument("--timeout", type=float, default=45.0)
    p_wpd = wsub.add_parser("pull-dir", help="Download matching files from an allowlisted Vita directory in background without stopping the running game")
    p_wpd.add_argument("remote_dir")
    p_wpd.add_argument("local_dir")
    p_wpd.add_argument("--glob", default="*", help="Filename glob filter (e.g. 'shot*.png' or '*.bmp')")
    p_wpd.add_argument("--timeout", type=float, default=45.0)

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

    p_nl = sub.add_parser("net-log", help="Inspect persistent PS Vita & PC connection-loss logs")
    p_nl.add_argument("--tail", type=int, default=30, help="Number of recent entries to display from each log (default 30)")
    p_nl.add_argument("--pull", help="Optional local path to save full Vita /inbox/wb-net-loss.log via SFTP")
    p_nl.add_argument("--clear-vita", action="store_true", help="Clear /inbox/wb-net-loss.log on Vita after reading")
    p_nl.add_argument("--pc-only", action="store_true", help="Read only the local PC JSONL connection-loss log (offline)")

    p_el = sub.add_parser("err-log", help="Inspect persistent PS Vita & PC Workbench error logs")
    p_el.add_argument("--tail", type=int, default=30, help="Number of recent entries to display from each log (default 30)")
    p_el.add_argument("--pull", help="Optional local path to save full Vita /inbox/wb-err.log via SFTP")
    p_el.add_argument("--clear-vita", action="store_true", help="Clear /inbox/wb-err.log on Vita after reading")
    p_el.add_argument("--pc-only", action="store_true", help="Read only the local PC JSONL error log (offline)")

    p_sn = sub.add_parser("sys-notice", help="Inspect Vita system notices (C2-12828-1 crash & close-app modal alerts)")
    p_sn.add_argument("--tail", type=int, default=20)
    p_sn.add_argument("--clear", action="store_true")

    p_rec = sub.add_parser("recover", help="Zero-button self-recovery from ux0: I/O fault, standing=unknown, C2-12828-1, or stuck overlay")
    p_rec.add_argument("--force", action="store_true", help="Force cold reboot + reopen even if Vita looks healthy")
    p_rec.add_argument("--timeout", type=float, default=90.0, help="Max wait seconds after cold reboot (default 90)")

    args = ap.parse_args()
    handlers = {
        "status": cmd_status,
        "wake": cmd_wake,
        "screen-on": cmd_wake,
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
        "net-log": cmd_net_log,
        "err-log": cmd_err_log,
        "sys-notice": cmd_sys_notice,
        "recover": cmd_recover,
    }
    try:
        if getattr(args, "auto_wake", False) and args.sub not in ("wd", "wake", "screen-on", "net-log", "err-log"):
            ensure_ssh_awake()
        handlers[args.sub](args)
    except Exception as exc:
        port = WAKE_PORT if args.sub == "wd" else PORT
        is_net = _is_connection_loss_exc(exc)
        wd_ok = _probe_tcp(WAKE_PORT, timeout=1.5) if (is_net and port == PORT) else None
        record_pc_error(sys.argv[1:], f"cmd:{args.sub}", type(exc).__name__, str(exc),
                        port=port, probe_2224=False, wd_2224_ok=wd_ok)
        if is_net:
            record_pc_connection_loss(sys.argv[1:], f"cmd:{args.sub}", port, exc,
                                      probe_2224=False, wd_2224_ok=wd_ok)
        raise


if __name__ == "__main__":
    main()
