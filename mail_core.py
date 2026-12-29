"""Shared, read-only mail core for the proton-mail CLI and the MCP server.

Stage 1 of issue #1: read-only folder/message access, health checks and a
metadata-only audit log. Nothing in this module sends mail, writes to mailboxes
or stores message bodies.

Safety rules from the design (Revision 4):
- Proton and hydroxide accounts are pinned to loopback; host/port overrides in
  the account file are refused, not honoured.
- The account file must be owner-only (dir 700, file 600). Otherwise the core
  refuses to run.
- Credentials are read from that file only. They never appear in arguments,
  environment variables, logs or audit records.
- Audit records hold metadata only: no bodies, no subjects, no attachment bytes.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import time
from datetime import date, datetime, timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Iterator

DEFAULT_CONFIG_PATH = "~/.config/proton-mail-mcp/accounts.json"
CONFIG_PATH = Path(os.environ.get("PROTON_MCP_CONFIG", DEFAULT_CONFIG_PATH)).expanduser()
STATE_DIR = Path(os.environ.get("PROTON_MAIL_STATE_DIR", "~/.local/state/proton-mail-mcp")).expanduser()
BRIDGE_CERT = Path(os.environ.get("PROTON_MAIL_BRIDGE_CERT", "~/.config/protonmail/bridge-v3/cert.pem")).expanduser()

AUDIT_FILE = "audit.jsonl"
LOCK_FILE = "mail.lock"
AUDIT_MAX_BYTES = 10 * 1024 * 1024
AUDIT_KEEP_FILES = 5
LOCK_TIMEOUT_SECONDS = float(os.environ.get("PROTON_MAIL_LOCK_TIMEOUT", "30"))

# Presets. "proton" and "hydroxide" are loopback bridges and cannot be pointed
# elsewhere; the others are real providers and are not used by this stage.
PROVIDERS: dict[str, dict[str, Any]] = {
    "proton": {
        "imap_host": "127.0.0.1",
        "imap_port": 1143,
        "imap_ssl": False,
        "imap_starttls": False,
        "smtp_host": "127.0.0.1",
        "smtp_port": 1025,
        "smtp_ssl": False,
        "smtp_starttls": False,
        "sent": "Sent",
        "trash": "Trash",
        "drafts": "Drafts",
        "archive": "Archive",
    },
    "hydroxide": {
        "imap_host": "127.0.0.1",
        "imap_port": 1144,
        "imap_ssl": False,
        "imap_starttls": False,
        "smtp_host": "127.0.0.1",
        "smtp_port": 1026,
        "smtp_ssl": False,
        "smtp_starttls": False,
        "sent": "Sent",
        "trash": "Trash",
        "drafts": "Drafts",
        "archive": "Archive",
    },
    "gmail": {
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_ssl": True,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 465,
        "smtp_ssl": True,
        "sent": "[Gmail]/Sent Mail",
        "trash": "[Gmail]/Trash",
        "drafts": "[Gmail]/Drafts",
        "archive": "[Gmail]/All Mail",
    },
    "generic": {
        "imap_port": 993,
        "imap_ssl": True,
        "smtp_port": 465,
        "smtp_ssl": True,
        "sent": "Sent",
        "trash": "Trash",
        "drafts": "Drafts",
        "archive": "Archive",
    },
}

LOOPBACK_PROVIDERS = {"proton", "hydroxide"}
# Keys an account entry may not override for a loopback provider.
PINNED_KEYS = {"imap_host", "imap_port", "smtp_host", "smtp_port", "imap_ssl", "smtp_ssl",
               "imap_starttls", "smtp_starttls"}


class MailError(Exception):
    """Base class for errors this core reports to the caller."""

    code = "mail_error"


class ConfigError(MailError):
    code = "config_invalid"


class AuthRequired(MailError):
    code = "auth_required"


class LockBusy(MailError):
    code = "lock_busy"


# --------------------------------------------------------------------------- config
def _require_owner_only(path: Path, want_dir: bool) -> None:
    """Refuse to read a credential file that is not owner-only."""
    st = path.stat()
    if st.st_uid != os.getuid():
        raise ConfigError(f"{path} is owned by uid {st.st_uid}, not the current user")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        mode = oct(stat.S_IMODE(st.st_mode))
        raise ConfigError(f"{path} has mode {mode}; owner-only is required (dir 700, file 600)")
    if want_dir and not stat.S_ISDIR(st.st_mode):
        raise ConfigError(f"{path} is not a directory")


def config_path() -> Path:
    """Resolve the account file at call time, so tests and callers can set PROTON_MCP_CONFIG after import."""
    return Path(os.environ.get("PROTON_MCP_CONFIG", str(CONFIG_PATH))).expanduser()


def load_accounts(config_path_: Path | None = None) -> list[dict]:
    path = (config_path_ or config_path()).expanduser()
    if not path.exists():
        raise ConfigError(f"no accounts configured: {path} is missing")
    _require_owner_only(path.parent, want_dir=True)
    _require_owner_only(path, want_dir=False)
    data = json.loads(path.read_text())
    accounts = data["accounts"] if isinstance(data, dict) else data
    if not accounts:
        raise ConfigError(f"{path} has no accounts")
    return accounts


def select_account(name: str | None = None, config_path_: Path | None = None) -> dict:
    accounts = load_accounts(config_path_)
    if not name:
        return accounts[0]
    for account in accounts:
        if name.lower() in (str(account.get("name", "")).lower(), str(account.get("email", "")).lower()):
            return account
    known = [a.get("name") or a.get("email") for a in accounts]
    raise ConfigError(f"unknown account '{name}'. Known: {known}")


def account_config(account: dict) -> dict:
    """Merge the provider preset with the account entry, refusing host overrides on loopback."""
    provider = str(account.get("provider", "proton")).lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"unknown provider '{provider}'. Known: {sorted(PROVIDERS)}")
    preset = PROVIDERS[provider]
    if provider in LOOPBACK_PROVIDERS:
        # A loopback account may repeat the preset values, but must not change them.
        for key in sorted(PINNED_KEYS & set(account)):
            if account[key] != preset[key]:
                raise ConfigError(f"{key}={account[key]!r} is not allowed for loopback provider '{provider}'; it is pinned to {preset[key]!r}")
    merged = {**preset, **account}
    if provider in LOOPBACK_PROVIDERS:
        if merged["imap_host"] != "127.0.0.1" or merged["smtp_host"] != "127.0.0.1":
            raise ConfigError("loopback provider hosts must be 127.0.0.1")
        if merged.get("imap_ssl") or merged.get("smtp_ssl"):
            raise ConfigError("loopback provider must not use implicit TLS")
    merged["provider"] = provider
    merged["address"] = account.get("email", "")
    merged["login"] = account.get("login") or account.get("email", "")
    merged["password"] = account.get("password", "")
    return merged


def account_summary(account: dict) -> dict:
    cfg = account_config(account)
    return {
        "name": account.get("name") or cfg["address"],
        "address": cfg["address"],
        "provider": cfg["provider"],
        "imap": f"{cfg['imap_host']}:{cfg['imap_port']}",
        "smtp": f"{cfg['smtp_host']}:{cfg['smtp_port']}",
    }


# --------------------------------------------------------------------------- audit and lock
def _state_dir(state_dir: Path | None = None) -> Path:
    path = (state_dir or STATE_DIR).expanduser()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        path.chmod(0o700)
    return path


@contextlib.contextmanager
def state_lock(state_dir: Path | None = None, timeout: float | None = None) -> Iterator[Path]:
    """Exclusive lock over the state directory. The kernel drops it if the process dies."""
    path = _state_dir(state_dir)
    lock_path = path / LOCK_FILE
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + (LOCK_TIMEOUT_SECONDS if timeout is None else timeout)
    taken = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                taken = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    holder = os.pread(fd, 200, 0).decode(errors="replace").strip()
                    raise LockBusy(f"state lock is held{': ' + holder if holder else ''}")
                time.sleep(0.1)
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"pid {os.getpid()} since {datetime.now(timezone.utc).isoformat()}".encode(), 0)
        yield path
    finally:
        if taken:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        # A lock we owned but no longer use would still be a lock we own; nothing to clean.


def _rotate_audit(path: Path) -> None:
    if path.exists() and path.stat().st_size >= AUDIT_MAX_BYTES:
        for index in range(AUDIT_KEEP_FILES - 1, 0, -1):
            older = path.with_name(f"{path.name}.{index}")
            if older.exists():
                older.replace(path.with_name(f"{path.name}.{index + 1}"))
        path.replace(path.with_name(f"{path.name}.1"))


def audit(action: str, *, actor: str = "unknown", transport: str = "cli", result: str = "ok",
          state_dir: Path | None = None, **fields: Any) -> dict:
    """Append one metadata-only audit record. Never pass bodies, subjects or attachment bytes."""
    forbidden = {"body", "subject", "snippet", "text", "attachment_bytes", "password", "token"}
    bad = forbidden & set(fields)
    if bad:
        raise ValueError(f"audit fields must not include {sorted(bad)}")
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": actor,
        "actor_is_self_reported": True,
        "transport": transport,
        "action": action,
        "result": result,
        **fields,
    }
    with state_lock(state_dir):
        path = _state_dir(state_dir) / AUDIT_FILE
        _rotate_audit(path)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        with contextlib.suppress(OSError):
            path.chmod(0o600)
    return record


# --------------------------------------------------------------------------- connections
def _ssl_context(cfg: dict) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if cfg["provider"] not in LOOPBACK_PROVIDERS:
        return context
    if BRIDGE_CERT.exists():
        context.load_verify_locations(str(BRIDGE_CERT))
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def imap_connect(cfg: dict):
    import imaplib

    if cfg["imap_ssl"]:
        conn = imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"], ssl_context=_ssl_context(cfg))
    else:
        conn = imaplib.IMAP4(cfg["imap_host"], cfg["imap_port"])
        if cfg.get("imap_starttls", True):
            conn.starttls(_ssl_context(cfg))
    try:
        conn.login(cfg["login"], cfg["password"])
    except imaplib.IMAP4.error as exc:
        raise AuthRequired("IMAP login failed; re-authenticate the bridge") from exc
    return conn


def smtp_connect(cfg: dict):
    import smtplib

    if cfg["smtp_ssl"]:
        conn = smtplib.SMTP_SSL(cfg["smtp_host"], cfg["smtp_port"], timeout=60, context=_ssl_context(cfg))
    else:
        conn = smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=60)
        if cfg.get("smtp_starttls", True):
            conn.starttls(context=_ssl_context(cfg))
    try:
        conn.login(cfg["login"], cfg["password"])
    except smtplib.SMTPAuthenticationError as exc:
        with contextlib.suppress(Exception):
            conn.quit()
        raise AuthRequired("SMTP login failed; re-authenticate the bridge") from exc
    return conn


def quote_folder(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


@contextlib.contextmanager
def open_folder(cfg: dict, folder: str = "INBOX", readonly: bool = True):
    conn = imap_connect(cfg)
    try:
        typ, _ = conn.select(quote_folder(folder), readonly=readonly)
        if typ != "OK":
            raise MailError(f"folder not found: {folder}")
        yield conn
    finally:
        with contextlib.suppress(Exception):
            conn.close()
        with contextlib.suppress(Exception):
            conn.logout()


# --------------------------------------------------------------------------- read-only helpers
def _header(value: Any) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return str(value)


def _body_text(message, max_chars: int) -> str:
    plain = html = None
    for part in message.walk():
        if part.get_content_maintype() == "multipart" or str(part.get("Content-Disposition", "")).startswith("attachment"):
            continue
        try:
            payload = part.get_payload(decode=True)
            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace") if payload else ""
        except Exception:
            continue
        if part.get_content_type() == "text/plain" and plain is None:
            plain = text
        elif part.get_content_type() == "text/html" and html is None:
            html = text
    text = plain if plain is not None else _strip_html(html or "")
    return text[:max_chars] + ("\n…[truncated]" if len(text) > max_chars else "")


def _strip_html(raw: str) -> str:
    import html as html_module

    raw = re.sub(r"(?is)<(script|style).*?</\1>", "", raw)
    raw = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", raw)
    raw = re.sub(r"<[^>]+>", "", raw)
    return re.sub(r"\n{3,}", "\n\n", html_module.unescape(raw)).strip()


def _summary(uid: str, message, flags: str = "") -> dict:
    try:
        sent_at = parsedate_to_datetime(message.get("Date")).isoformat()
    except Exception:
        sent_at = str(message.get("Date", ""))
    return {
        "uid": uid,
        "from": _header(message.get("From")),
        "to": _header(message.get("To")),
        "subject": _header(message.get("Subject")),
        "date": sent_at,
        "unread": "\\Seen" not in flags,
        "has_attachments": any(part.get_filename() for part in message.walk()),
    }


def _fetch_summaries(conn, uids: list[bytes]) -> list[dict]:
    if not uids:
        return []
    typ, data = conn.uid("fetch", b",".join(uids), "(FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)])")
    if typ != "OK":
        raise MailError("fetch failed")
    out = []
    for index, item in enumerate(data):
        if not isinstance(item, tuple):
            continue
        meta = item[0].decode(errors="replace")
        if index + 1 < len(data) and isinstance(data[index + 1], bytes):
            meta += " " + data[index + 1].decode(errors="replace")
        match = re.search(r"UID (\d+)", meta)
        flags = re.search(r"FLAGS \(([^)]*)\)", meta)
        out.append(_summary(match.group(1) if match else "", message_from_bytes(item[1]), flags.group(1) if flags else ""))
    return out


def list_folders(cfg: dict) -> list[dict]:
    conn = imap_connect(cfg)
    try:
        typ, boxes = conn.list()
        folders = []
        for raw in boxes or []:
            match = re.match(rb'\((?P<flags>[^)]*)\) "(?P<delim>[^"]*)" (?P<name>.+)$', raw)
            if not match or b"\\Noselect" in match.group("flags"):
                continue
            name = match.group("name").decode().strip('"')
            typ, status = conn.status(quote_folder(name), "(MESSAGES UNSEEN)")
            counts = dict(re.findall(r"(MESSAGES|UNSEEN) (\d+)", status[0].decode())) if typ == "OK" else {}
            folders.append({
                "folder": name,
                "messages": int(counts.get("MESSAGES", 0)),
                "unread": int(counts.get("UNSEEN", 0)),
            })
        return folders
    finally:
        with contextlib.suppress(Exception):
            conn.logout()


def list_messages(cfg: dict, folder: str = "INBOX", limit: int = 20, unread_only: bool = False) -> list[dict]:
    with open_folder(cfg, folder) as conn:
        typ, data = conn.uid("search", None, "UNSEEN" if unread_only else "ALL")
        if typ != "OK":
            raise MailError("search failed")
        uids = data[0].split()[-max(1, min(limit, 200)):]
        return list(reversed(_fetch_summaries(conn, uids)))


def search_messages(cfg: dict, query: str = "", *, folder: str = "INBOX", limit: int = 20,
                    sender: str | None = None, since: str | None = None) -> list[dict]:
    criteria: list[str] = []
    if query:
        criteria += ["OR", "SUBJECT", _imap_string(query), "BODY", _imap_string(query)]
    if sender:
        criteria += ["FROM", _imap_string(sender)]
    if since:
        criteria += ["SINCE", date.fromisoformat(since).strftime("%d-%b-%Y")]
    if not criteria:
        criteria = ["ALL"]
    with open_folder(cfg, folder) as conn:
        typ, data = conn.uid("search", None, *criteria)
        if typ != "OK":
            raise MailError("search failed")
        uids = data[0].split()[-max(1, min(limit, 200)):]
        return list(reversed(_fetch_summaries(conn, uids)))


def _imap_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def read_message(cfg: dict, uid: str, folder: str = "INBOX", max_chars: int = 20000) -> dict:
    with open_folder(cfg, folder) as conn:
        typ, data = conn.uid("fetch", uid, "(FLAGS BODY.PEEK[])")
        if typ != "OK" or not data or not isinstance(data[0], tuple):
            raise MailError(f"message uid {uid} not found in {folder}")
        meta = data[0][0].decode(errors="replace")
        flags = re.search(r"FLAGS \(([^)]*)\)", meta)
        message = message_from_bytes(data[0][1])
        out = _summary(uid, message, flags.group(1) if flags else "")
        out.update({
            "cc": _header(message.get("Cc")),
            "reply_to": _header(message.get("Reply-To")),
            "message_id": message.get("Message-ID", ""),
            "attachments": [_header(part.get_filename()) for part in message.walk() if part.get_filename()],
            "body": _body_text(message, max_chars),
        })
        return out


def query_fingerprint(query: str) -> str:
    """Search text is not logged; a short hash plus the result count is."""
    return hashlib.sha256(query.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- health
def _timed(checks: list[dict], name: str, func) -> Any:
    started = time.monotonic()
    try:
        detail = func()
        checks.append({"name": name, "ok": True, "detail": detail, "ms": round((time.monotonic() - started) * 1000, 1)})
        return detail
    except Exception as exc:  # health reports failures; it must not raise
        code = getattr(exc, "code", type(exc).__name__)
        checks.append({"name": name, "ok": False, "detail": f"{code}: {str(exc)[:200]}",
                       "ms": round((time.monotonic() - started) * 1000, 1)})
        return None


def _tcp_check(host: str, port: int, timeout: float = 5.0) -> str:
    with socket.create_connection((host, port), timeout=timeout):
        return f"connected to {host}:{port}"


def _bridge_process_check() -> str:
    try:
        result = subprocess.run(["pgrep", "-af", "hydroxide"], capture_output=True, text=True, timeout=10)
    except FileNotFoundError:
        return "pgrep not available; skipped"
    lines = [line for line in result.stdout.splitlines() if "hydroxide serve" in line]
    if result.returncode != 0 or not lines:
        raise MailError("no hydroxide serve process found")
    return f"running: {lines[0][:120]}"


def health(account: dict | None = None, *, state_dir: Path | None = None, check_process: bool = True) -> dict:
    """Read-only readiness check. Returns checks with ok/fail and latency; sends nothing."""
    checks: list[dict] = []
    cfg = None

    def _config() -> str:
        nonlocal cfg
        cfg = account_config(account or select_account())
        if cfg["provider"] in LOOPBACK_PROVIDERS:
            allowed = {"proton": (1143, 1025), "hydroxide": (1144, 1026)}[cfg["provider"]]
            if (cfg["imap_port"], cfg["smtp_port"]) != allowed:
                raise ConfigError(f"loopback ports must be {allowed[0]}/{allowed[1]}")
        return f"{cfg['provider']} {cfg['address']} on {cfg['imap_host']}:{cfg['imap_port']}/{cfg['smtp_port']}"

    _timed(checks, "config", _config)

    def _state() -> str:
        path = _state_dir(state_dir)
        with state_lock(state_dir, timeout=5):
            probe = path / ".write-probe"
            probe.write_text("ok")
            probe.unlink()
        return f"writable: {path}"

    _timed(checks, "state", _state)
    if check_process:
        _timed(checks, "bridge_process", _bridge_process_check)
    if cfg is not None:
        _timed(checks, "tcp_imap", lambda: _tcp_check(cfg["imap_host"], cfg["imap_port"]))
        _timed(checks, "tcp_smtp", lambda: _tcp_check(cfg["smtp_host"], cfg["smtp_port"]))
        folders: list[dict] = []

        def _imap_login() -> str:
            folders.extend(list_folders(cfg))
            return f"logged in; {len(folders)} folders"

        _timed(checks, "imap_login", _imap_login)
        _timed(checks, "sent_folder", lambda: _require_sent(cfg, folders))

        def _smtp_login() -> str:
            conn = smtp_connect(cfg)
            try:
                code, _ = conn.noop()
                if code != 250:
                    raise MailError(f"NOOP returned {code}")
                return "authenticated; NOOP ok"
            finally:
                with contextlib.suppress(Exception):
                    conn.quit()

        _timed(checks, "smtp_login", _smtp_login)
    return {"ok": all(check["ok"] for check in checks), "checks": checks}


def _require_sent(cfg: dict, folders: list[dict]) -> str:
    names = {folder["folder"] for folder in folders}
    if not names:
        raise MailError("folder list is empty; cannot confirm Sent")
    if cfg.get("sent") not in names:
        raise MailError(f"Sent folder '{cfg.get('sent')}' is not present")
    return f"{cfg['sent']} present"


__all__ = [
    "AuthRequired",
    "ConfigError",
    "LockBusy",
    "MailError",
    "STATE_DIR",
    "account_config",
    "config_path",
    "account_summary",
    "audit",
    "health",
    "imap_connect",
    "list_folders",
    "list_messages",
    "load_accounts",
    "open_folder",
    "query_fingerprint",
    "read_message",
    "search_messages",
    "select_account",
    "smtp_connect",
    "state_lock",
]
