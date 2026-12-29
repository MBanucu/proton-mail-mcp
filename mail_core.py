"""Shared, read-only mail core for the proton-mail CLI and the MCP server.

Stage 1 of issue #1: read-only folder/message access, health checks and a
metadata-only audit log. Stage 2: versioned preview hash, the idempotency send
ledger, Sent-copy verification, attachment checks and the guarded send flow
used by the CLI and the MCP server. Nothing in this module stores message
bodies.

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
import mimetypes
import os
import re
import socket
import ssl
import stat
import subprocess
import time
from datetime import date, datetime, timedelta, timezone
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid, parseaddr, parsedate_to_datetime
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


class DuplicateSend(MailError):
    """The idempotency key already has a send row; the old receipt is attached."""

    code = "already_sent"

    def __init__(self, message: str, receipt: dict | None = None):
        super().__init__(message)
        self.receipt = receipt


class PreviewMismatch(MailError):
    """The preview hash does not match the stored previewed row for this key."""

    code = "preview_mismatch"


class SendBlocked(MailError):
    """The key is not in a sendable state, or the identical-content guard refused it."""

    code = "send_blocked"


class SendFailed(MailError):
    """A definite pre-DATA SMTP failure; the key is recorded as send_failed."""

    code = "send_failed"


class SendOutcomeUnknown(MailError):
    """A failure after message data began; the key is recorded as send_unknown."""

    code = "send_unknown"


class SendValidationError(MailError, ValueError):
    """Caller input is invalid (addresses, attachments, body file, confirm hash)."""

    code = "validation_error"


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
                    sender: str | None = None, since: str | None = None,
                    unread_only: bool = False) -> list[dict]:
    criteria: list[str] = []
    if query:
        criteria += ["OR", "SUBJECT", _imap_string(query), "BODY", _imap_string(query)]
    if sender:
        criteria += ["FROM", _imap_string(sender)]
    if since:
        criteria += ["SINCE", date.fromisoformat(since).strftime("%d-%b-%Y")]
    if unread_only:
        criteria.append("UNSEEN")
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
            "references": _header(message.get("References")),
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


# --------------------------------------------------------------------------- stage 2: preview hash
HASH_VERSION = "v1"
IDENTICAL_CONTENT_WINDOW_DAYS = 30
LEDGER_FILE = "send-ledger.json"
DEFAULT_VERIFY_ATTEMPTS = 5
DEFAULT_VERIFY_DELAY = 1.0

# Keys that must never reach the ledger or the audit trail.
LEDGER_FORBIDDEN_KEYS = {"body", "subject", "snippet", "text", "password", "token", "attachment_bytes"}


def _norm_body(body: Any) -> str:
    """Normalize line endings so LF and CRLF drafts hash the same."""
    if body is None:
        return ""
    return str(body).replace("\r\n", "\n").replace("\r", "\n")


def _norm_addrs(value: Any) -> list[str]:
    """Normalize a recipient field: lowercase, trimmed, deduplicated, sorted."""
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, dict):
        items = [value.get("email", "")]
    else:
        items = []
        for entry in value:
            items.append(entry.get("email", "") if isinstance(entry, dict) else entry)
    return sorted({str(item).strip().lower() for item in items if item and str(item).strip()})


def _norm_optional(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def preview_hash(draft: dict) -> str:
    """Return the versioned approval hash over the draft content.

    Covers account/From, normalized To/Cc/Bcc, Reply-To, In-Reply-To and
    References, subject, normalized body hash and ordered attachments. Generated
    Date and Message-ID headers are excluded: they are created at send time.
    """
    attachments = []
    for item in draft.get("attachments") or []:
        entry = item if isinstance(item, dict) else {}
        attachments.append({
            "name": str(entry.get("name", "")),
            "size": int(entry.get("size", 0) or 0),
            "sha256": str(entry.get("sha256", "")).lower(),
        })
    references = draft.get("references") or []
    if isinstance(references, str):
        references = [references]
    payload = {
        "hash_version": HASH_VERSION,
        "account": draft.get("account"),
        "from": str(draft.get("from") or "").strip().lower(),
        "to": _norm_addrs(draft.get("to")),
        "cc": _norm_addrs(draft.get("cc")),
        "bcc": _norm_addrs(draft.get("bcc")),
        "reply_to": _norm_optional(draft.get("reply_to")),
        "in_reply_to": _norm_optional(draft.get("in_reply_to")),
        "references": [str(item).strip() for item in references if str(item).strip()],
        "subject": str(draft.get("subject") or ""),
        "body_sha256": hashlib.sha256(_norm_body(draft.get("body")).encode("utf-8")).hexdigest(),
        "attachments": attachments,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- stage 2: idempotency ledger
class SendLedger:
    """Owner-only send ledger keyed by idempotency key.

    States: previewed -> sending -> sent_verified | send_failed |
    send_unknown | sent_unverified. A key never returns to previewed once it
    leaves it. The ledger stores hashes and metadata only, never bodies.
    """

    def __init__(self, state_dir: Path | None = None):
        self.state_dir = _state_dir(state_dir)
        self.path = self.state_dir / LEDGER_FILE

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise MailError(f"send ledger is unreadable: {type(exc).__name__}") from exc
        rows = data.get("rows") if isinstance(data, dict) else None
        if not isinstance(rows, dict):
            raise MailError("send ledger is corrupt")
        return rows

    def _write(self, rows: dict[str, dict]) -> None:
        payload = json.dumps({"hash_version": HASH_VERSION, "rows": rows}, sort_keys=True, indent=1) + "\n"
        tmp = self.path.with_name(f".{LEDGER_FILE}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
            dir_fd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except Exception:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise

    def lookup(self, key: str) -> dict | None:
        with state_lock(self.state_dir):
            row = self._load().get(key)
        return dict(row) if row else None

    def record_preview(self, key: str, preview_hash: str, *, approval_ref: str | None = None,
                       **meta: Any) -> dict:
        """Store a dry-run previewed row binding the key to the preview hash."""
        if not key or not preview_hash:
            raise MailError("an idempotency key and preview hash are required")
        bad = LEDGER_FORBIDDEN_KEYS & set(meta)
        if bad:
            raise ValueError(f"ledger metadata must not include {sorted(bad)}")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with state_lock(self.state_dir):
            rows = self._load()
            existing = rows.get(key)
            if existing is not None:
                state = existing.get("state")
                if existing.get("preview_hash") == preview_hash:
                    if state == "previewed":
                        return dict(existing)
                    raise DuplicateSend(f"idempotency key {key!r} already exists in state {state}",
                                        receipt=dict(existing))
                if state == "previewed":
                    raise PreviewMismatch(f"idempotency key {key!r} is already previewed with a different hash")
                raise PreviewMismatch(f"idempotency key {key!r} exists in state {state} with a different hash")
            row = {
                "key": key,
                "state": "previewed",
                "preview_hash": preview_hash,
                "hash_version": HASH_VERSION,
                "created_at": now,
                "updated_at": now,
            }
            if approval_ref:
                row["approval_ref"] = str(approval_ref)
            for name, value in meta.items():
                if value is not None:
                    row[name] = value
            rows[key] = row
            self._write(rows)
            return dict(row)

    def _identical_content(self, rows: dict[str, dict], key: str, digest: str) -> str | None:
        window_start = datetime.now(timezone.utc) - timedelta(days=IDENTICAL_CONTENT_WINDOW_DAYS)
        for other_key, other in rows.items():
            if other_key == key or other.get("preview_hash") != digest:
                continue
            if other.get("state") not in {"sending", "sent_verified", "sent_unverified", "send_unknown"}:
                continue
            stamp = other.get("sent_at") or other.get("updated_at") or other.get("created_at")
            if stamp:
                try:
                    when = datetime.fromisoformat(str(stamp))
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=timezone.utc)
                    if when < window_start:
                        continue
                except ValueError:
                    pass
            return other_key
        return None

    def begin_send(self, key: str, preview_hash: str, *, approval_ref: str | None = None,
                   message_id: str | None = None, date: str | None = None) -> dict:
        """Move a previewed row with the matching hash to sending, before SMTP opens."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with state_lock(self.state_dir):
            rows = self._load()
            row = rows.get(key)
            if row is None:
                raise SendBlocked(f"idempotency key {key!r} has no previewed row; run a dry-run first")
            state = row.get("state")
            if row.get("preview_hash") != preview_hash:
                raise PreviewMismatch(f"preview_hash for key {key!r} does not match the stored {state} row")
            if state == "sent_verified":
                raise DuplicateSend(f"idempotency key {key!r} was already sent", receipt=dict(row))
            if state != "previewed":
                raise SendBlocked(f"idempotency key {key!r} is in state {state} and cannot be sent")
            conflict = self._identical_content(rows, key, preview_hash)
            if conflict:
                raise SendBlocked(
                    f"identical content was already sent under key {conflict!r}; "
                    f"preview the draft again with a new key or add an explicit override"
                )
            row["state"] = "sending"
            row["updated_at"] = now
            if approval_ref:
                row["approval_ref"] = str(approval_ref)
            if message_id:
                row["message_id"] = message_id
            if date:
                row["date"] = date
            rows[key] = row
            self._write(rows)
            return dict(row)

    def _transition(self, key: str, change: dict) -> dict:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with state_lock(self.state_dir):
            rows = self._load()
            row = rows.get(key)
            if row is None:
                raise MailError(f"unknown idempotency key {key!r}")
            row.update(change)
            row["updated_at"] = now
            rows[key] = row
            self._write(rows)
            return dict(row)

    def mark_sent(self, key: str, message_id: str, sent_uid: str | None = None) -> dict:
        return self._transition(key, {
            "state": "sent_verified",
            "message_id": message_id,
            "sent_uid": None if sent_uid is None else str(sent_uid),
            "sent_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "error": None,
        })

    def mark_failed(self, key: str, error: str) -> dict:
        return self._transition(key, {"state": "send_failed", "error": str(error)})

    def mark_unknown(self, key: str, error: str) -> dict:
        return self._transition(key, {"state": "send_unknown", "error": str(error)})

    def mark_unverified(self, key: str, error: str) -> dict:
        return self._transition(key, {"state": "sent_unverified", "error": str(error)})

    def recover_stale(self) -> list[str]:
        """Turn leftover sending rows into send_unknown. Never auto-retries."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with state_lock(self.state_dir):
            rows = self._load()
            changed: list[str] = []
            for key, row in rows.items():
                if row.get("state") == "sending":
                    row["state"] = "send_unknown"
                    row["error"] = "stale sending row found on startup; outcome unknown"
                    row["updated_at"] = now
                    changed.append(key)
            if changed:
                self._write(rows)
            return changed


# --------------------------------------------------------------------------- stage 2: Sent verification
def _close_imap(conn) -> None:
    with contextlib.suppress(Exception):
        conn.close()
    with contextlib.suppress(Exception):
        conn.logout()


def _find_sent_uid(cfg: dict, folder: str, message_id: str) -> str | None:
    """Search Sent for the generated Message-ID and return the UID, or None."""
    conn = imap_connect(cfg)
    try:
        typ, _ = conn.select(quote_folder(folder), readonly=True)
        if typ != "OK":
            raise MailError(f"folder not found: {folder}")
        typ, data = conn.uid("search", None, "HEADER", "Message-ID", _imap_string(message_id))
        if typ != "OK" or not data or not data[0]:
            return None
        uids = data[0].split()
        return uids[0].decode() if uids else None
    finally:
        _close_imap(conn)


def _append_sent_copy(cfg: dict, folder: str, mime_bytes: bytes) -> tuple[str | None, bool]:
    """Append the exact sent MIME bytes once to Sent and return (new UID, appended)."""
    conn = imap_connect(cfg)
    try:
        typ, _ = conn.select(quote_folder(folder), readonly=False)
        if typ != "OK":
            raise MailError(f"folder not found: {folder}")
        typ, data = conn.append(quote_folder(folder), "", None, mime_bytes)
        if typ != "OK":
            raise MailError(f"append to {folder} returned {typ}")
        for item in data or []:
            raw = item if isinstance(item, bytes) else str(item).encode()
            match = re.search(rb"APPENDUID\s+\d+\s+(\d+)", raw)
            if match:
                return match.group(1).decode(), True
        return None, True
    finally:
        _close_imap(conn)


def verify_sent(cfg: dict, *, message_id: str, mime_bytes: bytes | None = None,
                ledger: SendLedger | None = None, key: str | None = None,
                attempts: int = DEFAULT_VERIFY_ATTEMPTS, delay: float = DEFAULT_VERIFY_DELAY) -> dict:
    """Wait briefly for the Sent copy, append it once if missing, and report the result.

    Returns status sent_verified only when the matching Sent copy is found.
    Never resends the mail; an append failure reports sent_unverified.
    """
    folder = cfg.get("sent", "Sent")
    tries = max(1, int(attempts))
    sent_uid: str | None = None
    last_error = "sent copy not found"
    for attempt in range(tries):
        try:
            sent_uid = _find_sent_uid(cfg, folder, message_id)
        except Exception as exc:
            sent_uid = None
            last_error = f"sent search failed: {type(exc).__name__}"
        if sent_uid:
            break
        if attempt + 1 < tries and delay:
            time.sleep(delay)
    appended = False
    if not sent_uid and mime_bytes:
        try:
            sent_uid, appended = _append_sent_copy(cfg, folder, mime_bytes)
        except Exception as exc:
            last_error = f"append failed: {type(exc).__name__}: {str(exc)[:120]}"
        if not sent_uid:
            with contextlib.suppress(Exception):
                sent_uid = _find_sent_uid(cfg, folder, message_id)
    if sent_uid:
        if ledger is not None and key:
            ledger.mark_sent(key, message_id=message_id, sent_uid=sent_uid)
        return {"status": "sent_verified", "message_id": message_id, "sent_uid": sent_uid, "appended": appended}
    if ledger is not None and key:
        ledger.mark_unverified(key, last_error)
    return {"status": "sent_unverified", "message_id": message_id, "sent_uid": None,
            "appended": appended, "error": last_error}


# --------------------------------------------------------------------------- stage 2: attachments
ATTACHMENT_MAX_TOTAL_BYTES = int(os.environ.get("PROTON_MAIL_MAX_ATTACHMENT_BYTES", str(10 * 1024 * 1024)))
ATTACHMENT_ROOTS_ENV = "PROTON_MAIL_ATTACHMENT_ROOTS"
SECRET_NAME_PATTERNS = (
    re.compile(r"^\.env(\..*)?$"),
    re.compile(r"\.env$"),
    re.compile(r"(^|/)(accounts\.json|proton\.env|http\.env|token)$"),
    re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$"),
    re.compile(r"\.(pem|key|p12|pfx)$", re.IGNORECASE),
    re.compile(r"(^|[._-])token([._-]|$)", re.IGNORECASE),
    re.compile(r"(^|[._-])secret([._-]|$)", re.IGNORECASE),
)


def default_attachment_roots() -> list[Path]:
    """Allowed attachment roots. Override with PROTON_MAIL_ATTACHMENT_ROOTS (colon-separated)."""
    env = os.environ.get(ATTACHMENT_ROOTS_ENV)
    if env:
        return [Path(part).expanduser() for part in env.split(":") if part.strip()]
    home = Path.home()
    agents = home / "workspace" / "agent-human-chat-environment-agents"
    return [
        home / "workspace" / "job-applications",
        agents / "freebuff-26",
        agents / "freebuff-27",
        home / "workspace" / "designs",
    ]


def _is_secret_like(name: str) -> bool:
    return any(pattern.search(name) for pattern in SECRET_NAME_PATTERNS)


def load_attachments(paths, *, roots=None, max_total_bytes: int | None = None) -> list[dict]:
    """Read, hash and keep attachment bytes from allowed roots, once per file.

    Each path must be absolute, resolve inside a configured root without a
    symlink escape, be a regular non-secret file, and fit the total size cap.
    Returns dicts with name/size/sha256/bytes; never log the bytes.
    """
    if not paths:
        return []
    root_paths = [Path(os.path.realpath(Path(root).expanduser())) for root in (roots or default_attachment_roots())]
    roots_existing = [root for root in root_paths if root.is_dir()]
    cap = ATTACHMENT_MAX_TOTAL_BYTES if max_total_bytes is None else int(max_total_bytes)
    loaded: list[dict] = []
    total = 0
    for raw_path in paths:
        candidate = Path(str(raw_path)).expanduser()
        if not candidate.is_absolute():
            raise SendValidationError(f"attachment path must be absolute: {candidate.name}")
        resolved = Path(os.path.realpath(candidate))
        if not any(resolved == root or root in resolved.parents for root in roots_existing):
            raise SendValidationError(f"attachment is outside the allowed roots: {resolved.name}")
        if _is_secret_like(resolved.name):
            raise SendValidationError(f"attachment looks like a secret file and is refused: {resolved.name}")
        try:
            fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise SendValidationError(f"cannot open attachment {resolved.name}: {type(exc).__name__}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise SendValidationError(f"attachment is not a regular file: {resolved.name}")
            if info.st_size > cap or total + info.st_size > cap:
                raise SendValidationError("attachments exceed the total size cap")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(cap - total + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if total + len(data) > cap:
            raise SendValidationError("attachments exceed the total size cap")
        total += len(data)
        loaded.append({"name": resolved.name, "size": len(data),
                       "sha256": hashlib.sha256(data).hexdigest(), "bytes": data})
    return loaded


def attachment_metadata(loaded: list[dict] | None) -> list[dict]:
    return [{"name": item["name"], "size": item["size"], "sha256": item["sha256"]} for item in (loaded or [])]


def save_attachment(cfg: dict, uid: str, *, dest_dir: str, folder: str = "INBOX",
                    name: str | None = None, index: int | None = None,
                    save_as: str | None = None, roots=None,
                    max_total_bytes: int | None = None) -> dict:
    """Save one message attachment into a directory inside the allowed roots.

    Select the attachment by its file `name` or by 0-based `index`. The target
    directory must already exist inside an allowed root; the saved file uses
    mode 600 and never overwrites an existing file. Returns path/name/size/sha256.
    """
    if (name is None) == (index is None):
        raise SendValidationError("give exactly one of attachment name or index")
    root_paths = [Path(os.path.realpath(Path(root).expanduser())) for root in (roots or default_attachment_roots())]
    roots_existing = [root for root in root_paths if root.is_dir()]
    dest = Path(str(dest_dir)).expanduser()
    if not dest.is_absolute():
        raise SendValidationError("attachment destination must be absolute")
    resolved_dest = Path(os.path.realpath(dest))
    if not resolved_dest.is_dir():
        raise SendValidationError(f"attachment destination is not a directory: {dest.name}")
    if not any(resolved_dest == root or root in resolved_dest.parents for root in roots_existing):
        raise SendValidationError(f"attachment destination is outside the allowed roots: {dest.name}")
    with open_folder(cfg, folder) as conn:
        typ, data = conn.uid("fetch", uid, "(FLAGS BODY.PEEK[])")
        if typ != "OK" or not data or not isinstance(data[0], tuple):
            raise MailError(f"message uid {uid} not found in {folder}")
        message = message_from_bytes(data[0][1])
        parts = [part for part in message.walk() if part.get_filename()]
        if not parts:
            raise MailError(f"message uid {uid} has no attachments")
        if name is not None:
            matches = [part for part in parts if _header(part.get_filename()) == name]
            if not matches:
                raise MailError(f"attachment '{name}' not found in message uid {uid}")
            part = matches[0]
        else:
            if index < 0 or index >= len(parts):
                raise SendValidationError(f"attachment index {index} is out of range")
            part = parts[index]
        original_name = _header(part.get_filename()) or f"attachment-{index}"
        payload = part.get_payload(decode=True) or b""
    filename = save_as or original_name
    if filename != Path(filename).name or filename in {".", ".."}:
        raise SendValidationError("attachment file name must not contain a path")
    if _is_secret_like(filename):
        raise SendValidationError(f"attachment looks like a secret file and is refused: {filename}")
    cap = ATTACHMENT_MAX_TOTAL_BYTES if max_total_bytes is None else int(max_total_bytes)
    if len(payload) > cap:
        raise SendValidationError("attachment exceeds the size cap")
    target = resolved_dest / filename
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise SendValidationError(f"destination file already exists: {filename}") from exc
    except OSError as exc:
        raise SendValidationError(f"cannot create attachment file {filename}: {type(exc).__name__}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
    except Exception:
        with contextlib.suppress(OSError):
            target.unlink()
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    return {"uid": uid, "folder": folder, "path": str(target), "name": filename,
            "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}


# --------------------------------------------------------------------------- stage 2: compose draft
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def parse_addresses(value) -> list[str]:
    """Parse comma/semicolon separated addresses or lists of them into plain addresses."""
    if value is None:
        return []
    parts: list[str] = []
    items = [value] if isinstance(value, str) else list(value)
    for item in items:
        parts.extend(re.split(r"[,;]", str(item)))
    out: list[str] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        _, addr = parseaddr(part)
        addr = (addr or part).strip().lower()
        if not EMAIL_RE.match(addr):
            raise SendValidationError("invalid recipient address")
        out.append(addr)
    return out


def subject_fingerprint(subject: str) -> str:
    """Hash subjects for the audit log; the subject text itself is never logged."""
    return hashlib.sha256(str(subject or "").encode("utf-8")).hexdigest()[:32]


def compose_draft(cfg: dict, *, to, cc=None, bcc=None, subject: str, body: str,
                  attachments=None, reply_to=None, in_reply_to=None, references=None,
                  roots=None, max_total_bytes: int | None = None) -> tuple[dict, list[dict]]:
    """Build the hashable draft and load its attachments."""
    to_list = parse_addresses(to)
    cc_list = parse_addresses(cc)
    bcc_list = parse_addresses(bcc)
    if not (to_list or cc_list or bcc_list):
        raise SendValidationError("at least one recipient is required")
    loaded = load_attachments(attachments or [], roots=roots, max_total_bytes=max_total_bytes)
    refs = references
    if isinstance(refs, str):
        refs = refs.split()
    draft = {
        "account": cfg.get("name") or cfg["address"],
        "from": cfg["address"],
        "to": to_list,
        "cc": cc_list,
        "bcc": bcc_list,
        "reply_to": reply_to or None,
        "in_reply_to": in_reply_to or None,
        "references": list(refs or []),
        "subject": subject,
        "body": body,
        "attachments": attachment_metadata(loaded),
    }
    return draft, loaded


def compose_reply(cfg: dict, uid: str, *, body: str, folder: str = "INBOX", reply_all: bool = False,
                  attachments=None, roots=None,
                  max_total_bytes: int | None = None) -> tuple[dict, list[dict]]:
    """Build a reply draft from the original message headers."""
    orig = read_message(cfg, uid, folder, max_chars=1)
    own = str(cfg["address"]).strip().lower()
    to_list = [addr for addr in parse_addresses(orig.get("reply_to") or orig.get("from")) if addr != own]
    if not to_list:
        raise SendValidationError("cannot determine a reply recipient")
    cc_list: list[str] = []
    if reply_all:
        seen = set(to_list) | {own}
        for addr in parse_addresses(f"{orig.get('to', '')},{orig.get('cc', '')}"):
            if addr not in seen:
                seen.add(addr)
                cc_list.append(addr)
    subject = orig.get("subject") or ""
    if not subject.lower().startswith("re:"):
        subject = f"Re: {subject}"
    in_reply_to = orig.get("message_id") or None
    refs = str(orig.get("references") or "").split()
    if in_reply_to and in_reply_to not in refs:
        refs.append(in_reply_to)
    return compose_draft(cfg, to=to_list, cc=cc_list, bcc=None, subject=subject, body=body,
                         attachments=attachments, reply_to=None, in_reply_to=in_reply_to,
                         references=refs, roots=roots, max_total_bytes=max_total_bytes)


def attach_files(msg: EmailMessage, loaded: list[dict] | None) -> None:
    """Add loaded attachments to an EmailMessage (shared by drafts and sends)."""
    for item in loaded or []:
        ctype, encoding = mimetypes.guess_type(item["name"])
        if ctype is None or encoding is not None:
            ctype = "application/octet-stream"
        maintype, _, subtype = ctype.partition("/")
        msg.add_attachment(item["bytes"], maintype=maintype, subtype=subtype or "octet-stream",
                           filename=item["name"])


def build_mime(draft: dict, loaded: list[dict] | None, *, message_id: str, date: str) -> bytes:
    """Build the exact MIME bytes for sending and for the Sent copy append."""
    msg = EmailMessage()
    msg["From"] = draft["from"]
    if draft.get("to"):
        msg["To"] = ", ".join(draft["to"])
    if draft.get("cc"):
        msg["Cc"] = ", ".join(draft["cc"])
    if draft.get("reply_to"):
        msg["Reply-To"] = draft["reply_to"]
    if draft.get("in_reply_to"):
        msg["In-Reply-To"] = draft["in_reply_to"]
    if draft.get("references"):
        msg["References"] = " ".join(draft["references"])
    msg["Subject"] = draft.get("subject") or ""
    msg["Date"] = date
    msg["Message-ID"] = message_id
    msg.set_content(draft.get("body") or "")
    attach_files(msg, loaded)
    return msg.as_bytes(policy=policy.SMTP)


def _send_receipt(draft: dict, *, status: str, preview_digest: str, idempotency_key: str,
                  message_id: str | None = None, sent_uid: str | None = None,
                  appended: bool = False, already_sent: bool = False) -> dict:
    """Agent-visible receipt. Bcc stays in the ledger and envelope only."""
    receipt = {
        "status": status,
        "hash_version": HASH_VERSION,
        "preview_hash": preview_digest,
        "idempotency_key": idempotency_key,
        "from": draft.get("from"),
        "to": list(draft.get("to") or []),
        "cc": list(draft.get("cc") or []),
        "subject": draft.get("subject") or "",
        "attachments": [dict(item) for item in draft.get("attachments") or []],
        "already_sent": already_sent,
        "appended": appended,
    }
    if message_id:
        receipt["message_id"] = message_id
    receipt["sent_uid"] = sent_uid
    return receipt


def preview_send(cfg: dict, draft: dict, loaded: list[dict] | None, *, idempotency_key: str,
                 approval_ref: str | None = None, state_dir: Path | None = None) -> dict:
    """Dry-run: hash the draft and store a previewed ledger row. Sends nothing."""
    if not idempotency_key:
        raise SendValidationError("an idempotency key is required")
    digest = preview_hash(draft)
    ledger = SendLedger(state_dir)
    ledger.record_preview(
        idempotency_key,
        digest,
        approval_ref=approval_ref,
        account=draft.get("account"),
        envelope={"to": list(draft["to"]), "cc": list(draft["cc"]), "bcc": list(draft["bcc"])},
        subject_hash=subject_fingerprint(draft.get("subject") or ""),
        attachments=[dict(item) for item in draft.get("attachments") or []],
        recipient_count=len(draft["to"]) + len(draft["cc"]) + len(draft["bcc"]),
    )
    receipt = _send_receipt(draft, status="previewed", preview_digest=digest,
                            idempotency_key=idempotency_key)
    receipt["dry_run"] = True
    if approval_ref:
        receipt["approval_ref"] = str(approval_ref)
    return receipt


def confirm_send(cfg: dict, draft: dict, loaded: list[dict] | None, *, idempotency_key: str,
                 confirm_hash: str, approval_ref: str | None = None, state_dir: Path | None = None,
                 verify_attempts: int = DEFAULT_VERIFY_ATTEMPTS,
                 verify_delay: float = DEFAULT_VERIFY_DELAY) -> dict:
    """Send a previewed draft once and verify the Sent copy.

    The key must have a previewed row with the same preview hash. Definite
    pre-DATA SMTP failures record send_failed; any failure after message data
    begins records send_unknown. Neither is retried automatically.
    """
    if not idempotency_key:
        raise SendValidationError("an idempotency key is required")
    digest = preview_hash(draft)
    if not confirm_hash or digest != confirm_hash:
        raise PreviewMismatch("confirm hash does not match the draft content")
    ledger = SendLedger(state_dir)
    ledger.recover_stale()
    message_id = make_msgid(domain=(str(cfg.get("address", "")).split("@")[-1] or "localhost"))
    date = formatdate(localtime=False)
    mime = build_mime(draft, loaded, message_id=message_id, date=date)
    recipients = list(draft["to"]) + list(draft["cc"]) + list(draft["bcc"])
    try:
        ledger.begin_send(idempotency_key, confirm_hash, approval_ref=approval_ref,
                          message_id=message_id, date=date)
    except DuplicateSend as exc:
        old = dict(exc.receipt or ledger.lookup(idempotency_key) or {})
        return _send_receipt(draft, status="already_sent",
                             preview_digest=old.get("preview_hash", digest),
                             idempotency_key=idempotency_key, message_id=old.get("message_id"),
                             sent_uid=old.get("sent_uid"), already_sent=True)
    try:
        try:
            smtp = smtp_connect(cfg)
        except AuthRequired as exc:
            raise SendFailed("SMTP authentication failed") from exc
        except Exception as exc:
            raise SendFailed(f"SMTP connection failed: {type(exc).__name__}") from exc
        try:
            try:
                code, _ = smtp.mail(draft["from"])
                if code != 250:
                    raise SendFailed(f"SMTP MAIL FROM refused: {code}")
                for rcpt in recipients:
                    code, _ = smtp.rcpt(rcpt)
                    if code not in (250, 251):
                        raise SendFailed(f"SMTP RCPT TO refused: {code}")
            except SendFailed:
                raise
            except Exception as exc:
                raise SendFailed(f"SMTP pre-data failure: {type(exc).__name__}") from exc
            try:
                code, _ = smtp.data(mime)
                if code != 250:
                    raise SendOutcomeUnknown(f"SMTP DATA returned {code}; outcome unknown")
            except SendOutcomeUnknown:
                raise
            except Exception as exc:
                raise SendOutcomeUnknown(f"SMTP failure after data started: {type(exc).__name__}") from exc
        finally:
            with contextlib.suppress(Exception):
                smtp.quit()
    except SendFailed as exc:
        ledger.mark_failed(idempotency_key, "send_failed")
        raise exc
    except SendOutcomeUnknown as exc:
        ledger.mark_unknown(idempotency_key, str(exc)[:200])
        raise exc
    result = verify_sent(cfg, message_id=message_id, mime_bytes=mime, ledger=ledger,
                         key=idempotency_key, attempts=verify_attempts, delay=verify_delay)
    receipt = _send_receipt(draft, status=result["status"], preview_digest=digest,
                            idempotency_key=idempotency_key, message_id=message_id,
                            sent_uid=result.get("sent_uid"), appended=bool(result.get("appended")))
    if result["status"] != "sent_verified":
        receipt["error"] = result.get("error", "sent copy not found")
    return receipt


def verify_sent_by_key(cfg: dict, key: str, *, state_dir: Path | None = None,
                       attempts: int = DEFAULT_VERIFY_ATTEMPTS,
                       delay: float = DEFAULT_VERIFY_DELAY) -> dict:
    """Recheck Sent for the message recorded under this idempotency key."""
    ledger = SendLedger(state_dir)
    row = ledger.lookup(key)
    if row is None:
        raise MailError(f"unknown idempotency key {key!r}")
    message_id = row.get("message_id")
    if not message_id or row.get("state") == "previewed":
        raise SendBlocked(f"idempotency key {key!r} has no sent message to verify")
    if row.get("state") == "sent_verified":
        found = False
        with contextlib.suppress(Exception):
            found = bool(_find_sent_uid(cfg, cfg.get("sent", "Sent"), message_id))
        if found:
            return {"status": "sent_verified", "message_id": message_id, "sent_uid": row.get("sent_uid"),
                    "appended": False, "already_sent": True, "sent_copy_found": True}
        # Report sent_verified only when the Sent copy is actually found.
        error = "sent copy not found on recheck"
        ledger.mark_unverified(key, error)
        return {"status": "sent_unverified", "message_id": message_id, "sent_uid": None,
                "appended": False, "already_sent": True, "sent_copy_found": False, "error": error}
    result = verify_sent(cfg, message_id=message_id, mime_bytes=None, ledger=ledger, key=key,
                         attempts=attempts, delay=delay)
    result["already_sent"] = False
    return result


__all__ = [
    "ATTACHMENT_MAX_TOTAL_BYTES",
    "AuthRequired",
    "ConfigError",
    "DuplicateSend",
    "HASH_VERSION",
    "LockBusy",
    "MailError",
    "PreviewMismatch",
    "SendBlocked",
    "SendFailed",
    "SendLedger",
    "SendOutcomeUnknown",
    "SendValidationError",
    "STATE_DIR",
    "account_config",
    "config_path",
    "account_summary",
    "attachment_metadata",
    "audit",
    "build_mime",
    "compose_draft",
    "compose_reply",
    "confirm_send",
    "default_attachment_roots",
    "health",
    "imap_connect",
    "list_folders",
    "list_messages",
    "load_accounts",
    "load_attachments",
    "open_folder",
    "parse_addresses",
    "preview_hash",
    "preview_send",
    "query_fingerprint",
    "read_message",
    "search_messages",
    "select_account",
    "smtp_connect",
    "state_lock",
    "subject_fingerprint",
    "verify_sent",
    "verify_sent_by_key",
]
