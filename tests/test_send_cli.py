"""Tests for the stage 2 guarded send flow: mail_core send, CLI send/reply/verify and MCP safe tools.

No live mailbox is touched; SMTP and IMAP are faked by monkeypatching the
mail_core connection helpers.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import mail_core
import proton_mail
import server

ACCOUNT = {
    "name": "personal",
    "email": "michael.banucu@proton.me",
    "provider": "proton",
    "password": "secret-value",
    "imap_ssl": False,
    "imap_starttls": False,
    "smtp_ssl": False,
    "smtp_starttls": False,
}


def make_cfg(email: str = "michael.banucu@proton.me") -> dict:
    return mail_core.account_config({**ACCOUNT, "email": email})


def write_account(dir_path: Path, **overrides) -> Path:
    account = {**ACCOUNT, **overrides}
    dir_path.mkdir(parents=True, exist_ok=True)
    path = dir_path / "accounts.json"
    path.write_text(json.dumps({"accounts": [account]}))
    os.chmod(dir_path, 0o700)
    os.chmod(path, 0o600)
    return path


def load(path: Path) -> dict:
    return json.loads(path.read_text())


# --------------------------------------------------------------------------- fakes
class FakeSMTP:
    def __init__(self, *, mail_code: int = 250, rcpt_code: int = 250, data_code: int = 250,
                 data_raises: Exception | None = None) -> None:
        self.mail_code = mail_code
        self.rcpt_code = rcpt_code
        self.data_code = data_code
        self.data_raises = data_raises
        self.calls: list[tuple] = []
        self.messages: list[bytes] = []
        self.quit_called = False

    def mail(self, from_addr):
        self.calls.append(("mail", from_addr))
        return self.mail_code, b"ok"

    def rcpt(self, addr):
        self.calls.append(("rcpt", addr))
        return self.rcpt_code, b"ok"

    def data(self, raw):
        self.calls.append(("data", raw))
        if self.data_raises is not None:
            raise self.data_raises
        if self.data_code != 250:
            return self.data_code, b"no"
        self.messages.append(raw)
        return 250, b"ok"

    def quit(self):
        self.quit_called = True
        return 221, b"bye"


class FakeSentIMAP:
    """Minimal imaplib.IMAP4 fake: Sent folder with search by Message-ID and append."""

    def __init__(self, append_fails: bool = False) -> None:
        self.messages: dict[str, bytes] = {}
        self.next_uid = 1
        self.appends: list[dict] = []
        self.append_fails = append_fails

    def _match(self, raw: bytes, wanted: str) -> bool:
        for line in raw.split(b"\r\n"):
            if line.lower().startswith(b"message-id:"):
                return line.split(b":", 1)[1].strip().decode().strip("<>") == wanted.strip("<>")
        return False

    def select(self, mailbox, readonly: bool = False):
        return "OK", [str(len(self.messages)).encode()]

    def uid(self, command, *args):
        if command.lower() != "search":
            raise AssertionError(f"unexpected uid command: {command}")
        parts = [str(x) for x in args if x is not None]
        text = " ".join(parts)
        if "HEADER" in text.upper() and "Message-ID" in text:
            after = text.split("Message-ID", 1)[1].strip().strip('"').strip("<>")
            uids = [uid for uid, raw in self.messages.items() if self._match(raw, after)]
            return "OK", [b" ".join(uid.encode() for uid in uids)]
        return "OK", [b""]

    def append(self, mailbox, flags, date_time, message):
        if self.append_fails:
            raise mail_core.MailError("append refused")
        raw = message if isinstance(message, bytes) else message.encode()
        uid = str(self.next_uid)
        self.next_uid += 1
        self.messages[uid] = raw
        self.appends.append({"mailbox": mailbox, "raw": raw})
        return "OK", [f"[APPENDUID 1 {uid}]".encode()]

    def close(self):
        return "OK", [b""]

    def logout(self):
        return "BYE", [b""]


def wire(monkeypatch: pytest.MonkeyPatch, *, smtp: FakeSMTP | None = None,
         imap: FakeSentIMAP | None = None) -> tuple[FakeSMTP, FakeSentIMAP]:
    smtp = smtp or FakeSMTP()
    imap = imap or FakeSentIMAP()
    monkeypatch.setattr(mail_core, "smtp_connect", lambda cfg: smtp)
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: imap)
    return smtp, imap


def make_draft(cfg: dict | None = None, **overrides):
    cfg = cfg or make_cfg()
    values = dict(to=["jobs@example.com"], cc=[], bcc=[], subject="Application: Senior Engineer",
                  body="Hello,\n\nplease find my application attached.\n")
    values.update(overrides)
    return mail_core.compose_draft(cfg, **values)


def preview_and_send(cfg: dict, state: Path, key: str = "key-1", **overrides) -> tuple[dict, dict]:
    draft, loaded = make_draft(cfg, **overrides)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key=key, state_dir=state)
    return preview, draft


# --------------------------------------------------------------------------- core send flow
def test_preview_send_stores_a_dry_run_row_and_sends_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, imap = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    receipt = mail_core.preview_send(cfg, *make_draft(cfg, bcc=["hidden@example.com"]),
                                     idempotency_key="key-1", state_dir=state)
    assert receipt["status"] == "previewed" and receipt["dry_run"] is True
    assert receipt["hash_version"] == "v1" and len(receipt["preview_hash"]) == 64
    assert "hidden@example.com" not in json.dumps(receipt)
    assert smtp.calls == [] and imap.appends == []
    ledger = mail_core.SendLedger(state)
    row = ledger.lookup("key-1")
    assert row["state"] == "previewed" and row["preview_hash"] == receipt["preview_hash"]
    assert row["envelope"]["bcc"] == ["hidden@example.com"]
    # No body text or subject text is stored in the ledger.
    stored = "".join(path.read_text(errors="replace") for path in state.rglob("*") if path.is_file())
    assert "please find my application" not in stored
    assert "Senior Engineer" not in stored


def test_confirm_send_sends_once_and_verifies_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, imap = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    preview = mail_core.preview_send(cfg, *make_draft(cfg, bcc=["hidden@example.com"]),
                                     idempotency_key="key-1", approval_ref="2560", state_dir=state)
    draft, loaded = make_draft(cfg, bcc=["hidden@example.com"])
    receipt = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                     confirm_hash=preview["preview_hash"], state_dir=state,
                                     verify_attempts=2, verify_delay=0.0)
    assert receipt["status"] == "sent_verified" and receipt["already_sent"] is False
    assert receipt["message_id"].startswith("<") and receipt["sent_uid"] == "1"
    # SMTP envelope includes To, Cc and Bcc; the Bcc header is absent.
    rcpts = [call[1] for call in smtp.calls if call[0] == "rcpt"]
    assert rcpts == ["jobs@example.com", "hidden@example.com"]
    sent = smtp.messages[0]
    assert b"Bcc:" not in sent and b"hidden@example.com" not in sent
    assert b"Message-ID:" in sent and b"Date:" in sent
    # The Sent append reuses the exact MIME bytes that went over SMTP.
    assert imap.appends[0]["raw"] == sent
    assert receipt["appended"] is True
    row = mail_core.SendLedger(state).lookup("key-1")
    assert row["state"] == "sent_verified" and row["message_id"] == receipt["message_id"]
    assert row["approval_ref"] == "2560"


def test_confirm_send_does_not_append_when_bridge_saved_a_copy(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = make_cfg()
    state = tmp_path / "state"
    imap = FakeSentIMAP()
    smtp = FakeSMTP()

    def smtp_connect(cfg_):
        return smtp

    def imap_connect(cfg_):
        # Simulate the bridge saving the copy asynchronously before verification.
        if smtp.messages and not imap.messages:
            raw = smtp.messages[0]
            imap.next_uid = 7
            imap.messages["7"] = raw
            imap.next_uid = 8
        return imap

    monkeypatch.setattr(mail_core, "smtp_connect", smtp_connect)
    monkeypatch.setattr(mail_core, "imap_connect", imap_connect)
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    receipt = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                     confirm_hash=preview["preview_hash"], state_dir=state,
                                     verify_attempts=2, verify_delay=0.0)
    assert receipt["status"] == "sent_verified"
    assert receipt["sent_uid"] == "7" and receipt["appended"] is False
    assert imap.appends == []


def test_confirm_send_requires_preview_and_matching_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, _ = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    with pytest.raises(mail_core.PreviewMismatch):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                               confirm_hash="f" * 64, state_dir=state, verify_delay=0.0)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    other, other_loaded = make_draft(cfg, subject="Other")
    with pytest.raises(mail_core.SendBlocked):
        mail_core.confirm_send(cfg, other, other_loaded, idempotency_key="never-previewed",
                               confirm_hash=mail_core.preview_hash(other), state_dir=state, verify_delay=0.0)
    # A changed draft cannot use the old confirm hash.
    changed, changed_loaded = make_draft(cfg, subject="Application: Senior Engineer ")
    with pytest.raises(mail_core.PreviewMismatch):
        mail_core.confirm_send(cfg, changed, changed_loaded, idempotency_key="key-1",
                               confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    assert smtp.calls == []
    assert mail_core.SendLedger(state).lookup("key-1")["state"] == "previewed"


def test_repeat_confirm_returns_already_sent_without_second_smtp_send(tmp_path: Path,
                                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, imap = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    first = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                   confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    second = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                    confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    assert second["status"] == "already_sent" and second["already_sent"] is True
    assert second["message_id"] == first["message_id"] and second["sent_uid"] == first["sent_uid"]
    assert len([call for call in smtp.calls if call[0] == "data"]) == 1
    assert len(imap.appends) == 1


def test_identical_content_under_new_key_is_blocked_before_smtp(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, _ = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                           confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    preview2 = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-2", state_dir=state)
    with pytest.raises(mail_core.SendBlocked):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-2",
                               confirm_hash=preview2["preview_hash"], state_dir=state, verify_delay=0.0)
    assert len([call for call in smtp.calls if call[0] == "data"]) == 1
    assert mail_core.SendLedger(state).lookup("key-2")["state"] == "previewed"


def test_smtp_pre_data_refusal_records_send_failed_and_blocks_retry(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    smtp = FakeSMTP(rcpt_code=550)
    wire(monkeypatch, smtp=smtp)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    with pytest.raises(mail_core.SendFailed):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                               confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    assert not any(call[0] == "data" for call in smtp.calls)
    assert mail_core.SendLedger(state).lookup("key-1")["state"] == "send_failed"
    with pytest.raises(mail_core.SendBlocked):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                               confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)


def test_smtp_failure_after_data_started_records_send_unknown(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    smtp = FakeSMTP(data_raises=TimeoutError("timed out"))
    wire(monkeypatch, smtp=smtp)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    with pytest.raises(mail_core.SendOutcomeUnknown):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                               confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    row = mail_core.SendLedger(state).lookup("key-1")
    assert row["state"] == "send_unknown"
    with pytest.raises(mail_core.SendBlocked):
        mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                               confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)


def test_send_marks_unverified_when_sent_copy_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, _ = wire(monkeypatch, imap=FakeSentIMAP(append_fails=True))
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    receipt = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                     confirm_hash=preview["preview_hash"], state_dir=state,
                                     verify_attempts=2, verify_delay=0.0)
    assert receipt["status"] == "sent_unverified" and receipt["sent_uid"] is None
    assert mail_core.SendLedger(state).lookup("key-1")["state"] == "sent_unverified"
    assert len(smtp.messages) == 1


def test_verify_sent_by_key_rechecks_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, imap = wire(monkeypatch)
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = make_draft(cfg)
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                           confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    result = mail_core.verify_sent_by_key(cfg, "key-1", state_dir=state, attempts=1, delay=0.0)
    assert result["status"] == "sent_verified" and result["already_sent"] is True
    assert result["sent_copy_found"] is True
    # A verified key whose Sent copy is gone must report sent_unverified, not sent_verified.
    saved = dict(imap.messages)
    imap.messages.clear()
    missing = mail_core.verify_sent_by_key(cfg, "key-1", state_dir=state, attempts=1, delay=0.0)
    assert missing["status"] == "sent_unverified" and missing["sent_uid"] is None
    assert missing["sent_copy_found"] is False and missing["already_sent"] is True
    assert mail_core.SendLedger(state).lookup("key-1")["state"] == "sent_unverified"
    # When the copy is found again on a later verify, the key returns to sent_verified.
    imap.messages.update(saved)
    restored = mail_core.verify_sent_by_key(cfg, "key-1", state_dir=state, attempts=1, delay=0.0)
    assert restored["status"] == "sent_verified" and restored["already_sent"] is False
    assert mail_core.SendLedger(state).lookup("key-1")["state"] == "sent_verified"
    with pytest.raises(mail_core.MailError):
        mail_core.verify_sent_by_key(cfg, "missing", state_dir=state)
    mail_core.preview_send(cfg, *make_draft(cfg, subject="Another"), idempotency_key="key-2", state_dir=state)
    with pytest.raises(mail_core.SendBlocked):
        mail_core.verify_sent_by_key(cfg, "key-2", state_dir=state)


# --------------------------------------------------------------------------- attachments
def test_attachment_inside_allowed_root_is_hashed_and_attached(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    smtp, imap = wire(monkeypatch)
    root = tmp_path / "drafts"
    root.mkdir()
    pdf = root / "cv.pdf"
    pdf.write_bytes(b"%PDF-1.4 test")
    cfg = make_cfg()
    state = tmp_path / "state"
    draft, loaded = mail_core.compose_draft(cfg, to=["jobs@example.com"], subject="App", body="Hi",
                                            attachments=[str(pdf)], roots=[root])
    assert draft["attachments"] == [{"name": "cv.pdf", "size": len(b"%PDF-1.4 test"),
                                     "sha256": mail_core.hashlib.sha256(b"%PDF-1.4 test").hexdigest()}]
    preview = mail_core.preview_send(cfg, draft, loaded, idempotency_key="key-1", state_dir=state)
    receipt = mail_core.confirm_send(cfg, draft, loaded, idempotency_key="key-1",
                                     confirm_hash=preview["preview_hash"], state_dir=state, verify_delay=0.0)
    assert receipt["status"] == "sent_verified"
    raw = smtp.messages[0]
    import base64
    assert b'filename="cv.pdf"' in raw and base64.b64encode(b"%PDF-1.4 test") in raw


def test_attachment_outside_roots_symlink_escape_and_secrets_are_refused(tmp_path: Path) -> None:
    root = tmp_path / "drafts"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    link = root / "link.txt"
    link.symlink_to(outside)
    env = root / ".env"
    env.write_text("TOKEN=x")
    accounts = root / "accounts.json"
    accounts.write_text("{}")
    cfg = make_cfg()
    for path in (outside, link, env, accounts):
        with pytest.raises(mail_core.SendValidationError):
            mail_core.load_attachments([str(path)], roots=[root])
    with pytest.raises(mail_core.SendValidationError):
        mail_core.load_attachments(["relative.txt"], roots=[root])


def test_attachment_total_size_cap_is_enforced(tmp_path: Path) -> None:
    root = tmp_path / "drafts"
    root.mkdir()
    (root / "a.bin").write_bytes(b"x" * 6)
    (root / "b.bin").write_bytes(b"y" * 6)
    mail_core.load_attachments([str(root / "a.bin")], roots=[root], max_total_bytes=10)
    with pytest.raises(mail_core.SendValidationError):
        mail_core.load_attachments([str(root / "a.bin"), str(root / "b.bin")], roots=[root],
                                   max_total_bytes=10)


# --------------------------------------------------------------------------- reply compose
def test_compose_reply_builds_headers_and_reply_all_cc(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = make_cfg()
    original = {
        "uid": "7", "from": "Recruiter <recruiter@example.com>", "to": "michael.banucu@proton.me, team@example.com",
        "cc": "boss@example.com", "subject": "Application", "reply_to": "",
        "references": "<root@mail>", "message_id": "<orig@mail>",
    }
    monkeypatch.setattr(mail_core, "read_message", lambda cfg_, uid, folder, max_chars=1: dict(original))
    draft, loaded = mail_core.compose_reply(cfg, "7", body="Thanks", reply_all=True)
    assert draft["to"] == ["recruiter@example.com"]
    assert draft["cc"] == ["team@example.com", "boss@example.com"]
    assert draft["subject"] == "Re: Application"
    assert draft["in_reply_to"] == "<orig@mail>"
    assert draft["references"] == ["<root@mail>", "<orig@mail>"]
    draft2, _ = mail_core.compose_reply(cfg, "7", body="Thanks")
    assert draft2["cc"] == [] and draft2["to"] == ["recruiter@example.com"]


# --------------------------------------------------------------------------- CLI
def cli_args(state: Path, *extra: str) -> list[str]:
    return ["--json", "--actor", "freebuff-27", "--state-dir", str(state), *extra]


def test_cli_send_dry_run_then_confirm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    smtp, imap = wire(monkeypatch)
    body = tmp_path / "body.txt"
    body.write_text("Hello,\n\nplease find my application attached.\n")
    state = tmp_path / "state"
    common = ["send", "--to", "jobs@example.com", "--bcc", "hidden@example.com",
              "--subject", "Application: Senior Engineer", "--body-file", str(body),
              "--idempotency-key", "2026-12-app-1"]
    assert proton_mail.main(cli_args(state, *common, "--dry-run", "--approval-ref", "2560")) == 0
    assert smtp.calls == []
    audit_text = (state / "audit.jsonl").read_text()
    record = load(state / "audit.jsonl")
    assert record["action"] == "send" and record["result"] == "previewed"
    assert "Senior Engineer" not in audit_text and "please find my application" not in audit_text
    assert "hidden@example.com" not in audit_text and record["bcc_count"] == 1
    assert record["approval_ref"] == "2560" and record["actor"] == "freebuff-27"
    preview_hash = record["preview_hash"]
    assert proton_mail.main(cli_args(state, *common, "--confirm", preview_hash)) == 0
    lines = [json.loads(line) for line in (state / "audit.jsonl").read_text().splitlines()]
    assert lines[-1]["result"] == "sent_verified" and lines[-1]["message_id"].startswith("<")
    assert len(smtp.messages) == 1 and len(imap.appends) == 1
    # Same key again is a duplicate: exit 3 and no second send.
    assert proton_mail.main(cli_args(state, *common, "--confirm", preview_hash)) == 3
    assert len(smtp.messages) == 1
    lines = [json.loads(line) for line in (state / "audit.jsonl").read_text().splitlines()]
    assert lines[-1]["result"] == "already_sent"


def test_cli_send_wrong_confirm_returns_2_and_duplicate_preview_returns_3(tmp_path: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    smtp, _ = wire(monkeypatch)
    body = tmp_path / "body.txt"
    body.write_text("Hi")
    state = tmp_path / "state"
    common = ["send", "--to", "jobs@example.com", "--subject", "App", "--body-file", str(body),
              "--idempotency-key", "k1"]
    assert proton_mail.main(cli_args(state, *common, "--dry-run")) == 0
    assert proton_mail.main(cli_args(state, *common, "--confirm", "0" * 64)) == 2
    assert smtp.calls == []
    # A repeated dry-run with the same key and content is idempotent.
    assert proton_mail.main(cli_args(state, *common, "--dry-run")) == 0
    # The same key with new content is a conflict: exit 2.
    changed = ["send", "--to", "jobs@example.com", "--subject", "Other", "--body-file", str(body),
               "--idempotency-key", "k1"]
    assert proton_mail.main(cli_args(state, *changed, "--dry-run")) == 2


def test_cli_send_exit_codes_for_unverified_and_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    body = tmp_path / "body.txt"
    body.write_text("Hi")
    state = tmp_path / "state"
    base = ["send", "--to", "jobs@example.com", "--subject", "App", "--body-file", str(body)]
    wire(monkeypatch, imap=FakeSentIMAP(append_fails=True))
    assert proton_mail.main(cli_args(state, *base, "--idempotency-key", "k1", "--dry-run")) == 0
    digest = mail_core.SendLedger(state).lookup("k1")["preview_hash"]
    assert proton_mail.main(cli_args(state, *base, "--idempotency-key", "k1", "--confirm", digest)) == 5
    wire(monkeypatch, smtp=FakeSMTP(data_raises=TimeoutError("gone")))
    other = ["send", "--to", "jobs@example.com", "--subject", "Another subject", "--body-file", str(body)]
    assert proton_mail.main(cli_args(state, *other, "--idempotency-key", "k2", "--dry-run")) == 0
    digest2 = mail_core.SendLedger(state).lookup("k2")["preview_hash"]
    assert proton_mail.main(cli_args(state, *other, "--idempotency-key", "k2", "--confirm", digest2)) == 6


def test_cli_send_refuses_missing_body_file_and_outside_attachments(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    state = tmp_path / "state"
    args = ["--json", "--state-dir", str(state), "send", "--to", "jobs@example.com", "--subject", "App",
            "--body-file", str(tmp_path / "missing.txt"), "--idempotency-key", "k1", "--dry-run"]
    assert proton_mail.main(args) == 2
    body = tmp_path / "body.txt"
    body.write_text("Hi")
    outside = tmp_path / "outside.txt"
    outside.write_text("x")
    args = ["--json", "--state-dir", str(state), "send", "--to", "jobs@example.com", "--subject", "App",
            "--body-file", str(body), "--attach", str(outside), "--idempotency-key", "k1", "--dry-run"]
    assert proton_mail.main(args) == 2


def test_cli_reply_and_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    smtp, imap = wire(monkeypatch)
    monkeypatch.setattr(mail_core, "read_message", lambda cfg_, uid, folder, max_chars=1: {
        "uid": "7", "from": "Recruiter <recruiter@example.com>", "to": "michael.banucu@proton.me",
        "cc": "", "subject": "Application", "reply_to": "", "references": "",
        "message_id": "<orig@mail>",
    })
    body = tmp_path / "reply.txt"
    body.write_text("Thank you.")
    state = tmp_path / "state"
    assert proton_mail.main(cli_args(state, "reply", "7", "--body-file", str(body),
                                     "--idempotency-key", "r1", "--dry-run")) == 0
    digest = mail_core.SendLedger(state).lookup("r1")["preview_hash"]
    assert proton_mail.main(cli_args(state, "reply", "7", "--body-file", str(body),
                                     "--idempotency-key", "r1", "--confirm", digest)) == 0
    sent = smtp.messages[0].decode()
    assert "To: recruiter@example.com" in sent and "Subject: Re: Application" in sent
    assert "In-Reply-To: <orig@mail>" in sent and "References: <orig@mail>" in sent
    assert proton_mail.main(cli_args(state, "verify", "r1", "--attempts", "1", "--delay", "0")) == 0
    assert proton_mail.main(cli_args(state, "verify", "missing", "--attempts", "1", "--delay", "0")) == 1
    assert mail_core.SendLedger(state).lookup("r1")["state"] == "sent_verified"


# --------------------------------------------------------------------------- MCP safe tools
def mcp_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    config = write_account(tmp_path / "config")
    state = tmp_path / "state"
    monkeypatch.setattr(server, "CONFIG", config)
    monkeypatch.setattr(mail_core, "STATE_DIR", state)
    monkeypatch.delenv("PROTON_MAIL_ACTOR", raising=False)
    return config, state


def test_mcp_old_unguarded_send_tools_are_gone() -> None:
    assert not hasattr(server, "send_email")
    assert not hasattr(server, "reply_to_message")
    assert callable(server.send_email_safe) and callable(server.reply_safe)
    assert callable(server.verify_sent)


def test_mcp_send_email_safe_dry_run_then_confirm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, state = mcp_config(tmp_path, monkeypatch)
    smtp, imap = wire(monkeypatch)
    preview = server.send_email_safe(to="jobs@example.com", subject="Application",
                                     body="Hello,\n\nplease find my application attached.\n",
                                     idempotency_key="mcp-1", dry_run=True,
                                     approval_ref="2560")
    assert preview["status"] == "previewed" and preview["dry_run"] is True
    assert smtp.calls == []
    with pytest.raises(mail_core.SendValidationError):
        server.send_email_safe(to="jobs@example.com", subject="Application", body="x",
                               idempotency_key="mcp-2", dry_run=False, confirm_hash="")
    receipt = server.send_email_safe(to="jobs@example.com", subject="Application",
                                     body="Hello,\n\nplease find my application attached.\n",
                                     idempotency_key="mcp-1", dry_run=False,
                                     confirm_hash=preview["preview_hash"])
    assert receipt["status"] == "sent_verified" and receipt["sent_uid"] == "1"
    assert len(smtp.messages) == 1 and len(imap.appends) == 1
    audit_lines = [json.loads(line) for line in (state / "audit.jsonl").read_text().splitlines()]
    assert {line["transport"] for line in audit_lines} == {"mcp"}
    assert audit_lines[-1]["result"] == "sent_verified"
    assert audit_lines[-1]["actor"] == "unknown" and audit_lines[-1]["actor_is_self_reported"] is True
    # Repeat with the same key returns already_sent and sends nothing new.
    again = server.send_email_safe(to="jobs@example.com", subject="Application",
                                   body="Hello,\n\nplease find my application attached.\n",
                                   idempotency_key="mcp-1", dry_run=False,
                                   confirm_hash=preview["preview_hash"])
    assert again["status"] == "already_sent" and len(smtp.messages) == 1


def test_mcp_reply_safe_and_verify_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, state = mcp_config(tmp_path, monkeypatch)
    smtp, imap = wire(monkeypatch)
    monkeypatch.setattr(mail_core, "read_message", lambda cfg_, uid, folder, max_chars=1: {
        "uid": "7", "from": "Recruiter <recruiter@example.com>", "to": "michael.banucu@proton.me",
        "cc": "", "subject": "Application", "reply_to": "", "references": "",
        "message_id": "<orig@mail>",
    })
    preview = server.reply_safe(uid="7", body="Thank you.", idempotency_key="mcp-r1", dry_run=True)
    assert preview["status"] == "previewed"
    receipt = server.reply_safe(uid="7", body="Thank you.", idempotency_key="mcp-r1",
                                dry_run=False, confirm_hash=preview["preview_hash"])
    assert receipt["status"] == "sent_verified"
    assert "Subject: Re: Application" in smtp.messages[0].decode()
    verified = server.verify_sent(key="mcp-r1")
    assert verified["status"] == "sent_verified" and verified["already_sent"] is True
    assert mail_core.SendLedger(state).lookup("mcp-r1")["state"] == "sent_verified"
