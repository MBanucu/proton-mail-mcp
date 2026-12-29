"""Tests for the stage 3 follow-ups: health_check, attachment download, draft
attachments and the unread search filter. No live mailbox is touched."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from email.message import EmailMessage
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


def write_account(dir_path: Path) -> Path:
    dir_path.mkdir(parents=True, exist_ok=True)
    path = dir_path / "accounts.json"
    path.write_text(json.dumps({"accounts": [ACCOUNT]}))
    os.chmod(dir_path, 0o700)
    os.chmod(path, 0o600)
    return path


def message_with_attachment(data: bytes = b"%PDF-1.4 fake", filename: str = "report.pdf") -> bytes:
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "michael.banucu@proton.me"
    msg["Subject"] = "Report"
    msg.set_content("See attached.")
    msg.add_attachment(data, maintype="application", subtype="pdf", filename=filename)
    return msg.as_bytes()


class FakeIMAP:
    def __init__(self, message: bytes | None = None) -> None:
        self.message = message
        self.calls: list[tuple] = []
        self.appended: list[tuple] = []
        self.logged_out = False

    def select(self, folder, readonly=True):
        self.calls.append(("select", folder, readonly))
        return "OK", [b"1"]

    def uid(self, command, *args):
        self.calls.append(("uid", command, *args))
        if command == "fetch":
            if self.message is None:
                return "OK", [None]
            return "OK", [(f"{args[0]} (FLAGS ())".encode(), self.message)]
        if command == "search":
            return "OK", [b""]
        return "OK", []

    def append(self, folder, flags, date, msg_bytes):
        self.appended.append((folder, flags, msg_bytes))
        return "OK", [b""]

    def close(self):
        pass

    def logout(self):
        self.logged_out = True


# --------------------------------------------------------------------------- search unread filter
def test_search_messages_unread_filter_adds_unseen(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = FakeIMAP()
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    assert mail_core.search_messages(make_cfg(), "invoice", unread_only=True) == []
    search = [call for call in conn.calls if call[:2] == ("uid", "search")][0]
    assert search[-1] == "UNSEEN"
    assert "SUBJECT" in search and '"invoice"' in search


def test_search_messages_without_filters_uses_all(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = FakeIMAP()
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    assert mail_core.search_messages(make_cfg()) == []
    search = [call for call in conn.calls if call[:2] == ("uid", "search")][0]
    assert search[-1] == "ALL"


def test_cli_search_unread_flag_passes_filter_and_audits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    seen: dict = {}

    def fake_search(cfg, query, **kwargs):
        seen.update(kwargs)
        return []

    monkeypatch.setattr(mail_core, "search_messages", fake_search)
    state = tmp_path / "state"
    assert proton_mail.main(["--json", "--state-dir", str(state), "search", "x", "--unread"]) == 0
    assert seen["unread_only"] is True
    record = json.loads((state / "audit.jsonl").read_text().strip())
    assert record["action"] == "search" and record["unread_only"] is True


def test_mcp_search_unread_filter(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setattr(server, "CONFIG", config)
    conn = FakeIMAP()
    monkeypatch.setattr(server, "_imap_connect", lambda acct: conn)
    monkeypatch.setattr(server, "_fetch_summaries", lambda c, uids: [])
    assert server.search_messages(query="x", unread_only=True) == []
    search = [call for call in conn.calls if call[:2] == ("uid", "search")][0]
    assert search[-1] == "UNSEEN"
    assert conn.logged_out is True


# --------------------------------------------------------------------------- health_check
def test_mcp_health_check_uses_core_health(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setattr(server, "CONFIG", config)
    captured: dict = {}

    def fake_health(account, **kwargs):
        captured["account"] = account
        return {"ok": True, "checks": [{"name": "config", "ok": True, "detail": "ok", "ms": 0.1}]}

    monkeypatch.setattr(mail_core, "health", fake_health)
    report = server.health_check()
    assert report["ok"] is True
    assert captured["account"]["email"] == "michael.banucu@proton.me"


# --------------------------------------------------------------------------- attachment download (core)
def test_save_attachment_by_name_writes_owner_only_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    data = b"%PDF-1.4 fake bytes"
    conn = FakeIMAP(message_with_attachment(data))
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    saved = mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), name="report.pdf",
                                      roots=[allowed])
    target = allowed / "report.pdf"
    assert saved["path"] == str(target) and saved["name"] == "report.pdf"
    assert saved["size"] == len(data) and saved["sha256"] == hashlib.sha256(data).hexdigest()
    assert target.read_bytes() == data
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert conn.logged_out is True


def test_save_attachment_by_index_and_save_as(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    conn = FakeIMAP(message_with_attachment())
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    saved = mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), index=0,
                                      save_as="copia.pdf", roots=[allowed])
    assert saved["name"] == "copia.pdf" and (allowed / "copia.pdf").is_file()


def test_save_attachment_refuses_outside_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    conn = FakeIMAP(message_with_attachment())
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    with pytest.raises(mail_core.SendValidationError, match="outside the allowed roots"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(outside), name="report.pdf",
                                  roots=[allowed])
    assert list(outside.iterdir()) == []


def test_save_attachment_refuses_overwrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "report.pdf").write_bytes(b"keep me")
    conn = FakeIMAP(message_with_attachment())
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    with pytest.raises(mail_core.SendValidationError, match="already exists"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), name="report.pdf",
                                  roots=[allowed])
    assert (allowed / "report.pdf").read_bytes() == b"keep me"


@pytest.mark.parametrize("save_as", ["../escape.pdf", "sub/dir.pdf", ".env", "api_token.txt"])
def test_save_attachment_refuses_bad_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           save_as: str) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    conn = FakeIMAP(message_with_attachment())
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    with pytest.raises(mail_core.SendValidationError):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), name="report.pdf",
                                  save_as=save_as, roots=[allowed])
    assert list(allowed.iterdir()) == []


def test_save_attachment_validation_and_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    conn = FakeIMAP(message_with_attachment())
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    with pytest.raises(mail_core.SendValidationError, match="exactly one"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), roots=[allowed])
    with pytest.raises(mail_core.SendValidationError, match="out of range"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), index=3, roots=[allowed])
    with pytest.raises(mail_core.MailError, match="not found"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), name="other.pdf",
                                  roots=[allowed])

    plain = EmailMessage()
    plain.set_content("no attachments")
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: FakeIMAP(plain.as_bytes()))
    with pytest.raises(mail_core.MailError, match="no attachments"):
        mail_core.save_attachment(make_cfg(), "5", dest_dir=str(allowed), index=0, roots=[allowed])


# --------------------------------------------------------------------------- MCP download_attachment
def test_mcp_download_attachment_uses_env_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    monkeypatch.setattr(server, "CONFIG", config)
    monkeypatch.setenv("PROTON_MAIL_ATTACHMENT_ROOTS", str(allowed))
    conn = FakeIMAP(message_with_attachment(b"hello"))
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: conn)
    saved = server.download_attachment(uid="5", dest_dir=str(allowed), name="report.pdf")
    assert saved["name"] == "report.pdf" and (allowed / "report.pdf").read_bytes() == b"hello"


# --------------------------------------------------------------------------- save_draft attachments
def test_mcp_save_draft_with_attachment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "cv.txt").write_text("CV text")
    monkeypatch.setattr(server, "CONFIG", config)
    monkeypatch.setenv("PROTON_MAIL_ATTACHMENT_ROOTS", str(allowed))
    conn = FakeIMAP()
    monkeypatch.setattr(server, "_imap_connect", lambda acct: conn)
    assert server.save_draft(to="jobs@example.com", subject="Draft", body="Hello",
                             attachments=[str(allowed / "cv.txt")]) == "Draft saved"
    assert len(conn.appended) == 1
    _folder, flags, msg_bytes = conn.appended[0]
    assert flags == "(\\Draft)"
    assert b'filename="cv.txt"' in msg_bytes
    assert b"Q1YgdGV4dA==" in msg_bytes


def test_mcp_save_draft_refuses_attachment_outside_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path / "config")
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "cv.txt").write_text("CV text")
    monkeypatch.setattr(server, "CONFIG", config)
    monkeypatch.setenv("PROTON_MAIL_ATTACHMENT_ROOTS", str(allowed))
    conn = FakeIMAP()
    monkeypatch.setattr(server, "_imap_connect", lambda acct: conn)
    with pytest.raises(mail_core.SendValidationError, match="outside the allowed roots"):
        server.save_draft(to="jobs@example.com", subject="Draft", body="Hello",
                          attachments=[str(outside / "cv.txt")])
    assert conn.appended == []


# --------------------------------------------------------------------------- CLI attachment command
def test_cli_attachment_command_emits_json_and_audits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    config = write_account(tmp_path / "config")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    seen: dict = {}

    def fake_save(cfg, uid, **kwargs):
        seen.update(uid=uid, **kwargs)
        return {"uid": uid, "folder": kwargs["folder"], "path": "/tmp/x/report.pdf",
                "name": "report.pdf", "size": 4, "sha256": "ab" * 32}

    monkeypatch.setattr(mail_core, "save_attachment", fake_save)
    state = tmp_path / "state"
    code = proton_mail.main(["--json", "--state-dir", str(state), "attachment", "5",
                             "--name", "report.pdf", "--dest", str(tmp_path)])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["name"] == "report.pdf"
    assert seen["uid"] == "5" and seen["name"] == "report.pdf" and seen["name"] is not None
    record = json.loads((state / "audit.jsonl").read_text().strip())
    assert record["action"] == "attachment" and record["uid"] == "5"
    assert record["name"] == "report.pdf" and record["size"] == 4
