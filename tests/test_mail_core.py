"""Tests for the read-only mail core. No live mailbox is touched."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

import mail_core
import proton_mail


def write_account(dir_path: Path, **overrides) -> Path:
    account = {
        "name": "personal",
        "email": "michael.banucu@proton.me",
        "provider": "proton",
        "password": "secret-value",
        "imap_ssl": False,
        "imap_starttls": False,
        "smtp_ssl": False,
        "smtp_starttls": False,
    }
    account.update(overrides)
    path = dir_path / "accounts.json"
    path.write_text(json.dumps({"accounts": [account]}))
    os.chmod(dir_path, 0o700)
    os.chmod(path, 0o600)
    return path


def test_config_with_world_readable_file_is_refused(tmp_path: Path) -> None:
    path = write_account(tmp_path)
    os.chmod(path, 0o644)
    with pytest.raises(mail_core.ConfigError, match="owner-only"):
        mail_core.load_accounts(path)


def test_config_with_group_readable_dir_is_refused(tmp_path: Path) -> None:
    path = write_account(tmp_path)
    os.chmod(tmp_path, 0o750)
    with pytest.raises(mail_core.ConfigError, match="owner-only"):
        mail_core.load_accounts(path)


def test_account_config_uses_loopback_preset(tmp_path: Path) -> None:
    path = write_account(tmp_path)
    cfg = mail_core.account_config(mail_core.select_account(None, path))
    assert (cfg["imap_host"], cfg["imap_port"], cfg["smtp_host"], cfg["smtp_port"]) == ("127.0.0.1", 1143, "127.0.0.1", 1025)
    assert cfg["sent"] == "Sent"


@pytest.mark.parametrize("override", [
    {"imap_host": "mail.example.com"},
    {"smtp_port": 25},
    {"imap_ssl": True},
    {"smtp_ssl": True},
    {"imap_starttls": True},
    {"smtp_starttls": True},
])
def test_loopback_account_cannot_be_repointed(tmp_path: Path, override: dict) -> None:
    path = write_account(tmp_path, **override)
    with pytest.raises(mail_core.ConfigError):
        mail_core.account_config(mail_core.select_account(None, path))


def test_config_path_is_resolved_at_call_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_account(tmp_path, email="late@example.org")
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(path))
    account = mail_core.select_account(None)
    assert account["email"] == "late@example.org"
    assert mail_core.account_config(account)["address"] == "late@example.org"


def test_actor_defaults_to_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_account(tmp_path)
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(path))
    monkeypatch.delenv("PROTON_MAIL_ACTOR", raising=False)
    monkeypatch.setattr(mail_core, "list_folders", lambda cfg: [])
    state = tmp_path / "state"
    assert proton_mail.main(["--json", "--state-dir", str(state), "folders"]) == 0
    assert json.loads((state / "audit.jsonl").read_text().strip())["actor"] == "unknown"


def test_fail_record_holds_only_the_error_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_account(tmp_path)
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(path))

    def boom(cfg):
        raise mail_core.MailError("subject: Confidential Offer")

    monkeypatch.setattr(mail_core, "list_folders", boom)
    state = tmp_path / "state"
    assert proton_mail.main(["--json", "--state-dir", str(state), "folders"]) == 1
    text = (state / "audit.jsonl").read_text()
    record = json.loads(text.strip())
    assert record["error_code"] == "mail_error"
    assert "Confidential" not in text


def test_audit_refuses_body_and_subject(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        mail_core.audit("read", state_dir=tmp_path / "state", body="text")
    with pytest.raises(ValueError):
        mail_core.audit("read", state_dir=tmp_path / "state", subject="hello")


def test_audit_is_metadata_only_and_owner_only(tmp_path: Path) -> None:
    state = tmp_path / "state"
    record = mail_core.audit("search", actor="freebuff-26", state_dir=state,
                             query_hash="abc123", count=3, folder="INBOX")
    assert record["actor_is_self_reported"] is True
    audit_file = state / "audit.jsonl"
    line = json.loads(audit_file.read_text().strip())
    assert line["count"] == 3 and line["query_hash"] == "abc123"
    assert stat.S_IMODE(audit_file.stat().st_mode) == 0o600
    assert "secret-value" not in audit_file.read_text()


def test_state_lock_is_exclusive(tmp_path: Path) -> None:
    state = tmp_path / "state"
    with mail_core.state_lock(state):
        with pytest.raises(mail_core.LockBusy):
            with mail_core.state_lock(state, timeout=0.2):
                pass


def test_health_is_ok_with_fake_bridge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    account = {"name": "personal", "email": "michael.banucu@proton.me", "password": "secret-value"}
    monkeypatch.setattr(mail_core, "list_folders", lambda cfg: [{"folder": "INBOX", "messages": 2, "unread": 1},
                                                               {"folder": "Sent", "messages": 4, "unread": 0}])
    monkeypatch.setattr(mail_core, "_tcp_check", lambda host, port, timeout=5.0: f"connected to {host}:{port}")
    monkeypatch.setattr(mail_core, "_bridge_process_check", lambda: "running: fake")

    class FakeSmtp:
        def noop(self):
            return 250, b"ok"

        def quit(self):
            return 221, b"bye"

    monkeypatch.setattr(mail_core, "smtp_connect", lambda cfg: FakeSmtp())
    report = mail_core.health(account, state_dir=tmp_path / "state")
    assert report["ok"] is True
    assert [check["name"] for check in report["checks"]] == [
        "config", "state", "bridge_process", "tcp_imap", "tcp_smtp", "imap_login", "sent_folder", "smtp_login"]
    assert "secret-value" not in json.dumps(report)


def test_health_fails_when_sent_folder_is_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    account = {"name": "personal", "email": "michael.banucu@proton.me", "password": "secret-value"}
    monkeypatch.setattr(mail_core, "list_folders", lambda cfg: [{"folder": "INBOX", "messages": 1, "unread": 0}])
    monkeypatch.setattr(mail_core, "_tcp_check", lambda host, port, timeout=5.0: "connected")
    monkeypatch.setattr(mail_core, "_bridge_process_check", lambda: "running")
    monkeypatch.setattr(mail_core, "smtp_connect", lambda cfg: (_ for _ in ()).throw(mail_core.AuthRequired("nope")))
    report = mail_core.health(account, state_dir=tmp_path / "state")
    assert report["ok"] is False
    failed = {check["name"] for check in report["checks"] if not check["ok"]}
    assert failed == {"sent_folder", "smtp_login"}


def test_cli_health_exit_code_is_4_when_unhealthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path)
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    monkeypatch.setattr(mail_core, "mail_unused", None, raising=False)
    monkeypatch.setattr(mail_core, "health", lambda account, state_dir=None: {
        "ok": False, "checks": [{"name": "config", "ok": False, "detail": "ConfigError: no", "ms": 1.0}]})
    code = proton_mail.main(["--json", "--state-dir", str(tmp_path / "state"), "health"])
    assert code == 4
    assert json.loads((tmp_path / "state" / "audit.jsonl").read_text().strip())["action"] == "health"


def test_cli_search_writes_only_query_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = write_account(tmp_path)
    monkeypatch.setenv("PROTON_MCP_CONFIG", str(config))
    monkeypatch.setattr(mail_core, "search_messages", lambda cfg, query, **kwargs: [
        {"uid": "7", "from": "a@b.c", "to": "michael.banucu@proton.me", "subject": "Angebot",
         "date": "2026-12-01T10:00:00+00:00", "unread": False, "has_attachments": False}])
    state = tmp_path / "state"
    assert proton_mail.main(["--json", "--state-dir", str(state), "search", "Secret Query"]) == 0
    text = (state / "audit.jsonl").read_text()
    assert "Secret Query" not in text and "Angebot" not in text
    assert json.loads(text.strip())["query_hash"] == mail_core.query_fingerprint("Secret Query")
