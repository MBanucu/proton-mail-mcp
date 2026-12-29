"""Tests for the stage 2 send safeguards: preview hash, idempotency ledger and Sent verification.

No live mailbox is touched; IMAP is faked by monkeypatching mail_core.imap_connect.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

import mail_core


def make_draft(**overrides) -> dict:
    draft = {
        "account": "personal",
        "from": "michael.banucu@proton.me",
        "to": ["jobs@example.com"],
        "cc": [],
        "bcc": [],
        "reply_to": None,
        "in_reply_to": None,
        "references": [],
        "subject": "Application: Senior Engineer",
        "body": "Hello,\n\nplease find my application attached.\n",
        "attachments": [
            {"name": "cv.pdf", "size": 3, "sha256": "a" * 64},
            {"name": "letter.md", "size": 2, "sha256": "b" * 64},
        ],
    }
    draft.update(overrides)
    return draft


def make_cfg(email: str = "michael.banucu@proton.me") -> dict:
    account = {
        "name": "personal",
        "email": email,
        "provider": "proton",
        "password": "secret-value",
    }
    return mail_core.account_config(account)


def stored_text(state: Path) -> str:
    chunks = []
    for path in sorted(state.rglob("*")):
        if path.is_file():
            chunks.append(path.read_text(errors="replace"))
    return "\n".join(chunks)


# --------------------------------------------------------------------------- preview hash

def test_preview_hash_is_v1_and_deterministic() -> None:
    assert mail_core.HASH_VERSION == "v1"
    first = mail_core.preview_hash(make_draft())
    second = mail_core.preview_hash(make_draft())
    assert first == second
    assert len(first) == 64 and all(ch in "0123456789abcdef" for ch in first)


@pytest.mark.parametrize("field,value", [
    ("account", "other"),
    ("from", "other@proton.me"),
    ("to", ["other@example.com"]),
    ("cc", ["boss@example.com"]),
    ("bcc", ["hidden@example.com"]),
    ("reply_to", "reply@example.com"),
    ("in_reply_to", "<abc@mail>"),
    ("references", ["<root@mail>", "<abc@mail>"]),
    ("subject", "Application: Senior Engineer "),
    ("body", "Hello,\n\nplease find my application attached.\n "),
    ("attachments", [{"name": "cv.pdf", "size": 4, "sha256": "a" * 64}]),
])
def test_preview_hash_covers_every_field(field: str, value) -> None:
    assert mail_core.preview_hash(make_draft(**{field: value})) != mail_core.preview_hash(make_draft())


def test_preview_hash_normalizes_recipients_and_body() -> None:
    base = mail_core.preview_hash(make_draft(to=["jobs@example.com"], cc=["hr@example.com"]))
    # Case and surrounding whitespace do not change the recipient.
    same = mail_core.preview_hash(make_draft(to=[" Jobs@Example.com "], cc=["HR@example.com"]))
    assert base == same
    # CRLF and LF bodies are the same body.
    lf = mail_core.preview_hash(make_draft(body="a\nb\n"))
    crlf = mail_core.preview_hash(make_draft(body="a\r\nb\r\n"))
    assert lf == crlf
    # To and Cc are different roles.
    swapped = mail_core.preview_hash(make_draft(to=["hr@example.com"], cc=["jobs@example.com"]))
    assert base != swapped


def test_preview_hash_keeps_attachment_order() -> None:
    ordered = make_draft()["attachments"]
    reversed_ = list(reversed(ordered))
    assert mail_core.preview_hash(make_draft(attachments=ordered)) != mail_core.preview_hash(
        make_draft(attachments=reversed_)
    )
    renamed = [dict(ordered[0], name="cv2.pdf"), ordered[1]]
    assert mail_core.preview_hash(make_draft(attachments=ordered)) != mail_core.preview_hash(
        make_draft(attachments=renamed)
    )


def test_preview_hash_does_not_depend_on_generated_headers() -> None:
    # Date and Message-ID are generated at send time and must not break the approval hash.
    draft = make_draft()
    draft["date"] = "Mon, 29 Dec 2026 10:00:00 +0000"
    draft["message_id"] = "<one@mail>"
    assert mail_core.preview_hash(draft) == mail_core.preview_hash(make_draft())


# --------------------------------------------------------------------------- idempotency ledger

def test_previewed_row_is_recorded(tmp_path: Path) -> None:
    state = tmp_path / "state"
    ledger = mail_core.SendLedger(state)
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    row = ledger.lookup("key-1")
    assert row is not None and row["state"] == "previewed"
    assert row["preview_hash"] == digest
    assert ledger.lookup("missing") is None


def test_send_requires_a_previewed_key_and_matching_hash(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("never-previewed", digest)
    ledger.record_preview("key-1", digest)
    with pytest.raises(mail_core.PreviewMismatch):
        ledger.begin_send("key-1", "f" * 64)
    # A failed attempt must not consume the previewed row.
    assert ledger.lookup("key-1")["state"] == "previewed"
    ledger.begin_send("key-1", digest)
    assert ledger.lookup("key-1")["state"] == "sending"


def test_state_moves_from_sending_to_sent_verified(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_sent("key-1", message_id="<msg-1@mail>", sent_uid="42")
    row = ledger.lookup("key-1")
    assert row["state"] == "sent_verified"
    assert row["message_id"] == "<msg-1@mail>" and row["sent_uid"] == "42"


def test_repeated_key_returns_old_receipt_and_blocks_resend(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_sent("key-1", message_id="<msg-1@mail>", sent_uid="42")
    with pytest.raises(mail_core.DuplicateSend) as info:
        ledger.begin_send("key-1", digest)
    # The old receipt is available to the caller.
    receipt = getattr(info.value, "receipt", None) or ledger.lookup("key-1")
    assert receipt["state"] == "sent_verified"
    assert receipt["message_id"] == "<msg-1@mail>" and receipt["sent_uid"] == "42"
    assert ledger.lookup("key-1")["state"] == "sent_verified"


def test_same_key_with_new_content_is_a_conflict(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    other = mail_core.preview_hash(make_draft(subject="Something else"))
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_sent("key-1", message_id="<msg-1@mail>", sent_uid="42")
    with pytest.raises((mail_core.DuplicateSend, mail_core.PreviewMismatch)):
        ledger.record_preview("key-1", other)
    with pytest.raises((mail_core.DuplicateSend, mail_core.PreviewMismatch)):
        ledger.begin_send("key-1", other)
    assert ledger.lookup("key-1")["state"] == "sent_verified"


def test_preview_key_binding_refuses_a_second_preview_for_the_same_key(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    with pytest.raises((mail_core.DuplicateSend, mail_core.PreviewMismatch)):
        ledger.record_preview("key-1", "e" * 64)


def test_failed_send_is_recorded_and_not_auto_retried(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_failed("key-1", "smtp_connect_failed")
    assert ledger.lookup("key-1")["state"] == "send_failed"
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("key-1", digest)
    # A new key is the only way to retry the same content.
    ledger.record_preview("key-2", digest)
    assert ledger.lookup("key-2")["state"] == "previewed"


def test_unknown_send_is_recorded_and_blocks_the_key(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_unknown("key-1", "timeout after data started")
    assert ledger.lookup("key-1")["state"] == "send_unknown"
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("key-1", digest)


def test_unverified_send_is_recorded_and_blocks_the_key(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_unverified("key-1", "sent copy not found")
    assert ledger.lookup("key-1")["state"] == "sent_unverified"
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("key-1", digest)


def test_stale_sending_row_becomes_send_unknown(tmp_path: Path) -> None:
    state = tmp_path / "state"
    digest = mail_core.preview_hash(make_draft())
    first = mail_core.SendLedger(state)
    first.record_preview("key-1", digest)
    first.begin_send("key-1", digest)
    assert first.lookup("key-1")["state"] == "sending"
    # Simulate a crash: a new process starts and finds the stale sending row.
    second = mail_core.SendLedger(state)
    second.recover_stale()
    row = second.lookup("key-1")
    assert row["state"] == "send_unknown"
    with pytest.raises(mail_core.SendBlocked):
        second.begin_send("key-1", digest)


def test_identical_content_under_a_new_key_is_refused(tmp_path: Path) -> None:
    ledger = mail_core.SendLedger(tmp_path / "state")
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_sent("key-1", message_id="<msg-1@mail>", sent_uid="42")
    ledger.record_preview("key-2", digest)
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("key-2", digest)
    assert ledger.lookup("key-2")["state"] == "previewed"


def test_ledger_is_owner_only_and_stores_no_body(tmp_path: Path) -> None:
    state = tmp_path / "state"
    ledger = mail_core.SendLedger(state)
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)
    ledger.mark_sent("key-1", message_id="<msg-1@mail>", sent_uid="42")
    text = stored_text(state)
    assert "please find my application attached" not in text
    assert "secret-value" not in text
    files = [path for path in state.rglob("*") if path.is_file()]
    assert files, "ledger must write state files"
    for path in files:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert ledger.lookup("key-1")["message_id"] == "<msg-1@mail>"


# --------------------------------------------------------------------------- Sent verification

class FakeSentIMAP:
    """Just enough of imaplib.IMAP4 for verify_sent: Sent folder, search by Message-ID, append."""

    def __init__(self, sent: list[bytes] | None = None, *, appear_after: int | None = None,
                 append_fails: bool = False, append_uid: bool = True) -> None:
        self.messages: dict[str, bytes] = {}
        self.next_uid = 1
        for raw in sent or []:
            self.messages[str(self.next_uid)] = raw
            self.next_uid += 1
        self.appear_after = appear_after
        self.searches = 0
        self.appends: list[dict] = []
        self.append_fails = append_fails
        self.append_uid = append_uid
        self.selected: str | None = None

    def _match_message_id(self, raw: bytes, wanted: str) -> bool:
        for line in raw.split(b"\r\n"):
            if line.lower().startswith(b"message-id:"):
                value = line.split(b":", 1)[1].strip().decode()
                return value.strip("<>") == wanted.strip("<>")
        return False

    def select(self, mailbox, readonly: bool = False):
        self.selected = mailbox
        return "OK", [str(len(self.messages)).encode()]

    def _search(self, *criteria) -> tuple[str, list[bytes]]:
        self.searches += 1
        parts = []
        for item in criteria:
            if item is None:
                continue
            if isinstance(item, (list, tuple)):
                parts.extend(str(x) for x in item)
            else:
                parts.append(str(item))
        text = " ".join(parts)
        if "HEADER" in text.upper() and "Message-ID" in text:
            after = text.split("Message-ID", 1)[1].strip().strip('"').strip("<>")
            if self.appear_after is not None and self.searches < self.appear_after:
                return "OK", [b""]
            uids = [uid for uid, raw in self.messages.items() if self._match_message_id(raw, after)]
            return "OK", [b" ".join(uid.encode() for uid in uids)]
        if "ALL" in text.upper():
            return "OK", [b" ".join(uid.encode() for uid in self.messages)]
        return "OK", [b""]

    def search(self, charset, *criteria):
        return self._search(*criteria)

    def uid(self, command, *args):
        if command.lower() == "search":
            return self._search(*args[1:] if args and args[0] is None else args)
        raise AssertionError(f"unexpected uid command in fake: {command}")

    def append(self, mailbox, flags, date_time, message):
        if self.append_fails:
            raise mail_core.MailError("append refused")
        raw = message if isinstance(message, bytes) else message.encode()
        uid = str(self.next_uid)
        self.next_uid += 1
        self.messages[uid] = raw
        self.appends.append({"mailbox": mailbox, "raw": raw})
        if not self.append_uid:
            return "OK", [b""]
        return "OK", [f"[APPENDUID 1 {uid}]".encode()]

    def close(self):
        return "OK", [b""]

    def logout(self):
        return "BYE", [b""]


def sent_message(message_id: str) -> bytes:
    return (
        "From: michael.banucu@proton.me\r\n"
        "To: jobs@example.com\r\n"
        "Subject: Application\r\n"
        f"Message-ID: {message_id}\r\n"
        "\r\n"
        "Hello\r\n"
    ).encode()


def mime_bytes(message_id: str) -> bytes:
    return sent_message(message_id)


def test_verify_sent_finds_a_saved_copy_without_append(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message_id = "<sent-1@mail>"
    fake = FakeSentIMAP([sent_message(message_id)])
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=mime_bytes(message_id),
                                   attempts=2, delay=0.0)
    assert result["status"] == "sent_verified"
    assert result["sent_uid"] == "1"
    assert result["appended"] is False
    assert fake.appends == []


def test_verify_sent_waits_for_a_delayed_bridge_save(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message_id = "<sent-2@mail>"
    # The Sent copy is saved by the bridge only after the first search.
    fake = FakeSentIMAP([sent_message(message_id)], appear_after=2)
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=mime_bytes(message_id),
                                   attempts=3, delay=0.0)
    assert result["status"] == "sent_verified"
    assert result["sent_uid"] == "1"
    assert result["appended"] is False
    assert fake.appends == []


def test_verify_sent_appends_the_exact_mime_once_when_copy_is_missing(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    message_id = "<sent-3@mail>"
    raw = mime_bytes(message_id)
    fake = FakeSentIMAP()
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=raw, attempts=2, delay=0.0)
    assert result["status"] == "sent_verified"
    assert result["appended"] is True
    assert result["sent_uid"] == "1"
    assert len(fake.appends) == 1
    assert fake.appends[0]["raw"] == raw
    assert "Sent" in str(fake.appends[0]["mailbox"])


def test_verify_sent_reports_unverified_when_append_fails(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    message_id = "<sent-4@mail>"
    fake = FakeSentIMAP(append_fails=True)
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=mime_bytes(message_id),
                                   attempts=2, delay=0.0)
    assert result["status"] == "sent_unverified"
    assert result["sent_uid"] is None
    assert result["appended"] is False


def test_verify_sent_updates_the_ledger_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    ledger = mail_core.SendLedger(state)
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)

    message_id = "<sent-5@mail>"
    fake = FakeSentIMAP([sent_message(message_id)])
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=mime_bytes(message_id),
                                   ledger=ledger, key="key-1", attempts=2, delay=0.0)
    assert result["status"] == "sent_verified"
    row = ledger.lookup("key-1")
    assert row["state"] == "sent_verified"
    assert row["sent_uid"] == result["sent_uid"]
    assert row["message_id"] == message_id


def test_verify_sent_marks_the_ledger_row_unverified_on_missing_copy(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    ledger = mail_core.SendLedger(state)
    digest = mail_core.preview_hash(make_draft())
    ledger.record_preview("key-1", digest)
    ledger.begin_send("key-1", digest)

    message_id = "<sent-6@mail>"
    fake = FakeSentIMAP(append_fails=True)
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=mime_bytes(message_id),
                                   ledger=ledger, key="key-1", attempts=2, delay=0.0)
    assert result["status"] == "sent_unverified"
    assert ledger.lookup("key-1")["state"] == "sent_unverified"
    with pytest.raises(mail_core.SendBlocked):
        ledger.begin_send("key-1", digest)


def test_verify_sent_reports_append_without_appenduid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message_id = "<sent-7@mail>"
    raw = mime_bytes(message_id)
    # The server accepts the append but does not return APPENDUID; the copy is found by re-search.
    fake = FakeSentIMAP(append_uid=False)
    monkeypatch.setattr(mail_core, "imap_connect", lambda cfg: fake)
    result = mail_core.verify_sent(make_cfg(), message_id=message_id, mime_bytes=raw, attempts=1, delay=0.0)
    assert result["status"] == "sent_verified"
    assert result["sent_uid"] == "1"
    assert result["appended"] is True
    assert len(fake.appends) == 1
