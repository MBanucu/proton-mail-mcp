#!/usr/bin/env python3
"""proton-mail: Proton Mail CLI over the local hydroxide bridge.

Read commands never change mail: they read folders, list and search messages,
read one message, run health checks and save an attachment from a message.
Stage 2 adds guarded `send`, `reply` and `verify`: every send needs a dry-run
preview hash, an idempotency key and a matching `--confirm HASH`; `verify`
rechecks the Sent copy. Every command appends a metadata-only audit record.

Exit codes: 0 success, 1 error, 2 validation, 3 already sent/duplicate,
4 unhealthy, 5 sent but Sent copy not verified, 6 send outcome unknown.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import mail_core


def _actor(args: argparse.Namespace) -> str:
    return args.actor or os.environ.get("PROTON_MAIL_ACTOR") or "unknown"


def _emit(args: argparse.Namespace, payload, text: str) -> None:
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(text)


def _record(args: argparse.Namespace, action: str, result: str, started: float, **fields) -> None:
    try:
        mail_core.audit(
            action,
            actor=_actor(args),
            transport="cli",
            result=result,
            state_dir=args.state_dir,
            duration_ms=round((time.monotonic() - started) * 1000, 1),
            **fields,
        )
    except Exception as exc:  # audit failure must not hide the command result
        print(f"warning: audit write failed: {type(exc).__name__}", file=sys.stderr)


def _fail(args, action: str, started: float, exc: Exception) -> int:
    code = getattr(exc, "code", "error")
    message = str(exc)
    # Only the error code goes into the audit log: an exception message can carry
    # a subject, a search string or other private content.
    _record(args, action, "fail", started, error_code=code)
    if args.json:
        print(json.dumps({"ok": False, "error_code": code, "error": message}, indent=2, sort_keys=True))
    else:
        print(f"error ({code}): {message}", file=sys.stderr)
    if isinstance(exc, mail_core.SendOutcomeUnknown):
        return 6
    if isinstance(exc, (mail_core.PreviewMismatch, mail_core.SendBlocked)):
        return 2
    if code == "config_invalid" or isinstance(exc, (ValueError, FileNotFoundError)):
        return 2
    if code in {"auth_required", "lock_busy"}:
        return 4
    return 1


def _account(args) -> dict:
    return mail_core.account_config(mail_core.select_account(args.account))


def cmd_health(args) -> int:
    started = time.monotonic()
    try:
        account = mail_core.select_account(args.account)
        report = mail_core.health(account, state_dir=args.state_dir)
    except Exception as exc:
        return _fail(args, "health", started, exc)
    for check in report["checks"]:
        if not args.json:
            print(f"{'ok  ' if check['ok'] else 'FAIL'} {check['name']:<14} {check['ms']:>7.1f} ms  {check['detail']}")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("healthy" if report["ok"] else "unhealthy")
    _record(args, "health", "ok" if report["ok"] else "unhealthy", started,
            failed=[c["name"] for c in report["checks"] if not c["ok"]])
    return 0 if report["ok"] else 4


def cmd_folders(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        folders = mail_core.list_folders(cfg)
    except Exception as exc:
        return _fail(args, "folders", started, exc)
    text = "\n".join(f"{f['folder']:<28} {f['messages']:>5} messages, {f['unread']:>4} unread" for f in folders)
    _emit(args, {"ok": True, "folders": folders}, text)
    _record(args, "folders", "ok", started, account=cfg["address"], count=len(folders))
    return 0


def cmd_list(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        messages = mail_core.list_messages(cfg, args.folder, args.limit, args.unread)
    except Exception as exc:
        return _fail(args, "list", started, exc)
    _emit(args, {"ok": True, "folder": args.folder, "messages": messages},
          _format_messages(messages))
    _record(args, "list", "ok", started, account=cfg["address"], folder=args.folder,
            count=len(messages), unread_only=args.unread)
    return 0


def cmd_search(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        messages = mail_core.search_messages(cfg, args.query, folder=args.folder, limit=args.limit,
                                             sender=args.sender, since=args.since,
                                             unread_only=args.unread)
    except Exception as exc:
        return _fail(args, "search", started, exc)
    _emit(args, {"ok": True, "folder": args.folder, "messages": messages},
          _format_messages(messages))
    _record(args, "search", "ok", started, account=cfg["address"], folder=args.folder,
            count=len(messages), query_hash=mail_core.query_fingerprint(args.query or ""),
            sender=bool(args.sender), since=args.since, unread_only=args.unread)
    return 0


def cmd_read(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        message = mail_core.read_message(cfg, args.uid, args.folder, args.max_chars)
    except Exception as exc:
        return _fail(args, "read", started, exc)
    if args.json:
        print(json.dumps({"ok": True, **message}, indent=2, sort_keys=True))
    else:
        print(f"From: {message['from']}\nTo: {message['to']}\nDate: {message['date']}\n"
              f"Subject: {message['subject']}\nUID: {message['uid']}  folder: {args.folder}\n"
              f"Message-ID: {message['message_id']}\n")
        print(message["body"])
        if message["attachments"]:
            print("\nAttachments: " + ", ".join(message["attachments"]))
    _record(args, "read", "ok", started, account=cfg["address"], folder=args.folder,
            uid=args.uid, attachments=len(message["attachments"]))
    return 0


def cmd_attachment(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        saved = mail_core.save_attachment(cfg, args.uid, dest_dir=args.dest, folder=args.folder,
                                          name=args.name, index=args.index, save_as=args.save_as)
    except Exception as exc:
        return _fail(args, "attachment", started, exc)
    text = (f"saved: {saved['path']}\nname: {saved['name']}\n"
            f"size: {saved['size']} bytes\nsha256: {saved['sha256']}")
    _emit(args, {"ok": True, **saved}, text)
    _record(args, "attachment", "ok", started, account=cfg["address"], folder=args.folder,
            uid=args.uid, name=saved["name"], size=saved["size"], sha256=saved["sha256"])
    return 0


def _read_body(path_str: str) -> str:
    try:
        return Path(path_str).read_text(encoding="utf-8")
    except OSError as exc:
        raise mail_core.SendValidationError(f"cannot read body file: {type(exc).__name__}") from exc


def _draft_audit_fields(draft: dict, key: str) -> dict:
    return {
        "account": draft.get("from"),
        "idempotency_key": key,
        "preview_hash": mail_core.preview_hash(draft),
        "hash_version": mail_core.HASH_VERSION,
        "to": list(draft.get("to") or []),
        "cc": list(draft.get("cc") or []),
        "bcc_count": len(draft.get("bcc") or []),
        "subject_hash": mail_core.subject_fingerprint(draft.get("subject") or ""),
        "attachments": [dict(item) for item in draft.get("attachments") or []],
    }


def _format_receipt(receipt: dict, note: str = "") -> str:
    lines = [f"status: {receipt.get('status')}"]
    if note:
        lines.append(note)
    lines.append(f"preview_hash: {receipt.get('preview_hash')}")
    lines.append(f"idempotency_key: {receipt.get('idempotency_key')}")
    lines.append(f"To: {', '.join(receipt.get('to') or [])}")
    if receipt.get("cc"):
        lines.append(f"Cc: {', '.join(receipt['cc'])}")
    lines.append(f"Subject: {receipt.get('subject', '')}")
    for item in receipt.get("attachments") or []:
        lines.append(f"Attachment: {item['name']} ({item['size']} bytes, sha256 {item['sha256'][:16]})")
    for field in ("message_id", "sent_uid", "approval_ref"):
        if receipt.get(field):
            lines.append(f"{field}: {receipt[field]}")
    if receipt.get("error"):
        lines.append(f"error: {receipt['error']}")
    if receipt.get("status") == "previewed":
        lines.append(f"confirm with --confirm {receipt['preview_hash']}")
    return "\n".join(lines)


def _emit_duplicate(args, action: str, started: float, old: dict | None, base: dict) -> int:
    receipt = {
        "status": "already_sent",
        "already_sent": True,
        "idempotency_key": base.get("idempotency_key"),
        "preview_hash": (old or {}).get("preview_hash"),
        "message_id": (old or {}).get("message_id"),
        "sent_uid": (old or {}).get("sent_uid"),
        "state": (old or {}).get("state"),
    }
    _emit(args, {"ok": False, **receipt}, _format_receipt(receipt))
    _record(args, action, "already_sent", started, **base)
    return 3


def _run_send(args, action: str, cfg: dict, draft: dict, loaded: list[dict], started: float) -> int:
    key = args.idempotency_key
    base = _draft_audit_fields(draft, key)
    if getattr(args, "approval_ref", None):
        base["approval_ref"] = str(args.approval_ref)
    if args.dry_run:
        try:
            receipt = mail_core.preview_send(cfg, draft, loaded, idempotency_key=key,
                                             approval_ref=args.approval_ref, state_dir=args.state_dir)
        except mail_core.DuplicateSend as exc:
            return _emit_duplicate(args, action, started, exc.receipt, base)
        except Exception as exc:
            return _fail(args, action, started, exc)
        _emit(args, {"ok": True, **receipt}, _format_receipt(receipt, "dry-run: nothing was sent"))
        _record(args, action, "previewed", started, **base)
        return 0
    try:
        receipt = mail_core.confirm_send(cfg, draft, loaded, idempotency_key=key,
                                         confirm_hash=args.confirm, approval_ref=args.approval_ref,
                                         state_dir=args.state_dir)
    except Exception as exc:
        return _fail(args, action, started, exc)
    status = receipt.get("status", "error")
    fields = {**base, "message_id": receipt.get("message_id"), "sent_uid": receipt.get("sent_uid"),
              "appended": receipt.get("appended", False)}
    if receipt.get("error"):
        fields["error"] = str(receipt["error"])[:160]
    _emit(args, {"ok": status == "sent_verified", **receipt}, _format_receipt(receipt))
    _record(args, action, status, started, **fields)
    if status == "sent_verified":
        return 0
    if status == "already_sent":
        return 3
    if status == "sent_unverified":
        return 5
    return 1


def cmd_send(args) -> int:
    started = time.monotonic()
    try:
        body = _read_body(args.body_file)
        cfg = _account(args)
        draft, loaded = mail_core.compose_draft(
            cfg, to=args.to, cc=args.cc, bcc=args.bcc, subject=args.subject, body=body,
            attachments=args.attach, reply_to=args.reply_to, in_reply_to=args.in_reply_to,
            references=args.references)
    except Exception as exc:
        return _fail(args, "send", started, exc)
    return _run_send(args, "send", cfg, draft, loaded, started)


def cmd_reply(args) -> int:
    started = time.monotonic()
    try:
        body = _read_body(args.body_file)
        cfg = _account(args)
        draft, loaded = mail_core.compose_reply(cfg, args.uid, body=body, folder=args.folder,
                                                reply_all=args.reply_all, attachments=args.attach)
    except Exception as exc:
        return _fail(args, "reply", started, exc)
    return _run_send(args, "reply", cfg, draft, loaded, started)


def cmd_verify(args) -> int:
    started = time.monotonic()
    try:
        cfg = _account(args)
        receipt = mail_core.verify_sent_by_key(cfg, args.key, state_dir=args.state_dir,
                                               attempts=args.attempts, delay=args.delay)
    except Exception as exc:
        return _fail(args, "verify", started, exc)
    status = receipt.get("status", "error")
    lines = [f"status: {status}", f"key: {args.key}"]
    for field in ("message_id", "sent_uid", "sent_copy_found", "error"):
        if field in receipt and receipt[field] not in (None, ""):
            lines.append(f"{field}: {receipt[field]}")
    _emit(args, {"ok": status == "sent_verified", **receipt}, "\n".join(lines))
    _record(args, "verify", status, started, idempotency_key=args.key, account=cfg["address"],
            message_id=receipt.get("message_id"), sent_uid=receipt.get("sent_uid"),
            error=receipt.get("error"))
    return 0 if status == "sent_verified" else 5


def _format_messages(messages: list[dict]) -> str:
    if not messages:
        return "no messages"
    rows = []
    for message in messages:
        mark = " " if not message["unread"] else "*"
        attachments = " +att" if message["has_attachments"] else ""
        rows.append(f"{mark}{message['uid']:>6}  {message['date'][:16]:<17} {message['from'][:28]:<28} {message['subject'][:56]}{attachments}")
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proton-mail", description="Read-only Proton Mail CLI over the hydroxide bridge.")
    parser.add_argument("--account", help="account name or address (default: first account)")
    parser.add_argument("--actor", help="actor label for the audit log (self-reported)")
    parser.add_argument("--state-dir", type=Path, help="override the state directory (tests)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health", help="run read-only readiness checks").set_defaults(func=cmd_health)
    sub.add_parser("folders", help="list folders with counts").set_defaults(func=cmd_folders)

    listing = sub.add_parser("list", help="list the newest messages in a folder")
    listing.add_argument("--folder", default="INBOX")
    listing.add_argument("--limit", type=int, default=20)
    listing.add_argument("--unread", action="store_true")
    listing.set_defaults(func=cmd_list)

    searching = sub.add_parser("search", help="search subject and body text")
    searching.add_argument("query", nargs="?", default="")
    searching.add_argument("--folder", default="INBOX")
    searching.add_argument("--limit", type=int, default=20)
    searching.add_argument("--from", dest="sender", help="sender address substring")
    searching.add_argument("--since", help="YYYY-MM-DD")
    searching.add_argument("--unread", action="store_true")
    searching.set_defaults(func=cmd_search)

    reading = sub.add_parser("read", help="read one message by UID")
    reading.add_argument("uid")
    reading.add_argument("--folder", default="INBOX")
    reading.add_argument("--max-chars", dest="max_chars", type=int, default=20000)
    reading.set_defaults(func=cmd_read)

    saving = sub.add_parser("attachment", help="save one message attachment to an allowed directory")
    saving.add_argument("uid")
    saving.add_argument("--folder", default="INBOX")
    selection = saving.add_mutually_exclusive_group(required=True)
    selection.add_argument("--name", help="attachment file name as listed by read")
    selection.add_argument("--index", type=int, help="0-based attachment index")
    saving.add_argument("--dest", required=True, help="existing directory inside the allowed roots")
    saving.add_argument("--save-as", dest="save_as", help="file name to use instead of the attachment name")
    saving.set_defaults(func=cmd_attachment)

    sending = sub.add_parser("send", help="preview or send a new message")
    sending.add_argument("--to", action="append", required=True, help="recipient address; repeatable")
    sending.add_argument("--cc", action="append", default=[])
    sending.add_argument("--bcc", action="append", default=[])
    sending.add_argument("--subject", required=True)
    sending.add_argument("--body-file", dest="body_file", required=True)
    sending.add_argument("--attach", action="append", default=[])
    sending.add_argument("--reply-to")
    sending.add_argument("--in-reply-to")
    sending.add_argument("--references")
    _add_send_guard_args(sending)
    sending.set_defaults(func=cmd_send)

    replying = sub.add_parser("reply", help="preview or send a reply by UID")
    replying.add_argument("uid")
    replying.add_argument("--folder", default="INBOX")
    replying.add_argument("--body-file", dest="body_file", required=True)
    replying.add_argument("--reply-all", dest="reply_all", action="store_true")
    replying.add_argument("--attach", action="append", default=[])
    _add_send_guard_args(replying)
    replying.set_defaults(func=cmd_reply)

    verifying = sub.add_parser("verify", help="recheck Sent for an idempotency key")
    verifying.add_argument("key")
    verifying.add_argument("--attempts", type=int, default=10)
    verifying.add_argument("--delay", type=float, default=1.0)
    verifying.set_defaults(func=cmd_verify)
    return parser


def _add_send_guard_args(parser: argparse.ArgumentParser) -> None:
    guard = parser.add_mutually_exclusive_group(required=True)
    guard.add_argument("--dry-run", dest="dry_run", action="store_true",
                       help="build the preview hash and store a previewed row; send nothing")
    guard.add_argument("--confirm", metavar="HASH", help="send once; HASH must match the dry-run preview hash")
    parser.add_argument("--idempotency-key", dest="idempotency_key", required=True)
    parser.add_argument("--approval-ref", dest="approval_ref", help="chat approval message number (optional)")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
