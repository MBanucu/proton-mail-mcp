#!/usr/bin/env python3
"""proton-mail: read-only Proton Mail CLI over the local hydroxide bridge.

Stage 1 of issue #1. Commands in this build never send, move, delete or mark
mail; they read folders, list and search messages, read one message, and run
health checks. Every command appends a metadata-only audit record.

Exit codes: 0 success, 1 error, 2 validation, 4 unhealthy.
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
                                             sender=args.sender, since=args.since)
    except Exception as exc:
        return _fail(args, "search", started, exc)
    _emit(args, {"ok": True, "folder": args.folder, "messages": messages},
          _format_messages(messages))
    _record(args, "search", "ok", started, account=cfg["address"], folder=args.folder,
            count=len(messages), query_hash=mail_core.query_fingerprint(args.query or ""),
            sender=bool(args.sender), since=args.since)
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
    searching.set_defaults(func=cmd_search)

    reading = sub.add_parser("read", help="read one message by UID")
    reading.add_argument("uid")
    reading.add_argument("--folder", default="INBOX")
    reading.add_argument("--max-chars", dest="max_chars", type=int, default=20000)
    reading.set_defaults(func=cmd_read)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
