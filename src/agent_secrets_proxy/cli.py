"""Command line: `asp serve`, `asp audit-verify`, `asp hash-password`, `asp new-agent-token`."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import logging
import secrets
import sys

from .config import load_config


def _serve(args: argparse.Namespace) -> int:
    from .app import serve

    logging.basicConfig(level=args.log_level.upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    asyncio.run(serve(load_config(args.config), log_level=args.log_level))
    return 0


def _audit_verify(args: argparse.Namespace) -> int:
    from .db import Database

    db = Database(load_config(args.config).database)
    ok, bad, n = db.verify_audit()
    if ok:
        print(f"audit log OK: {n} entries")
        return 0
    print(f"audit log BROKEN at entry {bad} (checked {n})", file=sys.stderr)
    return 1


def _hash_password(args: argparse.Namespace) -> int:
    from argon2 import PasswordHasher

    pw = sys.stdin.readline().rstrip("\n") if args.stdin else getpass.getpass("Password: ")
    if not args.stdin and pw != getpass.getpass("Again: "):
        print("passwords don't match", file=sys.stderr)
        return 1
    if len(pw) < 12:
        print("use at least 12 characters", file=sys.stderr)
        return 1
    print(PasswordHasher().hash(pw))
    return 0


def _new_agent_token(args: argparse.Namespace) -> int:
    token = "asp_" + secrets.token_urlsafe(32)
    print(f"token (give to the agent's MCP config): {token}")
    print(f"token_sha256 (put in ASP config):       {hashlib.sha256(token.encode()).hexdigest()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="asp", description="AgentSecretsProxy")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the service")
    s.add_argument("-c", "--config", required=True)
    s.add_argument("--log-level", default="info")
    s.set_defaults(func=_serve)

    a = sub.add_parser("audit-verify", help="check the audit log's hash chain")
    a.add_argument("-c", "--config", required=True)
    a.set_defaults(func=_audit_verify)

    h = sub.add_parser("hash-password", help="hash a dashboard password")
    h.add_argument("--stdin", action="store_true", help="read the password from stdin")
    h.set_defaults(func=_hash_password)

    t = sub.add_parser("new-agent-token", help="generate an agent token and its hash")
    t.set_defaults(func=_new_agent_token)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
