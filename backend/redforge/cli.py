"""Operator CLI: `python -m redforge.cli create-user alice operator`, `verify-audit`, `tools`."""
from __future__ import annotations

import argparse
import getpass
import json

from .db import SessionLocal, init_db
from .governance.audit import verify_chain
from .models import Role, User
from .security.auth import hash_password
from .tools.registry import inventory


def main() -> None:
    p = argparse.ArgumentParser("redforge")
    sub = p.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user")
    cu.add_argument("username")
    cu.add_argument("role", choices=[r.value for r in Role])
    sub.add_parser("verify-audit")
    sub.add_parser("tools")
    sub.add_parser("init-db")
    a = p.parse_args()
    init_db()
    db = SessionLocal()
    try:
        if a.cmd == "create-user":
            pw = getpass.getpass("password (min 12 chars): ")
            db.add(User(username=a.username, password_hash=hash_password(pw), role=Role(a.role)))
            db.commit()
            print(f"created {a.username} ({a.role})")
        elif a.cmd == "verify-audit":
            print(json.dumps(verify_chain(db), indent=2))
        elif a.cmd == "tools":
            for t in inventory():
                print(f"{t['name']:16} {t['action_class']:18} {'OK ' if t['available'] else 'N/A'} {t['availability_reason']}")
        elif a.cmd == "init-db":
            print("database initialised")
    finally:
        db.close()


if __name__ == "__main__":
    main()
