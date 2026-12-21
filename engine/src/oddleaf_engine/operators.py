"""Local operators and out-of-band recovery. Never store a password or session token."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .repository import resolve_default_db_path

Role = Literal["viewer", "responder", "admin"]
ROLES = ("viewer", "responder", "admin")
PASSWORD = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


@dataclass(frozen=True)
class Account:
    name: str
    role: Role
    revision: int = 0
    method: str = "password"


def username(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}", value):
        raise ValueError(
            "Use 1–64 letters, digits or . _ @ - starting with a letter or digit."
        )
    return value.lower()


def hash_password(value: str) -> str:
    if not 15 <= len(value) <= 256 or not value.strip():
        raise ValueError("Choose a passphrase with 15–256 characters.")
    return PASSWORD.hash(value)


@lru_cache(maxsize=1)
def dummy_hash() -> str:
    return PASSWORD.hash(os.urandom(32))


class Operators:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("""CREATE TABLE IF NOT EXISTS dashboard_accounts(
            name TEXT PRIMARY KEY, digest TEXT NOT NULL, role TEXT NOT NULL,
            revision INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1)""")

    def close(self):
        self.db.close()

    def empty(self) -> bool:
        return (
            self.db.execute("SELECT 1 FROM dashboard_accounts LIMIT 1").fetchone()
            is None
        )

    def bootstrap(self, name: str, digest: str) -> bool:
        # Atomic even when two browsers complete setup simultaneously.
        return (
            self.db.execute(
                """INSERT INTO dashboard_accounts(name,digest,role)
            SELECT ?,?,'admin' WHERE NOT EXISTS (SELECT 1 FROM dashboard_accounts)""",
                (username(name), digest),
            ).rowcount
            == 1
        )

    def lookup(self, name: str):
        return self.db.execute(
            "SELECT name,digest,role,revision FROM dashboard_accounts WHERE name=? AND enabled=1",
            (name.lower(),),
        ).fetchone()

    def current(self, account: Account) -> bool:
        if account.method == "oidc":
            return True
        row = self.lookup(account.name)
        return bool(row and row[3] == account.revision and row[2] == account.role)

    @staticmethod
    def verify(row, password: str) -> Account | None:
        try:
            PASSWORD.verify(row[1] if row else dummy_hash(), password)
        except (VerificationError, InvalidHashError):
            return None
        if row:
            return Account(row[0], row[2], row[3])
        return None

    def change(self, account: Account, digest: str) -> bool:
        return (
            self.db.execute(
                """UPDATE dashboard_accounts SET digest=?,revision=revision+1
            WHERE name=? AND revision=? AND enabled=1""",
                (digest, account.name, account.revision),
            ).rowcount
            == 1
        )


def main():
    parser = argparse.ArgumentParser(
        description="Manage local Oddleaf accounts on the engine host."
    )
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list")
    for action in ("create", "reset", "disable", "role"):
        p = commands.add_parser(action)
        p.add_argument("name", type=username)
        if action in ("create", "role"):
            p.add_argument("--role", choices=ROLES, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with closing(Operators(resolve_default_db_path())) as store:
        db = store.db
        if args.action == "list":
            for name, role, enabled in db.execute(
                "SELECT name,role,enabled FROM dashboard_accounts ORDER BY name"
            ):
                print(name, role, "enabled" if enabled else "disabled")
            return
        if args.action in ("create", "reset"):
            first = getpass.getpass("New passphrase: ")
            if first != getpass.getpass("Repeat passphrase: "):
                parser.error("Passphrases do not match.")
            try:
                digest = hash_password(first)
            except ValueError as exc:
                parser.error(str(exc))
        if args.action == "create":
            try:
                db.execute(
                    "INSERT INTO dashboard_accounts(name,digest,role) VALUES (?,?,?)",
                    (args.name, digest, args.role),
                )
            except sqlite3.IntegrityError:
                parser.error("That account already exists.")
        else:
            db.execute("BEGIN IMMEDIATE")
            removes_admin = args.action == "disable" or (
                args.action == "role" and args.role != "admin"
            )
            if (
                removes_admin
                and db.execute(
                    """SELECT 1 FROM dashboard_accounts WHERE name=? AND role='admin' AND enabled=1
                    AND NOT EXISTS (SELECT 1 FROM dashboard_accounts WHERE name!=? AND role='admin' AND enabled=1)""",
                    (args.name, args.name),
                ).fetchone()
            ):
                parser.error("Create another local admin first.")
            if args.action == "disable":
                res = db.execute(
                    "UPDATE dashboard_accounts SET enabled=0,revision=revision+1 WHERE name=?",
                    (args.name,),
                )
            elif args.action == "role":
                res = db.execute(
                    "UPDATE dashboard_accounts SET role=?,revision=revision+1 WHERE name=?",
                    (args.role, args.name),
                )
            else:
                res = db.execute(
                    "UPDATE dashboard_accounts SET digest=?,enabled=1,revision=revision+1 WHERE name=?",
                    (digest, args.name),
                )
            if not res.rowcount:
                parser.error("No such account.")
            db.commit()
        print(f"{args.action} completed for {args.name}.")


if __name__ == "__main__":
    main()
