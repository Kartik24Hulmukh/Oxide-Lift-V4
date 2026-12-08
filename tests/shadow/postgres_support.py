from __future__ import annotations

import os
import re
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

from oxidelift.shadow.replay import ReplayCase

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "examples" / "postgres"
_IDENTIFIER = re.compile(r"oxidelift_test_[0-9a-f]{24}(?:_role)?\Z")
_ACCOUNT_ID = re.compile(r"acct-[0-9]{3}\Z")
_PREFIX = "oxidelift_test_"


@dataclass(frozen=True)
class DisposableDatabase:
    schema: str
    role: str


class PostgresFixture:
    """Trusted test coordinator; database credentials never enter replay workers."""

    def __init__(self) -> None:
        database_url = os.environ.get("OXIDELIFT_TEST_DATABASE_URL", "")
        parsed = urlsplit(database_url)
        if (
            parsed.scheme != "postgresql"
            or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parsed.username is None
            or parsed.path.count("/") != 1
            or not parsed.path[1:]
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                "OXIDELIFT_TEST_DATABASE_URL must identify a local PostgreSQL service"
            )
        self._connection_environment = {
            "LANG": "C",
            "PATH": os.environ.get("PATH", ""),
            "PGAPPNAME": "oxidelift-stateful-replay-test",
            "PGCONNECT_TIMEOUT": "5",
            "PGDATABASE": unquote(parsed.path[1:]),
            "PGHOST": parsed.hostname,
            "PGPORT": str(parsed.port or 5432),
            "PGUSER": unquote(parsed.username),
            "PGSSLMODE": "disable",
        }
        if parsed.password is not None:
            self._connection_environment["PGPASSWORD"] = unquote(parsed.password)
        psql = shutil.which("psql")
        if psql is None:
            raise RuntimeError("psql is required for the PostgreSQL replay test")
        self._psql_binary = psql

    def _psql(self, sql: str) -> str:
        command = [
            self._psql_binary,
            "--no-psqlrc",
            "--quiet",
            "--tuples-only",
            "--no-align",
            "--set",
            "ON_ERROR_STOP=1",
        ]
        command.extend(["--command", sql])
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                check=False,
                encoding="utf-8",
                env=self._connection_environment,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("PostgreSQL fixture operation failed") from exc
        if result.returncode != 0:
            raise RuntimeError("PostgreSQL fixture operation failed")
        return result.stdout.strip()

    @staticmethod
    def _validate_identifier(identifier: str) -> str:
        if _IDENTIFIER.fullmatch(identifier) is None:
            raise ValueError("invalid disposable PostgreSQL identifier")
        return f'"{identifier}"'

    def assert_no_disposable_resources(self) -> None:
        counts = self._psql(
            "SELECT "
            "(SELECT count(*) FROM pg_namespace "
            "WHERE left(nspname, 15) = 'oxidelift_test_'), "
            "(SELECT count(*) FROM pg_roles "
            "WHERE left(rolname, 15) = 'oxidelift_test_'), "
            "(SELECT count(*) FROM pg_database "
            "WHERE left(datname, 15) = 'oxidelift_test_');"
        )
        if counts != "0|0|0":
            raise AssertionError("disposable PostgreSQL resources remain")

    @contextmanager
    def disposable(
        self, *, fail_after_schema: bool = False
    ) -> Iterator[DisposableDatabase]:
        token = uuid.uuid4().hex[:24]
        schema = f"{_PREFIX}{token}"
        role = f"{schema}_role"
        quoted_schema = self._validate_identifier(schema)
        quoted_role = self._validate_identifier(role)
        body_error: BaseException | None = None

        try:
            self._psql(
                f"CREATE ROLE {quoted_role} NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION;"
            )
            self._psql(f"CREATE SCHEMA {quoted_schema};")
            if fail_after_schema:
                raise RuntimeError("injected PostgreSQL fixture setup failure")
            schema_sql = (FIXTURES / "schema.sql").read_text(encoding="utf-8")
            seed_sql = (FIXTURES / "seed.sql").read_text(encoding="utf-8")
            self._psql(
                f"SET search_path TO {quoted_schema}; {schema_sql}"
            )
            self._psql(
                f"SET search_path TO {quoted_schema}; {seed_sql}"
            )
            self._psql(
                f"GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_role}; "
                f"GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {quoted_schema} "
                f"TO {quoted_role};"
            )
            yield DisposableDatabase(schema=schema, role=role)
        except BaseException as exc:
            body_error = exc
            raise
        finally:
            cleanup_failed = False
            try:
                self._psql(f"DROP SCHEMA IF EXISTS {quoted_schema} CASCADE;")
            except RuntimeError:
                cleanup_failed = True
            try:
                self._psql(f"DROP ROLE IF EXISTS {quoted_role};")
            except RuntimeError:
                cleanup_failed = True
            if cleanup_failed:
                if body_error is None:
                    raise RuntimeError("PostgreSQL fixture cleanup could not be confirmed")
                body_error.add_note("PostgreSQL fixture cleanup could not be confirmed")

    def apply_debit(
        self, branch: DisposableDatabase, *, account_id: str, debit: int
    ) -> tuple[ReplayCase, int]:
        schema = self._validate_identifier(branch.schema)
        role = self._validate_identifier(branch.role)
        if _ACCOUNT_ID.fullmatch(account_id) is None or not 1 <= debit <= 100_000:
            raise ValueError("invalid PostgreSQL fixture operation")
        result = self._psql(
            f"BEGIN; SET LOCAL ROLE {role}; SET LOCAL search_path TO {schema}; "  # noqa: S608
            "WITH before_update AS ("
            "SELECT account_id, balance FROM accounts "
            f"WHERE account_id = '{account_id}' "
            "FOR UPDATE), updated AS ("
            f"UPDATE accounts SET balance = accounts.balance - {debit} FROM before_update "
            "WHERE accounts.account_id = before_update.account_id "
            f"AND before_update.balance >= {debit} RETURNING accounts.account_id, "
            "accounts.balance) SELECT before_update.account_id || '|' || "
            "before_update.balance || '|' || updated.balance "
            "FROM before_update JOIN updated USING (account_id); COMMIT;"
        )
        try:
            row_account, before, after = result.split("|")
            before_balance = int(before)
            after_balance = int(after)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("PostgreSQL fixture operation failed") from exc
        if row_account != account_id or before_balance - debit != after_balance:
            raise RuntimeError("PostgreSQL fixture operation failed")
        return ReplayCase(
            request={"account_id": account_id, "balance": before_balance, "debit": debit}
        ), after_balance

    def balances(self, branch: DisposableDatabase) -> dict[str, int]:
        schema = self._validate_identifier(branch.schema)
        role = self._validate_identifier(branch.role)
        rows = self._psql(
            f"SET ROLE {role}; SET search_path TO {schema}; "  # noqa: S608
            "SELECT account_id || '|' || balance FROM accounts ORDER BY account_id;"
        ).splitlines()
        try:
            return {account: int(balance) for account, balance in (row.split("|") for row in rows)}
        except (TypeError, ValueError) as exc:
            raise RuntimeError("PostgreSQL fixture operation failed") from exc

    def role_is_limited(self, branch: DisposableDatabase) -> bool:
        self._validate_identifier(branch.role)
        return (
            self._psql(
                "SELECT (NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole "  # noqa: S608
                "AND NOT rolcanlogin)::text FROM pg_roles "
                f"WHERE rolname = '{branch.role}';"
            )
            == "true"
        )
