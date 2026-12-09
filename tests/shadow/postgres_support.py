"""Trusted PostgreSQL test coordinator for the stateful replay proof.

The coordinator owns every database credential. It projects committed
database transitions into plain replay cases, so reference and candidate
handlers never receive a connection string, SQL text or any credential.
That keeps the Phase 2 isolation boundary in `AGENTS.md` intact while the
replay still exercises real committed state.
"""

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
PREFIX = "oxidelift_test_"
_IDENTIFIER = re.compile(r"oxidelift_test_[0-9a-f]{24}(?:_role)?\Z")
_ACCOUNT_ID = re.compile(r"acct-[0-9]{3}\Z")
_DEBIT_ROW = re.compile(r"(acct-[0-9]{3})\|(-?[0-9]+)\|(-?[0-9]+)\Z")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class PostgresFixtureError(RuntimeError):
    """A fixture operation failed; the message never carries row values."""


@dataclass(frozen=True, slots=True)
class DisposableDatabase:
    """A disposable schema and its least-privilege role."""

    schema: str
    role: str


def validate_identifier(identifier: str) -> str:
    """Return a quoted identifier, refusing anything outside the fixture shape."""
    if _IDENTIFIER.fullmatch(identifier) is None:
        raise ValueError("invalid disposable PostgreSQL identifier")
    return f'"{identifier}"'


def parse_debit_row(output: str) -> tuple[str, int, int]:
    """Return the single ``account|before|after`` row, refusing anything else."""
    rows = [
        match
        for match in (_DEBIT_ROW.fullmatch(line.strip()) for line in output.splitlines())
        if match is not None
    ]
    if len(rows) != 1:
        raise PostgresFixtureError("PostgreSQL fixture operation failed")
    account, before, after = rows[0].groups()
    return account, int(before), int(after)


class PostgresFixture:
    """Admin-side coordinator. Credentials stay in this process only."""

    def __init__(self) -> None:
        parsed = urlsplit(os.environ.get("OXIDELIFT_TEST_DATABASE_URL", ""))
        if (
            parsed.scheme != "postgresql"
            or parsed.hostname not in _LOCAL_HOSTS
            or parsed.username is None
            or parsed.path.count("/") != 1
            or not parsed.path[1:]
            or parsed.query
            or parsed.fragment
        ):
            raise PostgresFixtureError(
                "OXIDELIFT_TEST_DATABASE_URL must identify a local PostgreSQL service"
            )
        environment = {
            "LANG": "C",
            "PATH": os.environ.get("PATH", ""),
            "PGAPPNAME": "oxidelift-stateful-replay-test",
            "PGCONNECT_TIMEOUT": "5",
            "PGDATABASE": unquote(parsed.path[1:]),
            "PGHOST": parsed.hostname,
            "PGPORT": str(parsed.port or 5432),
            "PGSSLMODE": "disable",
            "PGUSER": unquote(parsed.username),
        }
        if parsed.password is not None:
            environment["PGPASSWORD"] = unquote(parsed.password)
        self._environment = environment
        binary = shutil.which("psql")
        if binary is None:
            raise PostgresFixtureError("psql is required for the PostgreSQL replay test")
        self._psql_binary = binary

    def _psql(self, sql: str) -> str:
        command = [
            self._psql_binary,
            "--no-psqlrc",
            "--quiet",
            "--tuples-only",
            "--no-align",
            "--set",
            "ON_ERROR_STOP=1",
            "--command",
            sql,
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                check=False,
                encoding="utf-8",
                env=self._environment,
                errors="replace",
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PostgresFixtureError("PostgreSQL fixture operation failed") from exc
        if completed.returncode != 0:
            raise PostgresFixtureError("PostgreSQL fixture operation failed")
        return completed.stdout.strip()

    def assert_no_disposable_resources(self) -> None:
        """Fail if any prefixed schema, role or database survives a test."""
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
    def disposable(self, *, fail_after_schema: bool = False) -> Iterator[DisposableDatabase]:
        """Create a disposable schema and role, and always destroy both."""
        token = uuid.uuid4().hex[:24]
        schema = f"{PREFIX}{token}"
        role = f"{schema}_role"
        quoted_schema = validate_identifier(schema)
        quoted_role = validate_identifier(role)
        body_error: BaseException | None = None
        try:
            self._psql(
                f"CREATE ROLE {quoted_role} NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION;"
            )
            self._psql(f"CREATE SCHEMA {quoted_schema};")
            if fail_after_schema:
                raise PostgresFixtureError("injected PostgreSQL fixture setup failure")
            schema_sql = (FIXTURES / "schema.sql").read_text(encoding="utf-8")
            seed_sql = (FIXTURES / "seed.sql").read_text(encoding="utf-8")
            self._psql(f"SET search_path TO {quoted_schema}; {schema_sql}")
            self._psql(f"SET search_path TO {quoted_schema}; {seed_sql}")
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
            for statement in (
                f"DROP SCHEMA IF EXISTS {quoted_schema} CASCADE;",
                f"DROP ROLE IF EXISTS {quoted_role};",
            ):
                try:
                    self._psql(statement)
                except PostgresFixtureError:
                    cleanup_failed = True
            if cleanup_failed:
                if body_error is None:
                    raise PostgresFixtureError(
                        "PostgreSQL fixture cleanup could not be confirmed"
                    )
                body_error.add_note("PostgreSQL fixture cleanup could not be confirmed")

    def apply_debit(
        self, branch: DisposableDatabase, *, account_id: str, debit: int
    ) -> tuple[ReplayCase, int]:
        """Commit one debit inside the branch and project it into a replay case.

        The statements run as one implicit transaction with the SELECT last, so
        the single result row does not depend on psql multi-result display.
        """
        schema = validate_identifier(branch.schema)
        role = validate_identifier(branch.role)
        if _ACCOUNT_ID.fullmatch(account_id) is None or not 1 <= debit <= 100_000:
            raise ValueError("invalid PostgreSQL fixture operation")
        result = self._psql(
            f"SET ROLE {role}; SET search_path TO {schema}; "  # noqa: S608
            "WITH before_update AS ("
            "SELECT account_id, balance FROM accounts "
            f"WHERE account_id = '{account_id}' "
            "FOR UPDATE), updated AS ("
            f"UPDATE accounts SET balance = accounts.balance - {debit} FROM before_update "
            "WHERE accounts.account_id = before_update.account_id "
            f"AND before_update.balance >= {debit} RETURNING accounts.account_id, "
            "accounts.balance) SELECT before_update.account_id || '|' || "
            "before_update.balance || '|' || updated.balance "
            "FROM before_update JOIN updated USING (account_id);"
        )
        row_account, before_balance, after_balance = parse_debit_row(result)
        if row_account != account_id or before_balance - debit != after_balance:
            raise PostgresFixtureError("PostgreSQL fixture operation failed")
        case = ReplayCase(
            request={"account_id": account_id, "balance": before_balance, "debit": debit}
        )
        return case, after_balance

    def balances(self, branch: DisposableDatabase) -> dict[str, int]:
        """Read committed balances through the least-privilege role."""
        schema = validate_identifier(branch.schema)
        role = validate_identifier(branch.role)
        rows = self._psql(
            f"SET ROLE {role}; SET search_path TO {schema}; "  # noqa: S608
            "SELECT account_id || '|' || balance FROM accounts ORDER BY account_id;"
        ).splitlines()
        try:
            return {
                account: int(balance)
                for account, balance in (row.split("|") for row in rows if row.strip())
            }
        except (TypeError, ValueError) as exc:
            raise PostgresFixtureError("PostgreSQL fixture operation failed") from exc

    def role_is_limited(self, branch: DisposableDatabase) -> bool:
        """Return True when the branch role cannot log in or administer."""
        validate_identifier(branch.role)
        answer = self._psql(
            "SELECT (NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole "  # noqa: S608
            "AND NOT rolcanlogin)::text FROM pg_roles "
            f"WHERE rolname = '{branch.role}';"
        )
        return answer == "true"
