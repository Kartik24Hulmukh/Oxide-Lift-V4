from __future__ import annotations

import os
import re
import shutil
import subprocess
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from oxidelift.shadow.provider_policy import candidate_environment, credential_leak_report

_IDENTIFIER = re.compile(r"oxidelift_test_[0-9a-f]{12}(?:_(?:before|after))?\Z")
_TABLE = "public.accounts"
_MAX_ROWS = 1_000
PRIVATE_MARKERS = (
    "OXIDELIFT_ROW_SECRET_A17F9C2E",
    "customer-private-6b13f09d@example.invalid",
    "acct_private_27df4a81",
)


@dataclass(frozen=True, slots=True)
class DisposableDatabases:
    source: str
    before: str
    after: str


class PostgresFixture:
    """Trusted test coordinator; database credentials never enter replay workers."""

    def __init__(self) -> None:
        database_url = os.environ.get("OXIDELIFT_TEST_DATABASE_URL", "")
        parsed = urlsplit(database_url)
        if (
            parsed.scheme != "postgresql"
            or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parsed.username != "postgres"
            or parsed.password is None
            or parsed.port != 5432
            or parsed.path != "/postgres"
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                "OXIDELIFT_TEST_DATABASE_URL must identify the local disposable service"
            )
        host = parsed.hostname
        username = parsed.username
        password = parsed.password
        port = parsed.port
        if host is None or username is None or password is None or port is None:
            raise RuntimeError("OXIDELIFT_TEST_DATABASE_URL is incomplete")
        self._environment = candidate_environment(os.environ)
        self._environment.update(
            {
                "PGHOST": host,
                "PGPORT": str(port),
                "PGUSER": username,
                "PGPASSWORD": password,
                "PGDATABASE": "postgres",
            }
        )

    @staticmethod
    def validate_identifier(identifier: str) -> str:
        if _IDENTIFIER.fullmatch(identifier) is None:
            raise ValueError("invalid disposable PostgreSQL identifier")
        return identifier

    @staticmethod
    def worker_environment(environ: Mapping[str, str]) -> dict[str, str]:
        sanitized = candidate_environment(environ)
        if credential_leak_report(sanitized):
            raise RuntimeError("candidate environment contains credential-shaped variables")
        return sanitized

    def _psql(
        self,
        *arguments: str,
        input_text: str | None = None,
        timeout_seconds: float = 15.0,
    ) -> str:
        executable = shutil.which("psql", path=self._environment.get("PATH"))
        if executable is None:
            raise RuntimeError("psql executable is unavailable")
        command = [
            executable,
            "--no-psqlrc",
            "--set=ON_ERROR_STOP=1",
            "--tuples-only",
            "--no-align",
            *arguments,
        ]
        try:
            completed = subprocess.run(
                command,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
                env=self._environment,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("bounded PostgreSQL command timed out") from exc
        if completed.returncode != 0:
            raise RuntimeError("bounded PostgreSQL command failed")
        if len(completed.stdout.encode("utf-8")) > 4 * 1024 * 1024:
            raise RuntimeError("PostgreSQL output exceeded 4 MiB")
        return completed.stdout

    def _exists(self, database: str) -> bool:
        database = self.validate_identifier(database)
        result = self._psql(
            "--dbname=postgres",
            "--set=name=" + database,
            "--command=SELECT 1 FROM pg_database WHERE datname = :'name';",
        )
        return result.strip() == "1"

    def _drop(self, database: str) -> None:
        database = self.validate_identifier(database)
        self._psql(
            "--dbname=postgres",
            "--command=DROP DATABASE IF EXISTS " + database + " WITH (FORCE);",
        )

    def cleanup(self, databases: DisposableDatabases) -> None:
        errors: list[RuntimeError] = []
        for database in (databases.after, databases.before, databases.source):
            try:
                self._drop(database)
            except RuntimeError as exc:
                errors.append(exc)
        if errors:
            raise RuntimeError("one or more disposable databases could not be removed")
        if any(self._exists(name) for name in (databases.source, databases.before, databases.after)):
            raise RuntimeError("disposable database cleanup verification failed")

    @contextmanager
    def disposable_databases(self) -> Iterator[DisposableDatabases]:
        stem = "oxidelift_test_" + uuid.uuid4().hex[:12]
        databases = DisposableDatabases(stem, stem + "_before", stem + "_after")
        try:
            self._psql("--dbname=postgres", "--command=CREATE DATABASE " + databases.source + ";")
            self._psql(
                "--dbname=" + databases.source,
                input_text=(
                    "CREATE TABLE public.accounts ("
                    "id bigint PRIMARY KEY, balance bigint NOT NULL, status text NOT NULL);"
                    "INSERT INTO public.accounts VALUES "
                    "(1, 100, 'OXIDELIFT_ROW_SECRET_A17F9C2E'), "
                    "(2, 250, 'customer-private-6b13f09d@example.invalid');"
                ),
            )
            self._psql(
                "--dbname=postgres",
                "--command=CREATE DATABASE " + databases.before + " TEMPLATE " + databases.source + ";",
            )
            self._psql(
                "--dbname=postgres",
                "--command=CREATE DATABASE " + databases.after + " TEMPLATE " + databases.source + ";",
            )
            yield databases
        finally:
            self.cleanup(databases)

    def mutate_after(self, databases: DisposableDatabases) -> None:
        self._psql(
            "--dbname=" + self.validate_identifier(databases.after),
            input_text=(
                "UPDATE public.accounts SET balance = balance - 15 WHERE id = 1;"
                "DELETE FROM public.accounts WHERE id = 2;"
                "INSERT INTO public.accounts VALUES (3, 75, 'acct_private_27df4a81');"
            ),
        )

    def snapshot(self, database: str) -> list[dict[str, object]]:
        database = self.validate_identifier(database)
        output = self._psql(
            "--dbname=" + database,
            "--command=SELECT id, balance, status FROM public.accounts ORDER BY id LIMIT 1001;",
        )
        rows: list[dict[str, object]] = []
        for line in output.splitlines():
            if not line:
                continue
            fields = line.split("|")
            if len(fields) != 3:
                raise RuntimeError("PostgreSQL snapshot violated the expected shape")
            rows.append({"id": int(fields[0]), "balance": int(fields[1]), "status": fields[2]})
        if len(rows) > _MAX_ROWS:
            raise RuntimeError("PostgreSQL snapshot exceeded the row limit")
        return rows

    @staticmethod
    def state_diff_input(
        before: Sequence[Mapping[str, object]],
        after: Sequence[Mapping[str, object]],
    ) -> dict[str, dict[str, object]]:
        return {
            _TABLE: {
                "before": list(before),
                "after": list(after),
                "identity_columns": ["id"],
            }
        }
