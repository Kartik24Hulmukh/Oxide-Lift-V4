"""Bounded, read-only stdio JSON-RPC 2.0 server for WorldLock evidence."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, TextIO

from oxidelift.shadow.pr_comment import PRCommentError, verified_receipt_digest
from oxidelift.shadow.trace_db import MAX_PAGE_SIZE, TraceDB, TraceDBError
from oxidelift.signing import validate_key_id
from oxidelift.util import canonical_json, sha256_file

MAX_REQUEST_BYTES: Final = 64 * 1024
MAX_RESPONSE_BYTES: Final = 256 * 1024
MAX_ERROR_BYTES: Final = 512
PROTOCOL_VERSION: Final = "2025-06-18"
SERVER_NAME: Final = "oxidelift-worldlock"
SERVER_VERSION: Final = "0.2.0"

_TOOLS: Final = (
    {
        "name": "oxidelift_list_runs",
        "description": "List bounded zero-PII WorldLock run metadata, newest first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE},
                "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "oxidelift_query_discrepancy",
        "description": "Read value-free shape, mismatch and state-diff evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "string", "maxLength": 256},
                "cluster_id": {"type": "string", "maxLength": 256},
            },
            "required": ["run_id", "cluster_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "oxidelift_replay_case",
        "description": "Verify the digest-bound source fixture and report recorded replay evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "string", "maxLength": 256},
                "case_index": {"type": "integer", "minimum": 0},
                "fixture_path": {"type": "string", "maxLength": 4096},
                "fixture_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
            "required": ["run_id", "case_index", "fixture_path", "fixture_sha256"],
            "additionalProperties": False,
        },
    },
    {
        "name": "oxidelift_verify_receipt",
        "description": "Verify a replay receipt offline with an explicitly trusted signer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_path": {"type": "string", "maxLength": 4096},
                "trusted_key_id": {"type": "string", "maxLength": 71},
            },
            "required": ["receipt_path", "trusted_key_id"],
            "additionalProperties": False,
        },
    },
)


class MCPError(ValueError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message[:MAX_ERROR_BYTES]


def _object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise MCPError(-32602, f"{what} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], allowed: Collection[str]) -> None:
    if set(value) - set(allowed):
        raise MCPError(-32602, "parameters contain unsupported fields")


def _text(value: Any, what: str, *, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise MCPError(-32602, f"{what} is invalid")
    return value


def _integer(value: Any, what: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise MCPError(-32602, f"{what} is outside the accepted range")
    return value


class WorldLockMCP:
    def __init__(self, repository_root: Path, trusted_key_ids: Collection[str] = ()) -> None:
        self.repository_root = repository_root.resolve(strict=True)
        self.database = TraceDB(self.repository_root)
        self.trusted_key_ids = frozenset(validate_key_id(value) for value in trusted_key_ids)

    def dispatch(self, request: Any) -> dict[str, Any] | None:
        payload = _object(request, "request")
        _exact_keys(payload, {"jsonrpc", "id", "method", "params"})
        if payload.get("jsonrpc") != "2.0":
            raise MCPError(-32600, "jsonrpc must equal 2.0")
        identifier = payload.get("id")
        if identifier is not None and not isinstance(identifier, str | int):
            raise MCPError(-32600, "request id is invalid")
        method = payload.get("method")
        if not isinstance(method, str):
            raise MCPError(-32600, "method is invalid")
        params = _object(payload.get("params", {}), "params")
        if method == "notifications/initialized":
            return None
        if identifier is None:
            raise MCPError(-32600, "only initialized notifications are accepted")
        if method == "initialize":
            result = self._initialize(params)
        elif method == "tools/list":
            _exact_keys(params, set())
            result = {"tools": list(_TOOLS)}
        elif method == "tools/call":
            result = self._tools_call(params)
        else:
            raise MCPError(-32601, "method not found")
        return {"jsonrpc": "2.0", "id": identifier, "result": result}

    def _initialize(self, params: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(params, {"protocolVersion", "capabilities", "clientInfo"})
        protocol = _text(params.get("protocolVersion"), "protocol version", maximum=32)
        _object(params.get("capabilities", {}), "capabilities")
        return {
            "protocolVersion": protocol if protocol == PROTOCOL_VERSION else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": "Read-only zero-PII WorldLock evidence server.",
        }

    def _tools_call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(params, {"name", "arguments"})
        name = _text(params.get("name"), "tool name", maximum=128)
        arguments = _object(params.get("arguments", {}), "tool arguments")
        if name == "oxidelift_list_runs":
            value = self._list_runs(arguments)
        elif name == "oxidelift_query_discrepancy":
            value = self._query_discrepancy(arguments)
        elif name == "oxidelift_replay_case":
            value = self._replay_case(arguments)
        elif name == "oxidelift_verify_receipt":
            value = self._verify_receipt(arguments)
        else:
            raise MCPError(-32602, "unknown tool")
        return {"content": [{"type": "text", "text": canonical_json(value)}]}

    def _list_runs(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, {"limit", "offset"})
        limit = _integer(arguments.get("limit", 20), "limit", minimum=1, maximum=MAX_PAGE_SIZE)
        offset = _integer(arguments.get("offset", 0), "offset", minimum=0, maximum=1_000_000)
        return {"runs": self.database.list_runs(limit=limit, offset=offset), "limit": limit, "offset": offset}

    def _query_discrepancy(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, {"run_id", "cluster_id"})
        result = self.database.query_discrepancy(
            _text(arguments.get("run_id"), "run id", maximum=256),
            _text(arguments.get("cluster_id"), "cluster id", maximum=256),
        )
        if result is None:
            raise MCPError(-32602, "discrepancy was not found")
        return result

    def _replay_case(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, {"run_id", "case_index", "fixture_path", "fixture_sha256"})
        run_id = _text(arguments.get("run_id"), "run id", maximum=256)
        case_index = _integer(
            arguments.get("case_index"), "case index", minimum=0, maximum=100_000
        )
        fixture = Path(_text(arguments.get("fixture_path"), "fixture path")).expanduser()
        try:
            resolved = fixture.resolve(strict=True)
        except OSError as exc:
            raise MCPError(-32602, "approved source fixture is unavailable") from exc
        if self.repository_root not in resolved.parents or not resolved.is_file():
            raise MCPError(-32602, "approved source fixture is unavailable")
        expected = _text(arguments.get("fixture_sha256"), "fixture digest", maximum=64)
        if sha256_file(resolved) != expected:
            raise MCPError(-32602, "approved source fixture digest does not match")
        connection = self.database._connect(readonly=True)
        try:
            row = connection.execute(
                """SELECT c.ref_ns, c.cand_ns, v.repeat_count, v.deterministic_3x_match
                   FROM case_events c JOIN replay_verifications v
                     ON c.run_id = v.run_id AND c.case_index = v.case_index
                   WHERE c.run_id = ? AND c.case_index = ?""",
                (run_id, case_index),
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            raise MCPError(-32602, "replay case was not found")
        return {
            "run_id": run_id,
            "case_index": case_index,
            "passed": bool(row["deterministic_3x_match"]),
            "repeat_count": int(row["repeat_count"]),
            "latency_delta_ns": int(row["cand_ns"]) - int(row["ref_ns"]),
            "fixture_sha256": expected,
        }

    def _verify_receipt(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, {"receipt_path", "trusted_key_id"})
        receipt = Path(_text(arguments.get("receipt_path"), "receipt path")).expanduser()
        trusted_key_id = validate_key_id(
            _text(arguments.get("trusted_key_id"), "trusted key id", maximum=71)
        )
        if self.trusted_key_ids and trusted_key_id not in self.trusted_key_ids:
            raise MCPError(-32602, "receipt signer is not approved by this server")
        _, digest = verified_receipt_digest(receipt, {trusted_key_id})
        return {"verified": True, "receipt_sha256": digest, "trusted_key_id": trusted_key_id}


def _error(identifier: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message[:MAX_ERROR_BYTES]}}


def serve(
    server: WorldLockMCP,
    input_stream: TextIO = sys.stdin,
    output_stream: TextIO = sys.stdout,
    error_stream: TextIO = sys.stderr,
) -> int:
    """Serve newline-delimited JSON-RPC with protocol-only stdout."""
    for raw_line in input_stream:
        if len(raw_line.encode("utf-8", errors="ignore")) > MAX_REQUEST_BYTES:
            response = _error(None, -32600, "request exceeds the accepted size")
        else:
            try:
                request = json.loads(raw_line)
                response = server.dispatch(request)
            except json.JSONDecodeError:
                response = _error(None, -32700, "parse error")
            except (MCPError, TraceDBError, PRCommentError, OSError, ValueError) as exc:
                code = exc.code if isinstance(exc, MCPError) else -32602
                response = _error(None, code, "request was refused")
                error_stream.write(f"worldlock request refused ({type(exc).__name__})\n")
                error_stream.flush()
        if response is None:
            continue
        encoded = canonical_json(response)
        if len(encoded.encode("ascii")) > MAX_RESPONSE_BYTES:
            encoded = canonical_json(_error(response.get("id"), -32603, "response exceeds the accepted size"))
        output_stream.write(encoded + "\n")
        output_stream.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oxidelift.mcp_server")
    parser.add_argument("--repository-root", type=Path, default=Path.cwd())
    parser.add_argument("--trusted-key-id", action="append", default=[])
    args = parser.parse_args(argv)
    server = WorldLockMCP(args.repository_root, args.trusted_key_id)
    return serve(server)


if __name__ == "__main__":
    raise SystemExit(main())
