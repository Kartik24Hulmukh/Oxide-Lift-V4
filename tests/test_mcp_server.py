from __future__ import annotations

import io
import json
from pathlib import Path

from oxidelift.mcp_server import MAX_REQUEST_BYTES, WorldLockMCP, serve


def _request(identifier: int, method: str, params: dict[str, object] | None = None) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params or {}})


def test_initialize_tools_list_and_malformed_round_trip(tmp_path: Path) -> None:
    requests = "\n".join(
        (
            _request(
                1,
                "initialize",
                {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {}},
            ),
            _request(2, "tools/list"),
            "{broken",
        )
    ) + "\n"
    output = io.StringIO()
    errors = io.StringIO()
    serve(WorldLockMCP(tmp_path), io.StringIO(requests), output, errors)
    responses = [json.loads(line) for line in output.getvalue().splitlines()]
    assert responses[0]["result"]["serverInfo"]["name"] == "oxidelift-worldlock"
    names = {tool["name"] for tool in responses[1]["result"]["tools"]}
    assert names == {
        "oxidelift_list_runs",
        "oxidelift_query_discrepancy",
        "oxidelift_replay_case",
        "oxidelift_verify_receipt",
    }
    assert responses[2]["error"]["code"] == -32700


def test_oversized_request_is_refused_without_echo(tmp_path: Path) -> None:
    marker = "SENSITIVE_MARKER_7f3f" * MAX_REQUEST_BYTES
    output = io.StringIO()
    serve(WorldLockMCP(tmp_path), io.StringIO(marker + "\n"), output, io.StringIO())
    assert marker not in output.getvalue()
    assert "accepted size" in output.getvalue()


def test_list_runs_is_read_only_and_bounded(tmp_path: Path) -> None:
    server = WorldLockMCP(tmp_path)
    output = io.StringIO()
    serve(
        server,
        io.StringIO(
            _request(
                1,
                "tools/call",
                {"name": "oxidelift_list_runs", "arguments": {"limit": 20, "offset": 0}},
            )
            + "\n"
        ),
        output,
        io.StringIO(),
    )
    response = json.loads(output.getvalue())
    content = json.loads(response["result"]["content"][0]["text"])
    assert content["runs"] == []
