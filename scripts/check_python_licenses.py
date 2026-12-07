"""Fail closed on copyleft or missing licence metadata in a pip-licenses JSON report.

The pip-licenses allowlist uses partial matching so that SPDX expressions such as
"Apache-2.0 OR BSD-3-Clause" pass. Partial matching alone would also accept a
mixed expression such as "MIT AND GPL-3.0", so this second gate rejects any
report entry whose licence text mentions a forbidden family.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

FORBIDDEN = re.compile(
    r"\b(A?GPL|LGPL|SSPL|EUPL|OSL|CDDL|CPAL|Commons Clause|GNU)\b",
    re.IGNORECASE,
)
UNKNOWN = {"", "unknown", "none", "unknown license"}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_python_licenses.py <pip-licenses.json>", file=sys.stderr)
        return 2
    entries = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not entries:
        print("licence report is empty; refusing to pass", file=sys.stderr)
        return 1
    failures: list[str] = []
    for entry in entries:
        name = str(entry.get("Name", "<unnamed>"))
        licence = str(entry.get("License", "")).strip()
        if licence.lower() in UNKNOWN:
            failures.append(f"{name}: missing licence metadata")
        elif FORBIDDEN.search(licence):
            failures.append(f"{name}: forbidden licence expression {licence!r}")
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    print(f"licence gate passed for {len(entries)} runtime packages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
