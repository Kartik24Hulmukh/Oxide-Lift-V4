from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from oxidelift.codegen import (
    cargo_toml,
    extension_source,
    napi_extension_source,
    napi_extension_toml,
    runner_source,
    safe_identifier,
)
from oxidelift.errors import UnsupportedSourceError
from oxidelift.python_codegen import translate_python
from oxidelift.source import find_symbol
from oxidelift.typescript_codegen import translate_typescript
from oxidelift.util import atomic_write, sha256_file, utc_now


@dataclass(frozen=True, slots=True)
class CompileResult:
    runtime: str
    source: str
    symbol: str
    output: str
    crate_name: str
    source_sha256: str
    files: dict[str, str]
    checked: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def cargo_environment() -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS"}
    }
    environment.update({"CARGO_TERM_COLOR": "never", "RUST_BACKTRACE": "0"})
    return environment


def _write_project(temporary: Path, source: Path, symbol: str, runtime: str) -> CompileResult:
    discovered = find_symbol(source, symbol, runtime)  # type: ignore[arg-type]
    if discovered.hazards:
        raise UnsupportedSourceError(
            "source contains operations outside the pure Phase 1 boundary",
            path=str(source),
            line=discovered.line,
            hazards=list(discovered.hazards),
        )
    function = (
        translate_python(source, symbol)
        if runtime == "python"
        else translate_typescript(source, symbol)
    )
    crate_name = f"oxidelift_{safe_identifier(function.rust_name)}"
    files = {
        "Cargo.toml": cargo_toml(function, crate_name),
        "src/lib.rs": extension_source(function),
        "src/bin/runner.rs": runner_source(function, crate_name),
    }
    if runtime == "typescript":
        files["napi-extension/Cargo.toml"] = napi_extension_toml(function, crate_name)
        files["napi-extension/src/lib.rs"] = napi_extension_source(function, crate_name)
    for relative, content in files.items():
        if re.search(r"\bunsafe\b", content):
            raise UnsupportedSourceError("generated source unexpectedly contains unsafe Rust")
        atomic_write(temporary / relative, content)
    source_sha256 = sha256_file(source)
    metadata = {
        "schema": "oxidelift.generated/v1",
        "created_at": utc_now(),
        "runtime": runtime,
        "source": str(source),
        "symbol": symbol,
        "source_sha256": source_sha256,
        "crate_name": crate_name,
        "arguments": [
            {
                "name": argument.name,
                "source_type": argument.type_spec.source,
                "rust_type": argument.type_spec.rust,
            }
            for argument in function.arguments
        ],
        "return": {
            "source_type": function.return_type.source,
            "rust_type": function.return_type.rust,
        },
    }
    atomic_write(
        temporary / "oxidelift-manifest.json",
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
    )
    hashes = {relative: sha256_file(temporary / relative) for relative in files}
    hashes["oxidelift-manifest.json"] = sha256_file(temporary / "oxidelift-manifest.json")
    return CompileResult(
        runtime,
        str(source),
        symbol,
        str(temporary),
        crate_name,
        source_sha256,
        hashes,
        False,
    )


def compile_target(
    source: Path,
    symbol: str,
    runtime: str,
    output: Path,
    *,
    check: bool = True,
) -> CompileResult:
    source = source.resolve()
    output = output.resolve()
    if runtime not in {"python", "typescript"}:
        raise UnsupportedSourceError(f"unsupported runtime: {runtime}")
    if not source.is_file():
        raise UnsupportedSourceError(f"source file does not exist: {source}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    try:
        result = _write_project(temporary, source, symbol, runtime)
        checked = False
        if check:
            cargo = shutil.which("cargo")
            if cargo is None:
                raise UnsupportedSourceError("cargo is required to format and check generated Rust")
            manifests = [temporary / "Cargo.toml"]
            if runtime == "typescript":
                manifests.append(temporary / "napi-extension/Cargo.toml")
            for manifest in manifests:
                command = [cargo, "fmt", "--manifest-path", str(manifest), "--all"]
                completed = subprocess.run(
                    command,
                    cwd=temporary,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                    env=cargo_environment(),
                )
                if completed.returncode != 0:
                    raise UnsupportedSourceError(
                        "generated Rust could not be formatted",
                        stderr=completed.stderr[-8000:],
                        stdout=completed.stdout[-2000:],
                    )
            commands = [
                [cargo, "check", "--quiet", "--all-targets"]
                + (["--features", "python-extension"] if runtime == "python" else [])
            ]
            if runtime == "typescript":
                commands.append(
                    [
                        cargo,
                        "check",
                        "--quiet",
                        "--all-targets",
                        "--manifest-path",
                        str(temporary / "napi-extension/Cargo.toml"),
                    ]
                )
            for command in commands:
                completed = subprocess.run(
                    command,
                    cwd=temporary,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                    env=cargo_environment(),
                )
                if completed.returncode != 0:
                    raise UnsupportedSourceError(
                        "generated Rust did not compile",
                        stderr=completed.stderr[-8000:],
                        stdout=completed.stdout[-2000:],
                    )
            checked = True
        if output.exists():
            backup = output.with_name(f".{output.name}.previous")
            if backup.exists():
                shutil.rmtree(backup)
            output.rename(backup)
            try:
                temporary.rename(output)
            except BaseException:
                backup.rename(output)
                raise
            shutil.rmtree(backup)
        else:
            temporary.rename(output)
        return CompileResult(
            result.runtime,
            result.source,
            result.symbol,
            str(output),
            result.crate_name,
            result.source_sha256,
            {path: sha256_file(output / path) for path in result.files},
            checked,
        )
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def build_runner(project: Path, *, release: bool = True) -> Path:
    project = project.resolve()
    cargo = shutil.which("cargo")
    if cargo is None:
        raise UnsupportedSourceError("cargo is required to build the differential runner")
    command = [cargo, "build", "--bin", "oxidelift-runner", "--quiet"]
    profile = "debug"
    if release:
        command.insert(2, "--release")
        profile = "release"
    completed = subprocess.run(
        command,
        cwd=project,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
        env=cargo_environment(),
    )
    if completed.returncode != 0:
        raise UnsupportedSourceError(
            "generated differential runner did not build",
            stderr=completed.stderr[-8000:],
            stdout=completed.stdout[-2000:],
        )
    suffix = ".exe" if os.name == "nt" else ""
    runner = project / "target" / profile / f"oxidelift-runner{suffix}"
    if not runner.is_file():
        raise UnsupportedSourceError("runner executable was not produced", path=str(runner))
    return runner
