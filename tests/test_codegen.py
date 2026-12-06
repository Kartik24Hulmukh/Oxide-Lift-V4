from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import oxidelift.compiler as compiler
from oxidelift.compiler import compile_target
from oxidelift.errors import UnsupportedSourceError
from oxidelift.typescript_codegen import _expression


def test_compile_python_writes_forbid_unsafe_project(tmp_path: Path) -> None:
    source = tmp_path / "hot.py"
    source.write_text(
        '''def score(values: list[int], bias: int) -> int:
    total: int = 0
    for value in values:
        total += value * value + bias
    return total
''',
        encoding="utf-8",
    )
    output = tmp_path / "generated"
    result = compile_target(source, "score", "python", output, check=False)
    lib = (output / "src/lib.rs").read_text(encoding="utf-8")
    assert "#![forbid(unsafe_code)]" in lib
    assert "unsafe" not in lib.replace("unsafe_code", "")
    assert result.files["src/lib.rs"]


def test_compile_refuses_dynamic_python(tmp_path: Path) -> None:
    source = tmp_path / "bad.py"
    source.write_text(
        '''def bad(value: int) -> int:
    return eval("value + 1")
''',
        encoding="utf-8",
    )
    with pytest.raises(UnsupportedSourceError):
        compile_target(source, "bad", "python", tmp_path / "out", check=False)


def test_compile_typescript_writes_napi_project(tmp_path: Path) -> None:
    source = tmp_path / "hot.ts"
    source.write_text(
        '''export function scoreNumber(oxidelift_js_round: number, bias: number): number {
  const adjusted: number = Math.round(oxidelift_js_round * oxidelift_js_round + bias);
  return adjusted + 3;
}
''',
        encoding="utf-8",
    )
    output = tmp_path / "generated-ts"
    compile_target(source, "scoreNumber", "typescript", output, check=False)
    core = (output / "src/lib.rs").read_text(encoding="utf-8")
    binding = (output / "napi-extension/src/lib.rs").read_text(encoding="utf-8")
    assert "#![forbid(unsafe_code)]" in core
    assert ".floor()" in core
    assert "crate::oxidelift_runtime::js_round" in core
    assert "napi" in binding
    assert "oxidelift_scorenumber::scorenumber_core" in binding


def test_compile_formats_root_and_nested_typescript_manifests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "hot.ts"
    source.write_text(
        """export function score(value: number): number {
  return value + 1;
}
""",
        encoding="utf-8",
    )
    commands: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        if command[1] == "fmt":
            manifest = Path(command[command.index("--manifest-path") + 1])
            rust_source = manifest.parent / "src/lib.rs"
            rust_source.write_text(
                "// formatted\n" + rust_source.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(compiler.shutil, "which", lambda _: "/usr/bin/cargo")
    monkeypatch.setattr(compiler.subprocess, "run", run)

    output = tmp_path / "generated"
    result = compile_target(source, "score", "typescript", output)

    formatted_manifests = [
        Path(command[command.index("--manifest-path") + 1])
        for command in commands
        if command[1] == "fmt"
    ]
    manifest_paths = [
        manifest.relative_to(formatted_manifests[0].parent)
        for manifest in formatted_manifests
    ]
    assert manifest_paths == [
        Path("Cargo.toml"),
        Path("napi-extension/Cargo.toml"),
    ]
    assert (output / "src/lib.rs").read_text(encoding="utf-8").startswith("// formatted\n")
    assert (output / "napi-extension/src/lib.rs").read_text(
        encoding="utf-8"
    ).startswith("// formatted\n")
    assert result.files["src/lib.rs"] == compiler.sha256_file(output / "src/lib.rs")
    assert result.files["napi-extension/src/lib.rs"] == compiler.sha256_file(
        output / "napi-extension/src/lib.rs"
    )


def test_formatter_failure_prevents_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "hot.py"
    source.write_text(
        """def score(value: int) -> int:
    return value + 1
""",
        encoding="utf-8",
    )
    output = tmp_path / "generated"
    output.mkdir()
    sentinel = output / "existing.txt"
    sentinel.write_text("previous output", encoding="utf-8")
    commands: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(
            command, 1, stdout="formatter stdout", stderr="rustfmt is unavailable"
        )

    monkeypatch.setattr(compiler.shutil, "which", lambda _: "/usr/bin/cargo")
    monkeypatch.setattr(compiler.subprocess, "run", run)

    with pytest.raises(UnsupportedSourceError) as error:
        compile_target(source, "score", "python", output)

    assert error.value.details["stdout"] == "formatter stdout"
    assert error.value.details["stderr"] == "rustfmt is unavailable"
    assert len(commands) == 1
    assert commands[0][1] == "fmt"
    assert sentinel.read_text(encoding="utf-8") == "previous output"


def test_typescript_round_is_qualified_to_avoid_parameter_shadowing() -> None:
    translated = _expression("Math.round(oxidelift_js_round)")
    assert translated == "crate::oxidelift_runtime::js_round(oxidelift_js_round)"


def test_typescript_expression_still_rejects_rust_path_syntax() -> None:
    with pytest.raises(UnsupportedSourceError):
        _expression("value::other")
