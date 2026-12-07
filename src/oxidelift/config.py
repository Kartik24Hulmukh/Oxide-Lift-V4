from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from oxidelift.errors import ConfigurationError
from oxidelift.util import ensure_within

Runtime = Literal["python", "typescript"]
SandboxMode = Literal["required", "auto", "disabled"]


@dataclass(frozen=True, slots=True)
class ProjectSettings:
    root: Path
    state_dir: Path
    signing_key: Path


@dataclass(frozen=True, slots=True)
class TargetSettings:
    name: str
    runtime: Runtime
    source: Path
    symbol: str
    inputs: Path
    output: Path
    minimum_cpu_reduction_pct: float = 40.0
    minimum_parity_pct: float = 100.0
    sandbox: SandboxMode = "required"
    profile: Path | None = None


@dataclass(frozen=True, slots=True)
class Config:
    project: ProjectSettings
    targets: tuple[TargetSettings, ...]


def _text(table: dict[str, Any], key: str, default: str | None = None) -> str:
    value = table.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"configuration field '{key}' must be a non-empty string")
    return value.strip()


def _number(table: dict[str, Any], key: str, default: float) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigurationError(f"configuration field '{key}' must be a number")
    return float(value)


def _path(root: Path, value: str, field: str) -> Path:
    try:
        return ensure_within(root, root / value)
    except ValueError as exc:
        raise ConfigurationError(str(exc), field=field) from exc


def find_project_root(start: Path | None = None) -> Path:
    current = (start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        if (candidate / "oxidelift.toml").is_file() or (candidate / ".git").exists():
            return candidate
    return current


def load_config(path: Path | None = None) -> Config:
    config_path = (path or (find_project_root() / "oxidelift.toml")).resolve()
    if not config_path.is_file():
        raise ConfigurationError(f"configuration file not found: {config_path}")
    root = config_path.parent.resolve()
    try:
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError(f"cannot read configuration: {exc}") from exc
    project_raw = parsed.get("project", {})
    if not isinstance(project_raw, dict):
        raise ConfigurationError("[project] must be a table")
    state_dir = _path(root, _text(project_raw, "state_dir", ".oxidelift"), "state_dir")
    signing_key = _path(
        root,
        _text(project_raw, "signing_key", ".oxidelift/signing-key.pem"),
        "signing_key",
    )
    target_tables = parsed.get("targets", [])
    if not isinstance(target_tables, list):
        raise ConfigurationError("[[targets]] must be an array of tables")
    targets: list[TargetSettings] = []
    names: set[str] = set()
    for index, raw in enumerate(target_tables):
        if not isinstance(raw, dict):
            raise ConfigurationError(f"target {index} must be a table")
        name = _text(raw, "name")
        if name in names:
            raise ConfigurationError(f"duplicate target name: {name}")
        names.add(name)
        runtime = _text(raw, "runtime")
        if runtime not in {"python", "typescript"}:
            raise ConfigurationError(f"target '{name}' has unsupported runtime: {runtime}")
        sandbox = _text(raw, "sandbox", "required")
        if sandbox not in {"required", "auto", "disabled"}:
            raise ConfigurationError(f"target '{name}' has invalid sandbox: {sandbox}")
        if sandbox != "required":
            raise ConfigurationError(
                f"target '{name}' must use sandbox = \"required\" in Phase 1",
                target=name,
            )
        minimum_parity = _number(raw, "minimum_parity_pct", 100.0)
        minimum_cpu = _number(raw, "minimum_cpu_reduction_pct", 40.0)
        if minimum_parity != 100.0:
            raise ConfigurationError("Phase 1 minimum_parity_pct must equal 100.0", target=name)
        if not 40.0 <= minimum_cpu <= 100.0:
            raise ConfigurationError(
                "minimum_cpu_reduction_pct must be between 40 and 100", target=name
            )
        profile_value = raw.get("profile")
        if profile_value is not None and not isinstance(profile_value, str):
            raise ConfigurationError(f"target '{name}' profile must be a path string")
        targets.append(
            TargetSettings(
                name=name,
                runtime=runtime,  # type: ignore[arg-type]
                source=_path(root, _text(raw, "source"), "source"),
                symbol=_text(raw, "symbol"),
                inputs=_path(root, _text(raw, "inputs"), "inputs"),
                output=_path(root, _text(raw, "output"), "output"),
                minimum_cpu_reduction_pct=minimum_cpu,
                minimum_parity_pct=minimum_parity,
                sandbox=sandbox,  # type: ignore[arg-type]
                profile=_path(root, profile_value, "profile") if profile_value else None,
            )
        )
    return Config(ProjectSettings(root, state_dir, signing_key), tuple(targets))


def select_targets(config: Config, names: list[str] | None) -> tuple[TargetSettings, ...]:
    if not names:
        return config.targets
    requested = set(names)
    selected = tuple(target for target in config.targets if target.name in requested)
    missing = requested.difference(target.name for target in selected)
    if missing:
        raise ConfigurationError(f"unknown target(s): {', '.join(sorted(missing))}")
    return selected


def initial_config() -> str:
    return '''[project]
state_dir = ".oxidelift"
signing_key = ".oxidelift/signing-key.pem"

# Add one table per hot-path function. Phase 1 parity is fixed at 100%.
# [[targets]]
# name = "score_batch"
# runtime = "python"
# source = "src/service/scoring.py"
# symbol = "score_batch"
# inputs = "verification/score_batch.jsonl"
# profile = "profiles/cpu.json"
# output = ".oxidelift/generated/score_batch"
# minimum_cpu_reduction_pct = 40.0
# minimum_parity_pct = 100.0
# sandbox = "required"
'''
