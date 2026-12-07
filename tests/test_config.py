from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.config import load_config
from oxidelift.errors import ConfigurationError


def test_phase_one_forces_full_parity(tmp_path: Path) -> None:
    source = tmp_path / "source.py"
    source.write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
    cases = tmp_path / "cases.jsonl"
    cases.write_text('{"args":[1]}\n', encoding="utf-8")
    config = tmp_path / "oxidelift.toml"
    config.write_text(
        '''[project]
state_dir = ".oxidelift"
signing_key = ".oxidelift/key.pem"

[[targets]]
name = "f"
runtime = "python"
source = "source.py"
symbol = "f"
inputs = "cases.jsonl"
output = ".oxidelift/generated/f"
minimum_parity_pct = 99.9
''',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="minimum_parity_pct"):
        load_config(config)


def test_config_rejects_path_escape(tmp_path: Path) -> None:
    config = tmp_path / "oxidelift.toml"
    config.write_text(
        '''[project]
state_dir = ".oxidelift"
signing_key = ".oxidelift/key.pem"

[[targets]]
name = "bad"
runtime = "python"
source = "../secret.py"
symbol = "f"
inputs = "cases.jsonl"
output = ".oxidelift/generated/f"
''',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="escapes"):
        load_config(config)


@pytest.mark.parametrize("sandbox", ["auto", "disabled"])
def test_config_rejects_nonrequired_phase_one_sandbox(
    tmp_path: Path, sandbox: str
) -> None:
    config = tmp_path / "oxidelift.toml"
    config.write_text(
        f'''[project]
state_dir = ".oxidelift"
signing_key = ".oxidelift/key.pem"

[[targets]]
name = "f"
runtime = "python"
source = "source.py"
symbol = "f"
inputs = "cases.jsonl"
output = ".oxidelift/generated/f"
sandbox = "{sandbox}"
''',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match='sandbox = "required"'):
        load_config(config)
