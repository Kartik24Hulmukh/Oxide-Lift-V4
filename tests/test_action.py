from __future__ import annotations

from pathlib import Path


def test_composite_action_trusts_each_receipt_only_when_configured() -> None:
    action = (Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8")
    sync_command = action.index('oxidelift "${args[@]}"')
    verify_command = action.index('"receipt",', sync_command)

    assert "trusted-key-ids:" in action
    assert "OXIDELIFT_TRUSTED_KEY_IDS" in action
    assert sync_command < verify_command
    assert '"--require-trusted"' in action
    assert '"--artifacts"' in action
    assert '"--trusted-key-id"' in action
    assert 'if [[ -n "$OXIDELIFT_TRUSTED_KEY_IDS" ]]' in action
    assert 'if [[ "${{ runner.os }}" != "Linux" ]]' in action
