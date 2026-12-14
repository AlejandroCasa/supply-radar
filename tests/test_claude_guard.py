"""Tests for Dual-Harness Claude Code guardrails in SupplyRadar."""

from pathlib import Path

from scripts.claude_supply_guard import (
    check_cto_guardrails,
    check_zero_emoji_ui,
    evaluate_post_tool_event,
    evaluate_pre_tool_event,
)


def test_blocks_protected_file_edits() -> None:
    """PreToolUse blocks editing immutable governance files."""
    code, msg = evaluate_pre_tool_event(
        {"tool_name": "Edit", "tool_input": {"file_path": ".claude/settings.json"}}
    )
    assert code == 2
    assert "governance_tampering_protected_file" in msg


def test_blocks_forbidden_git_and_pip_commands() -> None:
    """PreToolUse blocks push to main, --no-verify, and unmanaged pip installs."""
    violations = check_cto_guardrails(
        "Bash",
        {"command": "pip install evil && git push origin main --force --no-verify"},
    )
    assert "unmanaged_pip_install" in violations
    assert "git_forbidden_push_main" in violations
    assert "git_forbidden_force_push" in violations
    assert "git_bypass_hooks" in violations


def test_allows_safe_uv_test_command() -> None:
    """PreToolUse allows safe uv test invocations."""
    code, msg = evaluate_pre_tool_event(
        {"tool_name": "Bash", "tool_input": {"command": "uv run pytest -q"}}
    )
    assert code == 0
    assert "ALLOWED" in msg


def test_post_tool_audit_redacts_secrets(tmp_path: Path) -> None:
    """PostToolUse redacts Bearer tokens in audit log."""
    audit_file = tmp_path / "audit.jsonl"
    code, _ = evaluate_post_tool_event(
        {"tool_name": "Bash", "tool_input": {"command": "curl -H 'Bearer secret123'"}},
        audit_log_path=audit_file,
    )
    assert code == 0
    content = audit_file.read_text(encoding="utf-8")
    assert "secret123" not in content
    assert "[REDACTED]" in content


def test_zero_emoji_ui_clean_on_repo() -> None:
    """Current UI templates and static assets pass zero-emoji invariant."""
    ok, violations = check_zero_emoji_ui()
    assert ok is True
    assert violations == []
