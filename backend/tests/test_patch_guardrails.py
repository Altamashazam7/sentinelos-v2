"""Phase 4 tests: patch guardrails, orchestrator state machine, worker sweep,
DB-first incident API and single-use WebSocket ticket replay.
"""

from __future__ import annotations

import gc
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import (
    Incident,
    IncidentStatus,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    PatchStatus,
    RepoMemory,
    Repository,
    TimelineEvent,
    TimelineEventType,
    UsageLedger,
)
from app.pipeline.orchestrator import (
    IncidentRunResult,
    SandboxRunResult,
    run_incident,
)
from app.pipeline.stage_ingest import EvidenceBundle
from app.pipeline.stage_patch import (
    PATCH_SYSTEM_PROMPT,
    DiffSyntaxError,
    PatchGuardrailError,
    build_invalid_diff_retry_feedback,
    build_patch_user_prompt,
    build_regression_test_collision_retry_feedback,
    is_invalid_diff_failure,
    is_regression_test_collision_failure,
    normalize_patch_text,
    parse_unified_diff,
    sha256_text,
    validate_patch_proposal,
)
from app.schemas import PatchProposal, RootCauseHypothesis
from app.services.llm_router import LLMResult, LLMUnavailableError
from app.services.memory import store_memory
from app.settings import get_settings
from app.worker import (
    JOB_PROCESS_INCIDENT,
    enqueue_incident,
    find_stuck_queued_incidents,
    reconcile_stuck_incidents,
)

# ---------------------------------------------------------------------------
# Fixtures and sample artifacts
# ---------------------------------------------------------------------------
VALID_DIFF = (
    "diff --git a/app/charges.py b/app/charges.py\n"
    "--- a/app/charges.py\n"
    "+++ b/app/charges.py\n"
    "@@ -1,3 +1,3 @@\n"
    " from decimal import Decimal\n"
    "-def charge(amount):\n"
    "-    return amount\n"
    "+def charge(amount):\n"
    '+    return Decimal(str(amount)) * Decimal("1.0")\n'
)

TEST_CODE = (
    "from decimal import Decimal\n"
    "\n"
    "from app.charges import charge\n"
    "\n"
    "\n"
    "def test_charge_returns_decimal():\n"
    '    assert charge("2") == Decimal("2")\n'
)

EXACT_SANDBOX_STDERR = (
    "E   AssertionError: expected Decimal('2') got 2.0\n"
    "FAILED tests/test_charges_regression.py::test_charge_returns_decimal - AssertionError"
)


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    (root / "app").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)
    (root / "app" / "charges.py").write_text(
        "from decimal import Decimal\n\ndef charge(amount):\n    return amount\n",
        encoding="utf-8",
    )
    return root


def _proposal(
    *,
    diff: str = VALID_DIFF,
    target_files: list[str] | None = None,
    test_path: str = "tests/test_charges_regression.py",
    test_code: str = TEST_CODE,
    explanation: str = "Use Decimal arithmetic",
) -> PatchProposal:
    return PatchProposal(
        unified_diff=diff,
        target_files=target_files if target_files is not None else ["app/charges.py"],
        regression_test_path=test_path,
        regression_test_code=test_code,
        explanation=explanation,
    )


def _single_file_diff(
    path: str,
    *,
    old_lines: list[str] | None = None,
    new_lines: list[str] | None = None,
) -> str:
    old = old_lines if old_lines is not None else ["old"]
    new = new_lines if new_lines is not None else ["new"]
    old_count = len(old)
    new_count = len(new)
    old_range = f"1,{old_count}" if old_count != 1 else "1"
    new_range = f"1,{new_count}" if new_count != 1 else "1"
    body = "".join(f"-{line}\n" for line in old) + "".join(f"+{line}\n" for line in new)
    return (
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        f"@@ -{old_range} +{new_range} @@\n"
        f"{body}"
    )


def _multi_file_diff(paths: list[str]) -> str:
    return "".join(_single_file_diff(path) for path in paths)


# ===========================================================================
# Patch guardrails
# ===========================================================================
def test_valid_proposal_passes_guardrails_and_produces_hashes(checkout: Path) -> None:
    validated = validate_patch_proposal(
        _proposal(), checkout, repository_root=checkout, max_diff_files=3, max_diff_lines=200
    )
    assert validated.target_files == ("app/charges.py",)
    assert validated.files_changed == 1
    assert validated.lines_changed == 4  # 2 removed + 2 added
    assert validated.regression_test_path == "tests/test_charges_regression.py"
    assert len(validated.diff_sha256) == 64
    assert len(validated.test_sha256) == 64
    assert validated.diff_sha256 == sha256_text(validated.unified_diff)
    assert validated.test_sha256 == sha256_text(validated.regression_test_code)


def test_diff_sha256_and_test_sha256_are_deterministic_across_line_endings(
    checkout: Path,
) -> None:
    lf = validate_patch_proposal(_proposal(), checkout, repository_root=checkout)
    crlf = validate_patch_proposal(
        _proposal(
            diff=VALID_DIFF.replace("\n", "\r\n"),
            test_code=TEST_CODE.replace("\n", "\r\n"),
        ),
        checkout,
        repository_root=checkout,
    )
    assert lf.diff_sha256 == crlf.diff_sha256
    assert lf.test_sha256 == crlf.test_sha256
    assert normalize_patch_text("a\r\nb") == "a\nb\n"
    assert sha256_text("x\n") == sha256_text("x")
    assert sha256_text("x") != sha256_text("y")

    # Changing only the test changes only the test hash.
    other_test = validate_patch_proposal(
        _proposal(test_code=TEST_CODE + "\n# extra assertion\n"),
        checkout,
        repository_root=checkout,
    )
    assert other_test.diff_sha256 == lf.diff_sha256
    assert other_test.test_sha256 != lf.test_sha256


def test_files_changed_cap_rejects_too_many_files(checkout: Path) -> None:
    diff = _multi_file_diff(["app/charges.py", "app/other.py"])
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=diff, target_files=["app/charges.py", "app/other.py"]),
            checkout,
            repository_root=checkout,
            max_diff_files=1,
            max_diff_lines=200,
        )
    assert "touches 2 files (max 1)" in exc_info.value.failure.reason
    assert exc_info.value.failure.files_changed == 2
    assert exc_info.value.failure.lines_changed == 4
    assert len(exc_info.value.failure.diff_sha256) == 64


def test_lines_changed_cap_rejects_too_many_lines(checkout: Path) -> None:
    diff = _single_file_diff("app/charges.py", old_lines=["a", "b", "c"], new_lines=["d", "e", "f"])
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=diff), checkout, repository_root=checkout, max_diff_lines=4
        )
    assert "changes 6 lines (max 4)" in exc_info.value.failure.reason


@pytest.mark.parametrize(
    "forbidden_path",
    [
        ".github/workflows/ci.yml",
        ".env",
        ".env.local",
        ".env.production",
        "uv.lock",
        "package-lock.json",
        "poetry.lock",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "id_rsa",
        "certs/server.pem",
        "config/private.key",
        "secrets.json",
    ],
)
def test_forbidden_paths_are_rejected(checkout: Path, forbidden_path: str) -> None:
    diff = _single_file_diff(forbidden_path)
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=diff, target_files=[forbidden_path]),
            checkout,
            repository_root=checkout,
        )
    reason = exc_info.value.failure.reason
    assert f"forbidden target file '{forbidden_path}'" in reason


def test_secret_and_private_key_content_is_rejected(checkout: Path) -> None:
    github_token = "ghp_" + "A" * 36
    token_diff = _single_file_diff(
        "app/charges.py", old_lines=["x"], new_lines=[f'TOKEN = "{github_token}"']
    )
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(_proposal(diff=token_diff), checkout, repository_root=checkout)
    assert "secret or private key material" in exc_info.value.failure.reason

    key_diff = _single_file_diff(
        "app/charges.py",
        old_lines=["x"],
        new_lines=["-----BEGIN RSA PRIVATE KEY-----", "MIIBOgIBAAJBAK"],
    )
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(_proposal(diff=key_diff), checkout, repository_root=checkout)
    assert "secret or private key material" in exc_info.value.failure.reason

    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(test_code=TEST_CODE + f'\nTOKEN = "{github_token}"\n'),
            checkout,
            repository_root=checkout,
        )
    assert "regression test contains secret" in exc_info.value.failure.reason


@pytest.mark.parametrize(
    "bad_diff",
    [
        # Malformed hunk header.
        (
            "diff --git a/app/charges.py b/app/charges.py\n"
            "--- a/app/charges.py\n"
            "+++ b/app/charges.py\n"
            "@@ -x +y @@\n"
            "-old\n"
            "+new\n"
        ),
        # Corrupt hunk header missing its closing marker.
        (
            "diff --git a/app/charges.py b/app/charges.py\n"
            "--- a/app/charges.py\n"
            "+++ b/app/charges.py\n"
            "@@ -1,1 +1,1\n"
            "-old\n"
            "+new\n"
        ),
        # Invalid body line prefix inside a hunk.
        (
            "diff --git a/app/charges.py b/app/charges.py\n"
            "--- a/app/charges.py\n"
            "+++ b/app/charges.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "?bad\n"
            "+new\n"
        ),
        # Blank line without a leading context prefix inside a hunk body.
        (
            "diff --git a/app/charges.py b/app/charges.py\n"
            "--- a/app/charges.py\n"
            "+++ b/app/charges.py\n"
            "@@ -1,2 +1,2 @@\n"
            "\n"
            "-old\n"
            "+new\n"
        ),
        # Empty hunk body before another valid hunk.
        (
            "diff --git a/app/charges.py b/app/charges.py\n"
            "--- a/app/charges.py\n"
            "+++ b/app/charges.py\n"
            "@@ -1 +1 @@\n"
            "@@ -5 +5 @@\n"
            "-old\n"
            "+new\n"
        ),
        # Missing +++ header.
        ("--- a/app/charges.py\n@@ -1 +1 @@\n-old\n+new\n"),
        # Binary patch.
        "diff --git a/app/charges.py b/app/charges.py\nBinary files a/x and b/x differ\n",
    ],
)
def test_invalid_unified_diff_hunk_syntax_is_rejected(checkout: Path, bad_diff: str) -> None:
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(_proposal(diff=bad_diff), checkout, repository_root=checkout)
    assert "invalid unified diff" in exc_info.value.failure.reason


def test_unified_diff_parser_rejects_empty_and_traversal_headers() -> None:
    with pytest.raises(DiffSyntaxError, match="diff is empty"):
        parse_unified_diff("  \n\n")

    traversal = (
        "diff --git a/../etc/passwd b/../etc/passwd\n"
        "--- a/../etc/passwd\n"
        "+++ b/../etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
    )
    with pytest.raises(DiffSyntaxError, match="traversal"):
        parse_unified_diff(traversal)


def test_unified_diff_parser_tracks_files_and_line_counts() -> None:
    parsed = parse_unified_diff(VALID_DIFF)
    assert len(parsed.files) == 1
    assert parsed.files[0].path == "app/charges.py"
    assert parsed.paths == ("app/charges.py",)
    assert parsed.lines_changed == 4
    assert not parsed.files[0].is_new_file

    new_file = (
        "diff --git a/tests/test_new.py b/tests/test_new.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/tests/test_new.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+def test_one():\n"
        "+    assert True\n"
    )
    parsed_new = parse_unified_diff(new_file)
    assert parsed_new.files[0].is_new_file
    assert parsed_new.files[0].path == "tests/test_new.py"
    assert parsed_new.lines_changed == 2


def _multi_hunk_diff(first_header: str) -> str:
    return (
        "diff --git a/app/charges.py b/app/charges.py\n"
        "--- a/app/charges.py\n"
        "+++ b/app/charges.py\n"
        f"{first_header}\n"
        " context\n"
        "-old\n"
        "+new\n"
        "+extra\n"
        " context_two\n"
        "@@ -40,2 +41,2 @@\n"
        " context_three\n"
        "-old_two\n"
        "+new_two\n"
    )


@pytest.mark.parametrize(
    ("declared_header", "expected_second_header"),
    [
        ("@@ -10,8 +10,9 @@", "@@ -40,2 +36,2 @@"),
        ("@@ -10,1 +10,1 @@", "@@ -40,2 +44,2 @@"),
    ],
)
def test_multi_hunk_mismatched_counts_are_recounted_strictly(
    checkout: Path, declared_header: str, expected_second_header: str
) -> None:
    diff = _multi_hunk_diff(declared_header)
    parsed = parse_unified_diff(diff)

    assert parsed.lines_changed == 5
    assert "@@ -10,3 +10,4 @@" in parsed.normalized_diff
    assert expected_second_header in parsed.normalized_diff
    assert declared_header not in parsed.normalized_diff
    assert parsed.files[0].removed_lines == ("old", "old_two")
    assert parsed.files[0].added_lines == ("new", "extra", "new_two")

    validated = validate_patch_proposal(
        _proposal(diff=diff, target_files=["app/charges.py"]),
        checkout,
        repository_root=checkout,
    )
    assert "@@ -10,3 +10,4 @@" in validated.unified_diff
    assert expected_second_header in validated.unified_diff
    assert validated.lines_changed == 5
    assert validated.diff_sha256 == sha256_text(validated.unified_diff)
    assert validated.diff_sha256 != sha256_text(diff)


def test_multi_hunk_cumulative_new_start_offsets_stay_consistent() -> None:
    diff = (
        "diff --git a/app/charges.py b/app/charges.py\n"
        "--- a/app/charges.py\n"
        "+++ b/app/charges.py\n"
        "@@ -1,1 +1,1 @@\n"
        " ctx\n"
        "-old\n"
        "+new\n"
        "+more\n"
        "@@ -20,1 +21,1 @@\n"
        "-x\n"
        "+y\n"
        "@@ -40,1 +41,1 @@\n"
        "-a\n"
        "+b\n"
    )
    parsed = parse_unified_diff(diff)
    normalized = parsed.normalized_diff

    # Hunk 1: old 2/new 3 (declared 1/1) => new_start delta +2 for later hunks.
    # Hunk 2 body is valid 1/1, so only its new_start shifts: 21 -> 23.
    # Hunk 3 keeps the cumulative +2 delta: 41 -> 43.
    assert "@@ -1,2 +1,3 @@" in normalized
    assert "@@ -20,1 +23,1 @@" in normalized
    assert "@@ -40,1 +43,1 @@" in normalized


def test_multi_hunk_hunk_header_with_section_heading_is_preserved() -> None:
    diff = _multi_hunk_diff("@@ -10,7 +10,8 @@ def charge(amount):")
    parsed = parse_unified_diff(diff)
    assert "@@ -10,3 +10,4 @@ def charge(amount):" in parsed.normalized_diff


@pytest.mark.parametrize(
    ("declared_header", "expected_header", "body"),
    [
        (
            "@@ -1,1 +1,1 @@",
            "@@ -1,1 +1,2 @@",
            "-old\n+new\n+extra\n",
        ),
        (
            "@@ -1,5 +1,6 @@",
            "@@ -1,2 +1,2 @@",
            " context\n-old\n+new\n",
        ),
        (
            "@@ -1,4 +1,2 @@",
            "@@ -1,1 +1,1 @@",
            "-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n",
        ),
    ],
)
def test_single_hunk_mismatched_counts_are_normalized_before_validation(
    checkout: Path,
    declared_header: str,
    expected_header: str,
    body: str,
) -> None:
    diff = (
        "diff --git a/app/charges.py b/app/charges.py\n"
        "--- a/app/charges.py\n"
        "+++ b/app/charges.py\n"
        f"{declared_header}\n"
        f"{body}"
    )
    parsed = parse_unified_diff(diff)
    assert expected_header in parsed.normalized_diff
    assert declared_header not in parsed.normalized_diff

    validated = validate_patch_proposal(
        _proposal(diff=diff, target_files=["app/charges.py"]),
        checkout,
        repository_root=checkout,
    )
    assert expected_header in validated.unified_diff
    assert validated.diff_sha256 == sha256_text(validated.unified_diff)


def test_new_files_only_allowed_under_tests(checkout: Path) -> None:
    new_source_diff = _single_file_diff("app/new_module.py")
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=new_source_diff, target_files=["app/new_module.py"]),
            checkout,
            repository_root=checkout,
        )
    assert "new files are only allowed as regression tests under tests/" in (
        exc_info.value.failure.reason
    )

    new_test_file = (
        "diff --git a/tests/test_extra.py b/tests/test_extra.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/tests/test_extra.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+def test_extra():\n"
        "+    assert True\n"
    )
    validated = validate_patch_proposal(
        _proposal(
            diff=VALID_DIFF + new_test_file,
            test_path="tests/test_extra.py",
        ),
        checkout,
        repository_root=checkout,
    )
    assert validated.files_changed == 2
    assert validated.target_files == ("app/charges.py",)


def test_diff_paths_cannot_escape_checkout(checkout: Path) -> None:
    absolute_diff = (
        "diff --git a//etc/passwd b//etc/passwd\n"
        "--- //etc/passwd\n"
        "+++ //etc/passwd\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
    )
    with pytest.raises(PatchGuardrailError):
        validate_patch_proposal(
            _proposal(diff=absolute_diff, target_files=["etc/passwd"]),
            checkout,
            repository_root=checkout,
        )

    traversal_diff = (
        "diff --git a/../outside.py b/../outside.py\n"
        "--- a/../outside.py\n"
        "+++ b/../outside.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
    )
    with pytest.raises(PatchGuardrailError):
        validate_patch_proposal(
            _proposal(diff=traversal_diff, target_files=["../outside.py"]),
            checkout,
            repository_root=checkout,
        )


def test_undeclared_diff_files_are_rejected(checkout: Path) -> None:
    diff = _single_file_diff("app/charges.py") + _single_file_diff("app/other.py")
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=diff, target_files=["app/charges.py"]),
            checkout,
            repository_root=checkout,
        )
    assert "undeclared files" in exc_info.value.failure.reason

    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(target_files=["app/charges.py", "app/missing.py"]),
            checkout,
            repository_root=checkout,
        )
    assert "not present in diff" in exc_info.value.failure.reason


def test_target_files_may_include_separate_regression_test_path(checkout: Path) -> None:
    (checkout / "flask").mkdir()
    (checkout / "flask" / "ctx.py").write_text("VALUE = 1\n", encoding="utf-8")
    diff = _single_file_diff("flask/ctx.py")

    validated = validate_patch_proposal(
        _proposal(
            diff=diff,
            target_files=["flask/ctx.py", "tests/test_basic.py"],
            test_path="tests/test_basic.py",
        ),
        checkout,
        repository_root=checkout,
    )
    assert validated.target_files == ("flask/ctx.py", "tests/test_basic.py")
    assert validated.regression_test_path == "tests/test_basic.py"
    assert validated.files_changed == 1

    # Any other path missing from the diff is still rejected.
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(
                diff=diff,
                target_files=["flask/ctx.py", "tests/test_basic.py", "flask/missing.py"],
                test_path="tests/test_basic.py",
            ),
            checkout,
            repository_root=checkout,
        )
    reason = exc_info.value.failure.reason
    assert "not present in diff" in reason
    assert "flask/missing.py" in reason
    assert "tests/test_basic.py" not in reason

    # Traversal on regression_test_path remains strictly rejected.
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(
                diff=diff,
                target_files=["flask/ctx.py"],
                test_path="../escape.py",
            ),
            checkout,
            repository_root=checkout,
        )
    assert "invalid regression_test_path" in exc_info.value.failure.reason


def test_existing_regression_test_path_is_rejected_with_new_standalone_feedback(
    checkout: Path,
) -> None:
    test_file = checkout / "tests" / "test_recipes.py"
    original = "from unittest import TestCase\n\nclass RecipeTests(TestCase):\n    pass\n"
    test_file.write_text(original, encoding="utf-8")
    diff = _single_file_diff("app/charges.py")

    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(
                diff=diff,
                target_files=["app/charges.py"],
                test_path="tests/test_recipes.py",
            ),
            checkout,
            repository_root=checkout,
        )

    failure = exc_info.value.failure
    assert is_regression_test_collision_failure(failure) is True
    assert is_invalid_diff_failure(failure) is False
    reason = failure.reason
    assert "regression_test_path" in reason
    assert "tests/test_recipes.py" in reason
    assert "already exists" in reason
    assert "new standalone" in reason
    assert "test_sentinelos_regression_*.py" in reason
    assert "never overwrite" in reason
    # Validation is strictly read-only and never mutates the existing test file.
    assert test_file.read_text(encoding="utf-8") == original

    feedback = build_regression_test_collision_retry_feedback(reason)
    assert "regression_test_path" in feedback
    assert "tests/test_sentinelos_regression_<short_slug>.py" in feedback
    assert "Never overwrite" in feedback
    assert "imports" in feedback
    assert "tests/test_recipes.py" in feedback

    # A brand-new standalone regression file with the recommended prefix is accepted.
    validated = validate_patch_proposal(
        _proposal(
            diff=diff,
            target_files=["app/charges.py"],
            test_path="tests/test_sentinelos_regression_charge.py",
        ),
        checkout,
        repository_root=checkout,
    )
    assert validated.regression_test_path == "tests/test_sentinelos_regression_charge.py"


def test_patch_prompts_require_new_standalone_regression_test_file() -> None:
    assert "test_sentinelos_regression_" in PATCH_SYSTEM_PROMPT
    assert "new standalone" in PATCH_SYSTEM_PROMPT.lower()
    assert "never overwrite" in PATCH_SYSTEM_PROMPT.lower()
    user_prompt = build_patch_user_prompt(
        evidence=EvidenceBundle(title="Crash in charge"),
        diagnosis=_hypothesis(),
        attempt_number=1,
        max_diff_files=3,
        max_diff_lines=200,
    )
    assert "test_sentinelos_regression_" in user_prompt
    assert "does not already exist" in user_prompt
    assert "never overwrite" in user_prompt.lower()


def test_patch_system_prompt_requires_context_prefix_and_target_file_accuracy() -> None:
    assert "leading space (' ') for context" in PATCH_SYSTEM_PROMPT
    assert "Never strip the leading space from context lines." in PATCH_SYSTEM_PROMPT
    assert (
        "do not list regression_test_path unless unified_diff also modifies it"
        in PATCH_SYSTEM_PROMPT
    )
    assert "--- a/path" in PATCH_SYSTEM_PROMPT
    assert "+++ b/path" in PATCH_SYSTEM_PROMPT
    assert "@@ -old_start,old_count +new_start,new_count @@" in PATCH_SYSTEM_PROMPT
    for marker in (
        "*** Begin Patch",
        "*** End Patch",
        "*** Update File:",
        "*** Add File:",
        "*** Delete File:",
        "*** End of File ***",
    ):
        assert marker in PATCH_SYSTEM_PROMPT


def test_patch_prompts_and_invalid_diff_feedback_forbid_codex_markers() -> None:
    markers = (
        "*** Begin Patch",
        "*** End Patch",
        "*** Update File:",
        "*** Add File:",
        "*** Delete File:",
        "*** End of File ***",
    )
    feedback = build_invalid_diff_retry_feedback(
        "invalid unified diff: unexpected line in diff: '*** Begin Patch'"
    )
    assert "standard `git diff` unified diff" in feedback
    assert "--- a/..." in feedback and "+++ b/..." in feedback
    for marker in markers:
        assert marker in feedback
    assert "must be removed completely" in feedback

    user_prompt = build_patch_user_prompt(
        evidence=EvidenceBundle(title="Crash in foo"),
        diagnosis=_hypothesis(),
        attempt_number=2,
        max_diff_files=3,
        max_diff_lines=200,
        previous_failure="invalid unified diff: invalid hunk line prefix: '*** End of File ***'",
    )
    for marker in ("*** Begin Patch", "*** End Patch", "*** Update File:", "*** End of File ***"):
        assert marker in user_prompt
    assert "standard `git diff` unified diff" in user_prompt
    assert "--- a/path" in user_prompt and "+++ b/path" in user_prompt


def test_codex_patch_markers_are_rejected_as_invalid_unified_diff(checkout: Path) -> None:
    codex_diff = (
        "*** Begin Patch\n"
        "*** Update File: app/charges.py\n"
        "@@ -1,3 +1,3 @@\n"
        " from decimal import Decimal\n"
        "-def charge(amount):\n"
        "+def charge(amount):\n"
        "*** End of File ***\n"
    )
    with pytest.raises(PatchGuardrailError) as exc_info:
        validate_patch_proposal(
            _proposal(diff=codex_diff, target_files=["app/charges.py"]),
            checkout,
            repository_root=checkout,
        )
    reason = exc_info.value.failure.reason
    assert "invalid unified diff" in reason
    assert "*** Begin Patch" in reason
    feedback = build_invalid_diff_retry_feedback(reason)
    assert "*** Begin Patch" in feedback
    assert "*** End of File ***" in feedback


# ===========================================================================
# Orchestrator fakes and helpers
# ===========================================================================
def _llm_result(task: str, data: Any) -> LLMResult[Any]:
    return LLMResult(
        data=data,
        task=task,
        provider="fake",
        model="fake/model",
        prompt_tokens=10,
        completion_tokens=5,
        cost_usd=0.01,
        latency_ms=2,
        attempts=1,
        schema_attempts=1,
        repaired=False,
        used_fallback=False,
    )


class FakeRouter:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.tasks: list[str] = []
        self.prompts: list[str] = []

    async def complete_json(
        self,
        task: str,
        system_prompt: str,
        user_prompt: str,
        response_model: Any,
        org: Organization,
        incident_id: UUID | None = None,
    ) -> LLMResult[Any]:
        del system_prompt, response_model, org, incident_id
        self.tasks.append(task)
        self.prompts.append(user_prompt)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return _llm_result(task, item)


class FakeSandboxRunner:
    def __init__(self, results: list[SandboxRunResult]) -> None:
        self._results = list(results)
        self.requests: list[Any] = []

    async def run_red_green(self, request: Any) -> SandboxRunResult:
        self.requests.append(request)
        return self._results.pop(0)


def _hypothesis(
    *, confidence: float = 0.9, target_files: list[str] | None = None
) -> RootCauseHypothesis:
    return RootCauseHypothesis(
        summary="charge() returns raw input instead of Decimal arithmetic",
        error_signature="AssertionError: Decimal rounding mismatch in charge",
        target_files=target_files if target_files is not None else ["app/charges.py"],
        fix_plan=["Convert amount to Decimal", "Multiply by unit price"],
        confidence=confidence,
        evidence_refs=["logs_excerpt", "app/charges.py"],
    )


def _ok_sandbox() -> SandboxRunResult:
    return SandboxRunResult(
        red_before_pass=True,
        green_after_pass=True,
        existing_tests_pass=True,
        stdout="1 failed\n1 passed",
        stderr="",
        duration_sec=1.25,
        provider="docker",
    )


def _failing_sandbox(stderr: str = EXACT_SANDBOX_STDERR) -> SandboxRunResult:
    return SandboxRunResult(
        red_before_pass=True,
        green_after_pass=False,
        existing_tests_pass=True,
        stdout="",
        stderr=stderr,
        duration_sec=0.8,
        provider="docker",
    )


async def _seed_incident(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    confidence_ready: bool = True,
) -> tuple[UUID, UUID, UUID]:
    del confidence_ready
    async with session_factory() as session:
        org = Organization(name="Acme", plan="team")
        session.add(org)
        await session.flush()
        repo = Repository(
            org_id=org.id,
            full_name="acme/payments",
            default_branch="main",
            language="python",
            test_command="pytest -q",
        )
        session.add(repo)
        await session.flush()
        incident = Incident(
            org_id=org.id,
            repo_id=repo.id,
            source="manual",
            title="charge() loses decimal precision",
            status=IncidentStatus.QUEUED.value,
            raw_payload_scrubbed={
                "logs": (
                    "FAILED tests/test_charges.py::test_charge\n"
                    "AssertionError: Decimal rounding mismatch in charge"
                )
            },
        )
        session.add(incident)
        await session.commit()
        return org.id, repo.id, incident.id


async def _seed_memory(session_factory: async_sessionmaker[AsyncSession], repo_id: UUID) -> None:
    async with session_factory() as session:
        await store_memory(
            session,
            repo_id=repo_id,
            error_signature="AssertionError: Decimal rounding mismatch in charge",
            root_cause_summary="Known root cause: float arithmetic loses precision",
            patch_summary="Use Decimal(str(amount))",
            outcome=MemoryOutcome.MERGED,
        )
        await session.commit()


def _set_env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


async def _fetch_incident(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> Incident:
    async with session_factory() as session:
        incident = (
            await session.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one()
        return incident


async def _fetch_timeline(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> list[TimelineEvent]:
    async with session_factory() as session:
        rows = (
            (
                await session.execute(
                    select(TimelineEvent)
                    .where(TimelineEvent.incident_id == incident_id)
                    .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
                )
            )
            .scalars()
            .all()
        )
        return list(rows)


async def _fetch_patch_attempts(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> list[PatchAttempt]:
    async with session_factory() as session:
        rows = (
            (
                await session.execute(
                    select(PatchAttempt)
                    .where(PatchAttempt.incident_id == incident_id)
                    .order_by(PatchAttempt.attempt_number.asc())
                )
            )
            .scalars()
            .all()
        )
        return list(rows)


# ===========================================================================
# Orchestrator transitions & retries
# ===========================================================================
async def test_orchestrator_full_pipeline_persists_timeline_and_awaits_approval(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="2")
    _org_id, repo_id, incident_id = await _seed_incident(session_factory)
    await _seed_memory(session_factory, repo_id)

    router = FakeRouter([_hypothesis(), _proposal()])
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert isinstance(result, IncidentRunResult)
    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert result.stage == "validate"
    assert result.attempts == 1
    assert result.confidence == pytest.approx(0.9)
    assert result.patch_attempt_id is not None

    # Exactly one diagnose + one patch LLM call.
    assert router.tasks == ["diagnose", "patch"]
    assert "charge() loses decimal precision" in router.prompts[0]
    assert "Known root cause: float arithmetic loses precision" in router.prompts[0]
    assert "def charge(amount):" in router.prompts[1]

    assert len(runner.requests) == 1
    sandbox_request = runner.requests[0]
    assert sandbox_request.unified_diff == normalize_patch_text(VALID_DIFF)
    assert sandbox_request.language == "python"
    assert sandbox_request.test_command == "pytest -q"

    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.AWAITING_APPROVAL.value
    assert incident.confidence == pytest.approx(0.9)
    assert incident.root_cause_json is not None
    assert incident.root_cause_json["target_files"] == ["app/charges.py"]
    assert incident.llm_cost_usd == pytest.approx(0.02)
    assert incident.duration_ms is not None
    assert incident.error_message is None

    timeline = await _fetch_timeline(session_factory, incident_id)
    stages = {event.stage for event in timeline}
    assert {"ingest", "diagnose", "patch", "validate"} <= stages
    event_types = {event.event_type for event in timeline}
    assert TimelineEventType.STAGE_START.value in event_types
    assert TimelineEventType.STAGE_RESULT.value in event_types
    assert all(event.created_at is not None for event in timeline)
    final_event = timeline[-1]
    assert final_event.stage == "validate"
    assert final_event.payload_json is not None
    assert final_event.payload_json["outcome"] == IncidentStatus.AWAITING_APPROVAL.value
    assert final_event.payload_json["diff_sha256"] == sandbox_request.diff_sha256

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert len(attempts) == 1
    attempt = attempts[0]
    assert attempt.status == PatchStatus.VALIDATED.value
    assert attempt.red_before_pass is True
    assert attempt.green_after_pass is True
    assert attempt.existing_tests_pass is True
    assert attempt.sandbox_provider == "docker"
    assert attempt.diff_sha256 == sandbox_request.diff_sha256
    assert attempt.test_sha256 == sandbox_request.test_sha256


async def test_orchestrator_forwards_configured_sandbox_timeout_in_request(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(
        monkeypatch,
        MAX_PATCH_RETRIES="2",
        SANDBOX_TIMEOUT_SECONDS="180",
    )
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=FakeRouter([_hypothesis(), _proposal()]),  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert len(runner.requests) == 1
    assert runner.requests[0].timeout_seconds == 180.0


async def test_orchestrator_persists_sandbox_output_truncated_with_shared_helper(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="0")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    huge_stdout = ("A" * 120_000) + "\nghp_" + ("B" * 36) + "\n" + ("Z" * 120_000)
    huge_stderr = "E" * 120_000
    runner = FakeSandboxRunner(
        [
            SandboxRunResult(
                red_before_pass=True,
                green_after_pass=True,
                existing_tests_pass=True,
                stdout=huge_stdout,
                stderr=huge_stderr,
                duration_sec=1.0,
                provider="docker",
            )
        ]
    )

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=FakeRouter([_hypothesis(), _proposal()]),  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert len(attempts) == 1
    stored_stdout = attempts[0].sandbox_stdout or ""
    stored_stderr = attempts[0].sandbox_stderr or ""
    assert len(stored_stdout.encode("utf-8")) <= 65_536
    assert len(stored_stderr.encode("utf-8")) <= 65_536
    assert "[truncated " in stored_stdout
    assert "[truncated " in stored_stderr
    assert "ghp_" not in stored_stdout
    assert stored_stdout.startswith("A" * 100)
    assert stored_stdout.endswith("Z" * 100)


async def test_orchestrator_retries_with_exact_sandbox_stderr_feedback(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    router = FakeRouter([_hypothesis(), _proposal(), _proposal()])
    runner = FakeSandboxRunner([_failing_sandbox(EXACT_SANDBOX_STDERR), _ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert result.attempts == 2
    assert len(runner.requests) == 2
    assert router.tasks == ["diagnose", "patch", "patch"]
    # The second patch prompt contains the exact stderr from the failed sandbox run.
    assert EXACT_SANDBOX_STDERR in router.prompts[2]
    assert "Patch generation attempt 1" in router.prompts[1]
    assert "Patch generation attempt 2" in router.prompts[2]

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert [attempt.status for attempt in attempts] == [
        PatchStatus.REJECTED.value,
        PatchStatus.VALIDATED.value,
    ]
    assert attempts[0].green_after_pass is False
    assert attempts[0].block_reason is not None
    assert "AssertionError" in attempts[0].block_reason
    assert attempts[1].green_after_pass is True

    timeline = await _fetch_timeline(session_factory, incident_id)
    warnings = [event for event in timeline if event.event_type == TimelineEventType.WARNING.value]
    assert len(warnings) == 1
    assert warnings[0].stage == "patch"
    assert warnings[0].payload_json is not None
    assert "AssertionError" in warnings[0].payload_json["stderr_excerpt"]
    assert timeline[-1].payload_json is not None
    assert timeline[-1].payload_json["attempt_number"] == 2


async def test_orchestrator_validation_feedback_keeps_assertion_tail_over_pytest_warning(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    noisy_stderr = (
        "/usr/local/lib/python3.12/site-packages/pytest_asyncio/plugin.py:306: "
        "PytestDeprecationWarning: The configuration option "
        '"asyncio_default_fixture_loop_scope" is unset.\n'
        "See page https://pytest-asyncio.readthedocs.io/en/latest/reference/"
        "configuration.html#asyncio_default_fixture_loop_scope for information.\n"
        + ("middle noise line for truncation\n" * 400)
        + "=================================== FAILURES ===================================\n"
        + "E   AssertionError: expected Decimal('2') got 2.0\n"
        + "FAILED tests/test_charges_regression.py::test_charge_returns_decimal - AssertionError\n"
    )
    router = FakeRouter([_hypothesis(), _proposal(), _proposal()])
    runner = FakeSandboxRunner([_failing_sandbox(noisy_stderr), _ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert result.attempts == 2
    retry_prompt = router.prompts[2]
    assert "PytestDeprecationWarning" not in retry_prompt
    assert "FAILURES" in retry_prompt
    assert "AssertionError" in retry_prompt

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert attempts[0].block_reason is not None
    assert "PytestDeprecationWarning" not in attempts[0].block_reason
    assert "FAILURES" in attempts[0].block_reason
    assert "AssertionError" in attempts[0].block_reason
    assert len(attempts[0].block_reason) <= 1000


async def test_orchestrator_triages_when_sandbox_retries_are_exhausted(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    router = FakeRouter([_hypothesis(), _proposal(), _proposal()])
    runner = FakeSandboxRunner([_failing_sandbox(), _failing_sandbox("still failing")])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.TRIAGED
    assert result.attempts == 2
    assert result.reason is not None and "after 2 attempt" in result.reason

    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.TRIAGED.value
    assert incident.error_message is not None
    assert "after 2 attempt" in incident.error_message

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert [attempt.status for attempt in attempts] == [
        PatchStatus.REJECTED.value,
        PatchStatus.REJECTED.value,
    ]
    timeline = await _fetch_timeline(session_factory, incident_id)
    assert timeline[-1].stage == "validate"
    assert timeline[-1].payload_json is not None
    assert timeline[-1].payload_json["outcome"] == IncidentStatus.TRIAGED.value


async def test_orchestrator_blocks_guardrail_violation_before_sandbox(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="2")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    forbidden_diff = _single_file_diff(".github/workflows/ci.yml")
    router = FakeRouter(
        [
            _hypothesis(target_files=[".github/workflows/ci.yml"]),
            _proposal(diff=forbidden_diff, target_files=[".github/workflows/ci.yml"]),
        ]
    )
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.stage == "patch"
    assert result.reason is not None
    assert ".github" in result.reason
    # No sandbox was ever booted and no retry was attempted.
    assert runner.requests == []
    assert router.tasks == ["diagnose", "patch"]
    assert result.patch_attempt_id is not None

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert len(attempts) == 1
    assert attempts[0].status == PatchStatus.BLOCKED.value
    assert attempts[0].block_reason is not None
    assert ".github" in attempts[0].block_reason

    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value
    assert incident.error_message is not None
    timeline = await _fetch_timeline(session_factory, incident_id)
    assert timeline[-1].event_type == TimelineEventType.ERROR.value
    assert timeline[-1].stage == "patch"


BAD_HUNK_DIFF = (
    "diff --git a/app/charges.py b/app/charges.py\n"
    "--- a/app/charges.py\n"
    "+++ b/app/charges.py\n"
    "@@ -x +y @@\n"
    "-old\n"
    "+new\n"
)


async def test_orchestrator_blocks_sandbox_environment_error_without_false_red(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="2")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    environment_error = (
        "required test dependency is missing: /usr/local/bin/python3: No module named pytest"
    )
    router = FakeRouter([_hypothesis(), _proposal()])
    runner = FakeSandboxRunner(
        [
            SandboxRunResult(
                red_before_pass=False,
                green_after_pass=None,
                existing_tests_pass=None,
                stdout="",
                stderr=(
                    "=== red stderr ===\n/usr/local/bin/python3: No module named pytest\n"
                    f"=== red-environment ===\nSandbox environment error: {environment_error}"
                ),
                duration_sec=0.5,
                provider="daytona",
                environment_error=environment_error,
            )
        ]
    )

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.stage == "validate"
    assert result.reason is not None
    assert "Sandbox environment error" in result.reason
    assert "No module named pytest" in result.reason
    assert result.attempts == 1
    assert router.tasks == ["diagnose", "patch"]

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert len(attempts) == 1
    assert attempts[0].status == PatchStatus.BLOCKED.value
    assert attempts[0].red_before_pass is False
    assert attempts[0].block_reason is not None
    assert "Sandbox environment error" in attempts[0].block_reason
    assert "No module named pytest" in attempts[0].block_reason

    timeline = await _fetch_timeline(session_factory, incident_id)
    assert timeline[-1].stage == "validate"
    assert timeline[-1].payload_json is not None
    assert timeline[-1].payload_json["environment_error"] == environment_error


async def test_orchestrator_retries_invalid_diff_with_parser_feedback(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    router = FakeRouter(
        [
            _hypothesis(),
            _proposal(diff=BAD_HUNK_DIFF),
            _proposal(),
        ]
    )
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert result.attempts == 2
    assert router.tasks == ["diagnose", "patch", "patch"]
    assert "Patch generation attempt 2" in router.prompts[2]
    feedback = router.prompts[2]
    assert "Exact parser error: invalid unified diff: invalid hunk header syntax" in feedback
    assert "context (' ')" in feedback
    assert "removal ('-')" in feedback
    assert "addition ('+')" in feedback
    assert "hunk body" in feedback
    assert "match those exact counts" in feedback
    assert "single leading space (' ')" in feedback
    assert "never drop that leading space" in feedback
    assert "do not put regression_test_path in target_files" in feedback
    assert "unified_diff also modifies it" in feedback
    assert "*** Begin Patch" in feedback
    assert "*** End of File ***" in feedback
    # The invalid diff never reached the sandbox; only the retried valid patch did.
    assert len(runner.requests) == 1
    assert runner.requests[0].unified_diff == normalize_patch_text(VALID_DIFF)

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert [attempt.status for attempt in attempts] == [
        PatchStatus.BLOCKED.value,
        PatchStatus.VALIDATED.value,
    ]
    assert attempts[0].block_reason is not None
    assert "invalid unified diff" in attempts[0].block_reason
    timeline = await _fetch_timeline(session_factory, incident_id)
    warnings = [event for event in timeline if event.event_type == TimelineEventType.WARNING.value]
    assert len(warnings) == 1
    assert warnings[0].stage == "patch"
    assert warnings[0].payload_json is not None
    assert "invalid unified diff" in warnings[0].payload_json["reason"]


async def test_orchestrator_retries_regression_test_collision_with_new_file_feedback(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    existing_test = checkout / "tests" / "test_recipes.py"
    existing_test.write_text(
        "from unittest import TestCase\n\nclass RecipeTests(TestCase):\n    pass\n",
        encoding="utf-8",
    )

    router = FakeRouter(
        [
            _hypothesis(),
            _proposal(
                target_files=["app/charges.py"],
                test_path="tests/test_recipes.py",
            ),
            _proposal(
                target_files=["app/charges.py"],
                test_path="tests/test_sentinelos_regression_charge.py",
            ),
        ]
    )
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.AWAITING_APPROVAL
    assert result.attempts == 2
    assert router.tasks == ["diagnose", "patch", "patch"]
    assert "Patch generation attempt 2" in router.prompts[2]
    feedback = router.prompts[2]
    assert "regression_test_path" in feedback
    assert "already exists" in feedback
    assert "test_sentinelos_regression_" in feedback
    assert "Never overwrite" in feedback
    assert "tests/test_recipes.py" in feedback
    assert "regression test path collision" in feedback
    # Only the new standalone file reached the sandbox.
    assert len(runner.requests) == 1
    assert runner.requests[0].regression_test_path == ("tests/test_sentinelos_regression_charge.py")
    assert existing_test.read_text(encoding="utf-8").endswith("pass\n")

    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert [attempt.status for attempt in attempts] == [
        PatchStatus.BLOCKED.value,
        PatchStatus.VALIDATED.value,
    ]
    assert attempts[0].block_reason is not None
    assert "regression test path collision" in attempts[0].block_reason
    timeline = await _fetch_timeline(session_factory, incident_id)
    warnings = [event for event in timeline if event.event_type == TimelineEventType.WARNING.value]
    assert len(warnings) == 1
    assert warnings[0].stage == "patch"
    assert warnings[0].payload_json is not None
    assert warnings[0].payload_json["regression_test_path"] == "tests/test_recipes.py"


async def test_orchestrator_blocks_after_invalid_diff_retries_are_exhausted(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)

    router = FakeRouter(
        [
            _hypothesis(),
            _proposal(diff=BAD_HUNK_DIFF),
            _proposal(diff=BAD_HUNK_DIFF),
        ]
    )
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.stage == "patch"
    assert result.attempts == 2
    assert result.reason is not None and "invalid unified diff" in result.reason
    assert router.tasks == ["diagnose", "patch", "patch"]
    assert runner.requests == []
    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert [attempt.status for attempt in attempts] == [
        PatchStatus.BLOCKED.value,
        PatchStatus.BLOCKED.value,
    ]
    assert all(
        attempt.block_reason is not None and "invalid unified diff" in attempt.block_reason
        for attempt in attempts
    )


async def test_orchestrator_blocks_when_sandbox_runner_is_unavailable(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_env(monkeypatch, MAX_PATCH_RETRIES="1")
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    router = FakeRouter([_hypothesis(), _proposal()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=None,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.reason is not None
    assert "Sandbox runner unavailable" in result.reason
    attempts = await _fetch_patch_attempts(session_factory, incident_id)
    assert len(attempts) == 1
    assert attempts[0].status == PatchStatus.BLOCKED.value
    assert attempts[0].block_reason == "sandbox runner unavailable"
    assert attempts[0].green_after_pass is None
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value


async def test_orchestrator_triages_low_confidence_without_patching(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    router = FakeRouter([_hypothesis(confidence=0.2)])
    runner = FakeSandboxRunner([_ok_sandbox()])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=runner,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.TRIAGED
    assert result.stage == "diagnose"
    assert router.tasks == ["diagnose"]
    assert runner.requests == []
    assert await _fetch_patch_attempts(session_factory, incident_id) == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.TRIAGED.value
    assert incident.error_message is not None and "below threshold" in incident.error_message


async def test_orchestrator_blocks_on_llm_unavailable(
    checkout: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _org_id, _repo_id, incident_id = await _seed_incident(session_factory)
    router = FakeRouter([LLMUnavailableError("all providers unreachable")])

    result = await run_incident(
        incident_id,
        checkout=checkout,
        repository_root=checkout,
        sandbox_runner=FakeSandboxRunner([_ok_sandbox()]),
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.stage == "diagnose"
    assert result.reason is not None and "Diagnosis blocked" in result.reason
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value


# ===========================================================================
# DB-first incident API + stuck-queued sweep
# ===========================================================================
def _configure_local_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_env(
        monkeypatch,
        SENTINELOS_ENV="local",
        SENTINELOS_AUTH_ENABLED="false",
        REDIS_URL="",
    )


def _build_test_app(
    session_factory: async_sessionmaker[AsyncSession],
) -> Any:
    app = create_app(get_settings())

    async def _override_get_db() -> Any:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    return app


async def test_post_incidents_is_db_first_and_returns_202_when_enqueue_fails(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    app = _build_test_app(session_factory)

    async def failing_enqueue(_incident_id: UUID) -> bool:
        raise ConnectionError("redis unavailable")

    app.state.enqueue_incident = failing_enqueue
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incidents",
            json={
                "title": "Charge precision bug",
                "raw_payload": {
                    "logs": "AssertionError: boom",
                    "token": "sk-" + "a" * 24,
                },
            },
        )

    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "queued"
    assert body["enqueued"] is False
    incident_id = UUID(body["incident_id"])

    async with session_factory() as session:
        incident = (
            await session.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one()
        assert incident.status == IncidentStatus.QUEUED.value
        assert incident.enqueued_at is None
        serialized_payload = json.dumps(incident.raw_payload_scrubbed)
        assert "sk-" + "a" * 24 not in serialized_payload
        assert "REDACTED" in serialized_payload
        events = (
            (
                await session.execute(
                    select(TimelineEvent).where(TimelineEvent.incident_id == incident_id)
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1
        assert events[0].stage == "queue"


async def test_post_incident_analyze_is_stateless_and_scrubs_evidence(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    app = _build_test_app(session_factory)
    router = FakeRouter([_hypothesis()])
    app.state.llm_router = router
    secret_token = "ghp_" + "B" * 36
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/analyze",
            json={
                "title": "Charge precision bug",
                "logs": f"AssertionError: Decimal mismatch\nTOKEN={secret_token}",
                "error_message": "AssertionError: Decimal mismatch",
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert body["hypothesis"]["error_signature"] == (
        "AssertionError: Decimal rounding mismatch in charge"
    )
    assert body["provider"] == "fake"
    assert body["model"] == "fake/model"
    assert body["cost_usd"] == pytest.approx(0.01)
    assert body["evidence_estimated_tokens"] > 0
    assert router.tasks == ["diagnose"]
    # Scrubbed before the LLM egress: the raw credential must not appear.
    assert secret_token not in router.prompts[0]
    assert "REDACTED" in router.prompts[0]

    # Stateless: no incident/patch/timeline rows were written.
    async with session_factory() as session:
        for model_cls in (Incident, PatchAttempt, TimelineEvent):
            count = (
                await session.execute(select(func.count()).select_from(model_cls))
            ).scalar_one()
            assert count == 0


async def test_post_incident_analyze_reports_unavailable_llm(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    app = _build_test_app(session_factory)
    app.state.llm_router = FakeRouter([LLMUnavailableError("all providers unreachable")])
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/analyze",
            json={"error_message": "AssertionError: Decimal mismatch"},
        )
    assert response.status_code == 503
    assert "UNAVAILABLE" in response.json()["detail"]


async def test_post_incidents_records_enqueue_idempotency_and_is_org_scoped(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    app = _build_test_app(session_factory)
    enqueued_ids: list[UUID] = []

    async def recording_enqueue(incident_id: UUID) -> bool:
        enqueued_ids.append(incident_id)
        return True

    app.state.enqueue_incident = recording_enqueue
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        first = await client.post(
            "/incidents",
            json={"title": "First incident", "external_id": "ext-123"},
        )
        duplicate = await client.post(
            "/incidents",
            json={"title": "Duplicate incident", "external_id": "ext-123"},
        )

    assert first.status_code == 202
    assert duplicate.status_code == 202
    assert first.json()["incident_id"] == duplicate.json()["incident_id"]
    assert first.json()["enqueued"] is True
    assert duplicate.json()["enqueued"] is True
    assert len(enqueued_ids) == 1

    async with session_factory() as session:
        count = (await session.execute(select(func.count()).select_from(Incident))).scalar_one()
        assert count == 1
        incident = (
            await session.execute(
                select(Incident).where(Incident.id == UUID(first.json()["incident_id"]))
            )
        ).scalar_one()
        assert incident.enqueued_at is not None


async def test_incidents_stats_returns_org_scoped_real_aggregates(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    now = datetime.now(UTC)
    base = now - timedelta(hours=1)
    async with session_factory() as session:
        org_a = Organization(
            name="Stats Org A", plan="team", created_at=now - timedelta(minutes=10)
        )
        org_b = Organization(name="Stats Org B", plan="team", created_at=now - timedelta(minutes=5))
        session.add_all([org_a, org_b])
        await session.flush()
        repo_a = Repository(
            org_id=org_a.id, full_name="acme/payments", default_branch="main", language="python"
        )
        repo_b = Repository(
            org_id=org_b.id, full_name="other/payments", default_branch="main", language="python"
        )
        session.add_all([repo_a, repo_b])
        await session.flush()
        incidents_a = [
            Incident(
                org_id=org_a.id,
                repo_id=repo_a.id,
                source="manual",
                title="PR one",
                status=IncidentStatus.PR_OPENED.value,
                pr_url="https://github.com/acme/payments/pull/1",
                llm_cost_usd=0.01,
                created_at=base,
                updated_at=base + timedelta(seconds=100),
            ),
            Incident(
                org_id=org_a.id,
                repo_id=repo_a.id,
                source="manual",
                title="PR two",
                status=IncidentStatus.PR_OPENED.value,
                pr_url="https://github.com/acme/payments/pull/2",
                llm_cost_usd=0.03,
                created_at=base,
                updated_at=base + timedelta(seconds=300),
            ),
            Incident(
                org_id=org_a.id,
                repo_id=repo_a.id,
                source="manual",
                title="Blocked incident",
                status=IncidentStatus.BLOCKED.value,
                llm_cost_usd=0.02,
                created_at=base,
                updated_at=base,
            ),
            Incident(
                org_id=org_a.id,
                repo_id=repo_a.id,
                source="manual",
                title="Queued incident",
                status=IncidentStatus.QUEUED.value,
                llm_cost_usd=0.0,
                created_at=base,
                updated_at=base,
            ),
        ]
        incident_b = Incident(
            org_id=org_b.id,
            repo_id=repo_b.id,
            source="manual",
            title="Other org PR",
            status=IncidentStatus.PR_OPENED.value,
            pr_url="https://github.com/other/payments/pull/9",
            llm_cost_usd=99.0,
            created_at=base,
            updated_at=base + timedelta(seconds=9999),
        )
        session.add_all([*incidents_a, incident_b])
        await session.flush()
        memories_a = [
            RepoMemory(
                repo_id=repo_a.id,
                error_signature=f"sig-{index}",
                root_cause_summary="summary",
                outcome=outcome,
            )
            for index, outcome in enumerate(
                [
                    MemoryOutcome.MERGED.value,
                    MemoryOutcome.MERGED.value,
                    MemoryOutcome.REJECTED.value,
                    MemoryOutcome.CLOSED.value,
                ]
            )
        ]
        memories_b = [
            RepoMemory(
                repo_id=repo_b.id,
                error_signature=f"other-{index}",
                root_cause_summary="summary",
                outcome=MemoryOutcome.MERGED.value,
            )
            for index in range(5)
        ]
        session.add_all([*memories_a, *memories_b])
        await session.commit()

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/incidents/stats")

    assert response.status_code == 200
    assert response.json() == {
        "total_incidents": 4,
        "verified_prs_opened": 2,
        "prs_merged": 2,
        "prs_rejected": 2,
        "acceptance_rate_pct": 50.0,
        "median_time_to_pr_sec": 200.0,
        "avg_cost_usd": 0.015,
    }


async def test_organization_settings_view_and_zero_prompt_toggle(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    async with session_factory() as session:
        org = Organization(
            name="Settings Org",
            plan="team",
            monthly_run_limit=40,
            zero_prompt_logging=False,
        )
        session.add(org)
        await session.flush()
        session.add(
            Repository(
                org_id=org.id,
                full_name="acme/payments",
                default_branch="main",
                language="python",
            )
        )
        incident = Incident(
            org_id=org.id,
            source="manual",
            title="This month incident",
            status=IncidentStatus.QUEUED.value,
        )
        session.add(incident)
        await session.flush()
        session.add(
            UsageLedger(
                org_id=org.id,
                incident_id=incident.id,
                event_type="llm_call",
                provider="openai",
                model="gpt-4o-mini",
                prompt_tokens=10,
                completion_tokens=5,
                cost_usd=0.01,
                billing_period=datetime.now(UTC).strftime("%Y-%m"),
            )
        )
        await session.commit()

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        view = await client.get("/organization")
        toggled = await client.patch("/organization", json={"zero_prompt_logging": True})

    assert view.status_code == 200
    body = view.json()
    assert body["organization"]["name"] == "Settings Org"
    assert body["organization"]["plan"] == "team"
    assert body["organization"]["monthly_run_limit"] == 40
    assert body["organization"]["zero_prompt_logging"] is False
    assert body["role"] == "admin"
    assert body["llm_model"]
    assert body["sandbox_provider"] in {"docker", "daytona"}
    assert body["repositories"][0]["full_name"] == "acme/payments"
    assert body["runs_used"] == 1
    assert len(body["billing_period"]) == 7
    assert {"llm", "github_app", "sentry"} <= set(body["integrations"])
    serialized = json.dumps(body).lower()
    assert "api_key" not in serialized
    assert "secret" not in serialized

    assert toggled.status_code == 200
    assert toggled.json()["organization"]["zero_prompt_logging"] is True


async def test_get_incidents_filters_by_org_and_detail_returns_timeline(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    now = datetime.now(UTC)
    async with session_factory() as session:
        org_a = Organization(name="Org A", plan="team", created_at=now - timedelta(minutes=5))
        org_b = Organization(name="Org B", plan="team", created_at=now - timedelta(minutes=1))
        session.add_all([org_a, org_b])
        await session.flush()
        incident_a = Incident(
            org_id=org_a.id, source="manual", title="Org A incident", status="queued"
        )
        incident_b = Incident(
            org_id=org_b.id, source="manual", title="Org B incident", status="queued"
        )
        session.add_all([incident_a, incident_b])
        await session.flush()
        session.add(
            TimelineEvent(
                incident_id=incident_a.id,
                stage="ingest",
                event_type=TimelineEventType.STAGE_START.value,
                actor="orchestrator",
                message="Ingest started",
            )
        )
        await session.commit()
        incident_a_id, incident_b_id = incident_a.id, incident_b.id

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        listing = await client.get("/incidents", params={"limit": 10, "offset": 0})
        detail = await client.get(f"/incidents/{incident_a_id}")
        forbidden_detail = await client.get(f"/incidents/{incident_b_id}")

    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert body["limit"] == 10 and body["offset"] == 0
    assert [item["id"] for item in body["items"]] == [str(incident_a_id)]

    assert detail.status_code == 200
    detail_body = detail.json()
    assert detail_body["id"] == str(incident_a_id)
    assert len(detail_body["timeline"]) == 1
    assert detail_body["timeline"][0]["message"] == "Ingest started"

    # Other org's incident is never reachable through org-scoped queries.
    assert forbidden_detail.status_code == 404


async def test_stuck_queued_sweep_requeues_only_stale_queued_incidents(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    now = datetime.now(UTC)
    async with session_factory() as session:
        org = Organization(name="Sweep Org", plan="team")
        session.add(org)
        await session.flush()
        stale = Incident(
            org_id=org.id,
            source="manual",
            title="stale unclaimed",
            status=IncidentStatus.QUEUED.value,
            created_at=now - timedelta(seconds=120),
            enqueued_at=None,
        )
        stale_enqueued = Incident(
            org_id=org.id,
            source="manual",
            title="stale but recently enqueued",
            status=IncidentStatus.QUEUED.value,
            created_at=now - timedelta(seconds=180),
            enqueued_at=now - timedelta(seconds=10),
        )
        fresh = Incident(
            org_id=org.id,
            source="manual",
            title="fresh",
            status=IncidentStatus.QUEUED.value,
            created_at=now - timedelta(seconds=5),
        )
        diagnosing = Incident(
            org_id=org.id,
            source="manual",
            title="already running",
            status=IncidentStatus.DIAGNOSING.value,
            created_at=now - timedelta(seconds=300),
        )
        session.add_all([stale, stale_enqueued, fresh, diagnosing])
        await session.commit()
        stale_id = stale.id

    async with session_factory() as session:
        found = await find_stuck_queued_incidents(session, now=now, threshold_seconds=60)
        assert found == [stale_id]

    requeued_ids: list[UUID] = []

    async def recording_enqueue(incident_id: UUID) -> bool:
        requeued_ids.append(incident_id)
        return True

    count = await reconcile_stuck_incidents(
        session_factory=session_factory,
        enqueue_fn=recording_enqueue,
        now=now,
        threshold_seconds=60,
    )
    assert count == 1
    assert requeued_ids == [stale_id]

    async with session_factory() as session:
        refreshed = (
            await session.execute(select(Incident).where(Incident.id == stale_id))
        ).scalar_one()
        assert refreshed.enqueued_at is not None
        # Running/queued-but-recent incidents are untouched.
        diagnosing_row = (
            await session.execute(select(Incident).where(Incident.title == "already running"))
        ).scalar_one()
        assert diagnosing_row.enqueued_at is None

    # A failed enqueue clears the claim so the next sweep can retry immediately.
    async with session_factory() as session:
        second_stale = Incident(
            org_id=org.id,
            source="manual",
            title="second stale",
            status=IncidentStatus.QUEUED.value,
            created_at=now - timedelta(seconds=120),
            enqueued_at=None,
        )
        session.add(second_stale)
        await session.commit()
        second_id = second_stale.id

    async def failing_enqueue(_incident_id: UUID) -> bool:
        return False

    failed_count = await reconcile_stuck_incidents(
        session_factory=session_factory,
        enqueue_fn=failing_enqueue,
        now=now + timedelta(seconds=1),
        threshold_seconds=60,
    )
    assert failed_count == 0
    async with session_factory() as session:
        second_row = (
            await session.execute(select(Incident).where(Incident.id == second_id))
        ).scalar_one()
        assert second_row.enqueued_at is None


class _FakeArqPool:
    def __init__(self) -> None:
        self.enqueued: list[tuple[Any, tuple[Any, ...], dict[str, Any]]] = []
        self.closed = False

    async def enqueue_job(self, function: str, *args: Any, **kwargs: Any) -> Any:
        self.enqueued.append((function, args, kwargs))
        return {"job_id": kwargs.get("_job_id")}

    async def aclose(self) -> None:
        self.closed = True


def _install_fake_create_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> list[_FakeArqPool]:
    """Replace ``app.worker.create_pool`` with an async factory that records pools.

    ``arq.connections.create_pool`` is a coroutine function; the fake body only
    runs when awaited, so a populated pool list proves it was actually awaited.
    """

    pools: list[_FakeArqPool] = []

    async def fake_create_pool(settings: Any, *, retry: int = 0) -> _FakeArqPool:
        del settings, retry
        pool = _FakeArqPool()
        pools.append(pool)
        return pool

    monkeypatch.setattr("app.worker.create_pool", fake_create_pool)
    return pools


def _runtime_warnings(recwarn: Any) -> list[Any]:
    gc.collect()
    return [w for w in recwarn.list if issubclass(w.category, RuntimeWarning)]


async def test_enqueue_incident_awaits_create_pool_and_closes_pool(
    monkeypatch: pytest.MonkeyPatch,
    recwarn: Any,
) -> None:
    _set_env(monkeypatch, REDIS_URL="redis://localhost:6379/0")
    pools = _install_fake_create_pool(monkeypatch)
    incident_id = uuid.uuid4()

    enqueued = await enqueue_incident(incident_id)

    assert enqueued is True
    assert len(pools) == 1
    pool = pools[0]
    assert pool.closed is True
    function, args, kwargs = pool.enqueued[0]
    assert function == JOB_PROCESS_INCIDENT
    assert args == (str(incident_id),)
    assert kwargs["_job_id"].startswith(f"incident:{incident_id}:")
    assert _runtime_warnings(recwarn) == []


async def test_reconcile_stuck_queued_awaits_create_pool_and_enqueues(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    recwarn: Any,
) -> None:
    _set_env(monkeypatch, REDIS_URL="redis://localhost:6379/0")
    pools = _install_fake_create_pool(monkeypatch)
    now = datetime.now(UTC)
    async with session_factory() as session:
        org = Organization(name="Sweep Await Org", plan="team")
        session.add(org)
        await session.flush()
        stale = Incident(
            org_id=org.id,
            source="manual",
            title="stale stuck",
            status=IncidentStatus.QUEUED.value,
            created_at=now - timedelta(seconds=120),
            enqueued_at=None,
        )
        session.add(stale)
        await session.commit()
        stale_id = stale.id

    count = await reconcile_stuck_incidents(
        session_factory=session_factory,
        now=now,
        threshold_seconds=60,
    )

    assert count == 1
    assert len(pools) == 1
    pool = pools[0]
    assert pool.closed is True
    assert pool.enqueued[0][0] == JOB_PROCESS_INCIDENT
    assert pool.enqueued[0][1] == (str(stale_id),)
    async with session_factory() as session:
        refreshed = (
            await session.execute(select(Incident).where(Incident.id == stale_id))
        ).scalar_one()
        assert refreshed.enqueued_at is not None
    assert _runtime_warnings(recwarn) == []


async def test_post_incidents_awaits_create_pool_and_returns_enqueued_true(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    recwarn: Any,
) -> None:
    _set_env(
        monkeypatch,
        SENTINELOS_ENV="local",
        SENTINELOS_AUTH_ENABLED="false",
        REDIS_URL="redis://localhost:6379/0",
    )
    pools = _install_fake_create_pool(monkeypatch)
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incidents",
            json={"title": "Enqueue await regression"},
        )

    assert response.status_code == 202
    body = response.json()
    assert body["enqueued"] is True
    assert len(pools) == 1
    pool = pools[0]
    assert pool.closed is True
    function, args, kwargs = pool.enqueued[0]
    assert function == JOB_PROCESS_INCIDENT
    assert args == (body["incident_id"],)
    assert kwargs["_job_id"].startswith(f"incident:{body['incident_id']}:")
    async with session_factory() as session:
        incident = (
            await session.execute(select(Incident).where(Incident.id == UUID(body["incident_id"])))
        ).scalar_one()
        assert incident.enqueued_at is not None
    assert _runtime_warnings(recwarn) == []


# ===========================================================================
# WebSocket ticket auth / replay
# ===========================================================================
async def test_ws_ticket_issue_single_use_and_persisted_timeline_replay(
    session_factory: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    async with session_factory() as session:
        org = Organization(name="WS Org", plan="team")
        session.add(org)
        await session.flush()
        incident = Incident(
            org_id=org.id,
            source="manual",
            title="WS replay incident",
            status=IncidentStatus.AWAITING_APPROVAL.value,
        )
        session.add(incident)
        await session.flush()
        session.add_all(
            [
                TimelineEvent(
                    incident_id=incident.id,
                    stage="ingest",
                    event_type=TimelineEventType.STAGE_START.value,
                    actor="orchestrator",
                    message="first persisted event",
                    created_at=datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC),
                ),
                TimelineEvent(
                    incident_id=incident.id,
                    stage="validate",
                    event_type=TimelineEventType.STAGE_RESULT.value,
                    actor="orchestrator",
                    message="second persisted event",
                    created_at=datetime(2026, 1, 1, 0, 0, 2, tzinfo=UTC),
                ),
            ]
        )
        await session.commit()
        incident_id = incident.id

    # TestClient runs its own event loop/thread; release pooled connections so the
    # SQLite engine reconnects inside that loop.
    await engine.dispose()

    app = _build_test_app(session_factory)
    with TestClient(app) as client:
        ticket_response = client.post(f"/incidents/{incident_id}/ws-ticket")
        assert ticket_response.status_code == 200
        ticket_body = ticket_response.json()
        assert ticket_body["expires_in"] == 30
        assert ticket_body["incident_id"] == str(incident_id)
        ticket = ticket_body["ticket"]

        with client.websocket_connect(f"/ws/incidents/replay?ticket={ticket}") as websocket:
            frames: list[dict[str, Any]] = []
            while True:
                frame = websocket.receive_json()
                frames.append(frame)
                if frame["type"] in {"stream_end", "error"}:
                    break

        assert [frame["type"] for frame in frames] == [
            "timeline_event",
            "timeline_event",
            "stream_end",
        ]
        assert [frame["event"]["message"] for frame in frames[:2]] == [
            "first persisted event",
            "second persisted event",
        ]
        assert frames[0]["event"]["stage"] == "ingest"
        assert frames[2]["incident_id"] == str(incident_id)
        assert frames[2]["status"] == IncidentStatus.AWAITING_APPROVAL.value
        assert frames[2]["event_count"] == 2

        # Reusing the single-use ticket is rejected cleanly.
        with client.websocket_connect(f"/ws/incidents/replay?ticket={ticket}") as websocket:
            reused = websocket.receive_json()
        assert reused["type"] == "error"
        assert reused["code"] == "invalid_ticket"

        # Invalid and missing tickets are rejected cleanly.
        for url in (
            "/ws/incidents/replay?ticket=not-a-real-ticket",
            "/ws/incidents/replay",
        ):
            with client.websocket_connect(url) as websocket:
                error_frame = websocket.receive_json()
            assert error_frame["type"] == "error"
            assert error_frame["code"] == "invalid_ticket"


async def test_ws_ticket_cannot_replay_another_incident(
    session_factory: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    ticket = None
    other_incident_id = uuid.uuid4()
    async with session_factory() as session:
        org = Organization(name="WS Org 2", plan="team")
        session.add(org)
        await session.flush()
        incident = Incident(org_id=org.id, source="manual", title="Ticket target", status="queued")
        other = Incident(org_id=org.id, source="manual", title="Other incident", status="queued")
        session.add_all([incident, other])
        await session.commit()
        target_id = incident.id
        other_incident_id = other.id
    await engine.dispose()

    app = _build_test_app(session_factory)
    with TestClient(app) as client:
        response = client.post(f"/incidents/{target_id}/ws-ticket")
        assert response.status_code == 200
        ticket = response.json()["ticket"]
        # Ticket is bound to target_id; replaying another incident still only uses
        # the ticket's bound incident, never a caller-supplied id.
        with client.websocket_connect(
            f"/ws/incidents/replay?ticket={ticket}&incident_id={other_incident_id}"
        ) as websocket:
            frame = websocket.receive_json()
            assert frame["type"] == "stream_end"
            assert frame["incident_id"] == str(target_id)
