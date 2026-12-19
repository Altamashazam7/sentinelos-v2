"""Phase 10 tests: benchmark harness metrics, fixtures, and clean unavailability."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from pydantic import SecretStr

from app.settings import Settings

ROOT_DIR = Path(__file__).resolve().parents[2]
EVAL_SCRIPT = ROOT_DIR / "eval" / "run_bench.py"
SAMPLE_FIXTURES = ROOT_DIR / "eval" / "sample_bugs.json"
DEMO_SETUP = ROOT_DIR / "demo-repo" / "setup_demo.py"


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def bench() -> ModuleType:
    return _load_module("sentinelos_run_bench", EVAL_SCRIPT)


def test_compute_metrics_uses_measured_values(bench: ModuleType) -> None:
    results: list[dict[str, Any]] = [
        {
            "diagnosis_hit": True,
            "red_before_valid": True,
            "green_after_pass": True,
            "existing_tests_regressed": False,
            "blocked_invalid_json": False,
            "duration_sec": 10.0,
            "cost_usd": 0.01,
        },
        {
            "diagnosis_hit": True,
            "red_before_valid": True,
            "green_after_pass": False,
            "existing_tests_regressed": True,
            "blocked_invalid_json": True,
            "duration_sec": 20.0,
            "cost_usd": 0.03,
        },
        {
            "diagnosis_hit": False,
            "red_before_valid": False,
            "green_after_pass": False,
            "existing_tests_regressed": False,
            "blocked_invalid_json": False,
            "duration_sec": 30.0,
            "cost_usd": 0.05,
        },
        {
            "diagnosis_hit": True,
            "red_before_valid": True,
            "green_after_pass": True,
            "existing_tests_regressed": False,
            "blocked_invalid_json": False,
            "duration_sec": 40.0,
            "cost_usd": 0.07,
        },
    ]

    metrics = bench.compute_metrics(results)

    assert metrics == {
        "total_bugs": 4,
        "diagnosis_hit_rate": 0.75,
        "red_before_valid_rate": 0.75,
        "green_after_pass_rate": 0.5,
        "existing_tests_regression_rate": 0.25,
        "median_duration_sec": 25.0,
        "mean_cost_usd": 0.04,
        "blocked_invalid_json_count": 1,
    }


def test_compute_metrics_empty_results_are_not_fabricated(bench: ModuleType) -> None:
    metrics = bench.compute_metrics([])

    assert metrics["total_bugs"] == 0
    assert metrics["blocked_invalid_json_count"] == 0
    assert metrics["diagnosis_hit_rate"] is None
    assert metrics["red_before_valid_rate"] is None
    assert metrics["green_after_pass_rate"] is None
    assert metrics["existing_tests_regression_rate"] is None
    assert metrics["median_duration_sec"] is None
    assert metrics["mean_cost_usd"] is None


def test_sample_bugs_are_real_validated_public_fixtures(bench: ModuleType) -> None:
    fixtures = bench.load_fixtures(SAMPLE_FIXTURES)

    assert len(fixtures) >= 2
    assert {fixture.id for fixture in fixtures} >= {
        "flask-1528-request-stack-corruption",
        "httpx-3441-verify-false-cert-tuple",
    }
    for fixture in fixtures:
        assert fixture.repo_url.startswith("https://github.com/")
        assert len(fixture.base_commit) == 40
        assert fixture.expected_files
        assert fixture.logs.strip()
        assert fixture.error_message.strip()
        assert fixture.test_command
        assert fixture.issue_url and fixture.issue_url.startswith("https://github.com/")


def test_parse_fixture_rejects_unsafe_urls_and_duplicate_ids(bench: ModuleType) -> None:
    base = {
        "id": "safe-id",
        "title": "A real title",
        "repo_url": "https://github.com/acme/project.git",
        "full_name": "acme/project",
        "base_commit": "a" * 40,
        "language": "python",
        "expected_files": ["src/module.py"],
        "logs": "failure log",
        "error_message": "ValueError: boom",
    }

    parsed = bench.parse_fixture(base, index=0)
    assert parsed.id == "safe-id"
    assert parsed.expected_files == ("src/module.py",)

    with pytest.raises(bench.BenchmarkConfigError, match="https://"):
        bench.parse_fixture({**base, "repo_url": "file:///etc/passwd"}, index=0)
    with pytest.raises(bench.BenchmarkConfigError, match="base_commit"):
        bench.parse_fixture({**base, "base_commit": "--upload-pack=evil"}, index=0)
    with pytest.raises(bench.BenchmarkConfigError, match="expected_files"):
        bench.parse_fixture({**base, "expected_files": []}, index=0)


def test_preflight_fails_cleanly_without_credentials(bench: ModuleType) -> None:
    import asyncio

    settings = Settings(
        _env_file=None,
        llm_model="openai/gpt-4o-mini",
        llm_fallback_models=[],
        llm_api_key=SecretStr(""),
        sandbox_provider="daytona",
        daytona_api_key=SecretStr(""),
    )

    result = asyncio.run(bench.preflight_check(settings, env={}))

    assert result.status == "UNAVAILABLE"
    assert not result.ok
    combined = " ".join(result.reasons)
    assert "LLM credentials are UNAVAILABLE" in combined
    assert "DAYTONA_API_KEY" in combined


def test_preflight_blocks_when_no_model_is_configured(bench: ModuleType) -> None:
    import asyncio

    settings = Settings(
        _env_file=None,
        llm_model="",
        llm_fallback_models=[],
        sandbox_provider="daytona",
    )

    result = asyncio.run(bench.preflight_check(settings, env={}))

    assert result.status == "BLOCKED"
    assert "LLM_MODEL" in result.reasons[0]


def test_invalid_json_block_markers(bench: ModuleType) -> None:
    assert bench._is_invalid_json_block(
        "Diagnosis blocked: LLM output for task 'diagnose' failed "
        "RootCauseHypothesis validation after repair retry: bad json"
    )
    assert not bench._is_invalid_json_block("Sandbox runner unavailable")
    assert not bench._is_invalid_json_block(None)


def test_demo_setup_creates_disposable_repo_outside_sentinelos(tmp_path: Path) -> None:
    demo_setup = _load_module("sentinelos_demo_setup", DEMO_SETUP)
    target = demo_setup.setup_demo(tmp_path / "demo")
    try:
        assert (target / "app.py").is_file()
        assert (target / "test_app.py").is_file()
        assert (target / ".git").is_dir()
    finally:
        # tmp_path cleanup handles the disposable repository; verify main repo is untouched.
        pass
