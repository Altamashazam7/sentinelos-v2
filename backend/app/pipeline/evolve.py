"""Architecture evolution analysis (``POST /incident/evolve``).

Builds a bounded, scrubbed context from three read-only sources:

1. A safe repository inventory (paths, extension counts, dependency manifests).
2. Recent Git history and file churn.
3. Recurring repository incident memories (``repo_memory``).

The compact context is sent through :meth:`LLMRouter.complete_json` to produce a
strictly validated :class:`EvolveReport` with architecture risks, refactoring
mini-RFCs and cost notes. No repository mutation or sandbox execution occurs.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Organization, RepoMemory, Repository
from app.schemas import EvolveReport
from app.security import scrub_payload, scrub_text
from app.services.llm_router import LLMResult, LLMRouter
from app.services.repository import (
    SKIP_DIR_NAMES,
    GitCommandError,
    RepositoryError,
    get_dependency_manifest,
    get_recent_commits,
    resolve_checkout_path,
)

EVOLVE_TASK = "evolve"
MAX_INVENTORY_FILES = 250
MAX_CHURN_FILES = 15
MAX_RECENT_COMMITS = 20
MAX_MEMORY_ROWS = 50
MAX_MEMORY_SUMMARY_ROWS = 20
MAX_CONTEXT_CHARS = 14_000
MAX_FILE_PATH_CHARS = 300
MAX_FEEDBACK_CHARS = 500
MAX_MANIFEST_CHARS = 4_000

EVOLVE_SYSTEM_PROMPT = """You are SentinelOS, a principal software architect reviewing a repository.
You receive a compact, scrubbed context with:
1. Repository inventory (bounded file list, extension counts, dependency manifests).
2. Recent Git history and file churn.
3. Recurring incident memories / rejected or merged patches (may be empty).
4. An optional human focus area.

Return ONLY a single JSON object matching this schema with no extra keys:
{
  "summary": "concise architecture assessment (1-2000 chars)",
  "architecture_risks": [
    {
      "title": "short risk title (1-200 chars)",
      "severity": "low" | "medium" | "high" | "critical",
      "summary": "evidence-based risk summary (1-2000 chars)",
      "evidence_refs": ["short refs to files, commits or memories used"]
    }
  ],
  "mini_rfcs": [
    {
      "title": "short RFC title (1-200 chars)",
      "rationale": "why this change matters (1-2000 chars)",
      "proposed_change": "concrete refactoring plan (1-4000 chars)",
      "risk": "low" | "medium" | "high",
      "estimated_effort": "S" | "M" | "L" | "XL"
    }
  ],
  "cost_notes": ["short notes on operational/cloud complexity or savings"]
}

Rules:
- Ground every risk in the provided inventory, churn or incident memory.
- Never invent files, commits, metrics or incidents that are not in the context.
- Prioritize the highest-impact risks first; keep the list within the requested cap.
- Return at most 10 mini_rfcs and at most 20 cost_notes.
- Do not include markdown fences, commentary or extra keys."""


@dataclass(frozen=True, slots=True)
class RepositoryInventory:
    """Bounded, read-only view of the files inside a checkout."""

    files: tuple[str, ...]
    extension_counts: dict[str, int]
    total_files: int
    truncated: bool
    dependency_manifests: dict[str, str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "files": list(self.files),
            "extension_counts": dict(self.extension_counts),
            "total_files": self.total_files,
            "truncated": self.truncated,
            "dependency_manifests": dict(self.dependency_manifests),
        }


@dataclass(frozen=True, slots=True)
class EvolveResult:
    """Validated EvolveReport plus routing metadata."""

    report: EvolveReport
    llm: LLMResult[EvolveReport]


def collect_repository_inventory(
    checkout: str | Path,
    *,
    repository_root: str | Path | None = None,
    max_files: int = MAX_INVENTORY_FILES,
    max_manifest_chars: int = MAX_MANIFEST_CHARS,
) -> RepositoryInventory:
    """Walk a checkout safely without following symlinks or reading binaries."""

    if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1:
        raise ValueError("max_files must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    files: list[str] = []
    extension_counts: Counter[str] = Counter()
    total_files = 0
    truncated = False

    for current_root, dirnames, filenames in os.walk(
        checkout_resolved, topdown=True, followlinks=False
    ):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in SKIP_DIR_NAMES:
                continue
            candidate_dir = current_path / dirname
            try:
                resolved_dir = candidate_dir.resolve()
            except OSError:
                continue
            if not resolved_dir.is_relative_to(checkout_resolved):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if filename in {".DS_Store"}:
                continue
            candidate = current_path / filename
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(checkout_resolved):
                continue
            if not resolved.is_file():
                continue
            total_files += 1
            rel_path = candidate.relative_to(checkout_resolved).as_posix()
            extension = Path(filename).suffix.lower() or "<none>"
            extension_counts[extension] += 1
            if len(files) < max_files:
                files.append(scrub_text(rel_path)[:MAX_FILE_PATH_CHARS])
            else:
                truncated = True

    manifests: dict[str, str] = {}
    try:
        raw_manifests = get_dependency_manifest(
            checkout_resolved,
            max_chars=max_manifest_chars,
            repository_root=repository_root,
        )
    except RepositoryError:
        raw_manifests = {}
    for name, content in raw_manifests.items():
        manifests[name] = scrub_text(content)[:max_manifest_chars]

    return RepositoryInventory(
        files=tuple(files),
        extension_counts=dict(
            sorted(extension_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        total_files=total_files,
        truncated=truncated,
        dependency_manifests=manifests,
    )


def collect_git_churn(
    checkout: str | Path,
    *,
    repository_root: str | Path | None = None,
    limit: int = MAX_RECENT_COMMITS,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return scrubbed recent commits and ranked file churn counts."""

    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    try:
        commits = get_recent_commits(
            checkout_resolved,
            limit=limit,
            repository_root=repository_root,
        )
    except GitCommandError:
        return [], []

    recent: list[dict[str, Any]] = []
    churn: Counter[str] = Counter()
    for commit in commits:
        recent.append(
            {
                "short_sha": scrub_text(commit.short_sha)[:40],
                "date": commit.date,
                "subject": scrub_text(commit.subject)[:300],
                "files": [scrub_text(path)[:MAX_FILE_PATH_CHARS] for path in commit.files[:20]],
            }
        )
        for path in commit.files:
            churn[scrub_text(path)[:MAX_FILE_PATH_CHARS]] += 1
    churn_rows = [
        {"path": path, "commits": count}
        for path, count in sorted(churn.items(), key=lambda item: (-item[1], item[0]))[
            :MAX_CHURN_FILES
        ]
    ]
    return recent, churn_rows


async def collect_memory_failures(
    db: AsyncSession,
    *,
    repo_id: UUID,
    limit: int = MAX_MEMORY_ROWS,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return recent scrubbed memories and recurring error signature counts."""

    rows = list(
        (
            await db.execute(
                select(RepoMemory)
                .where(RepoMemory.repo_id == repo_id)
                .order_by(RepoMemory.created_at.desc(), RepoMemory.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    signature_counts: Counter[str] = Counter()
    memories: list[dict[str, Any]] = []
    for row in rows:
        signature = scrub_text(row.error_signature or "")[:512]
        if signature:
            signature_counts[signature] += 1
        memories.append(
            {
                "error_signature": signature,
                "root_cause_summary": scrub_text(row.root_cause_summary or "")[:800],
                "patch_summary": scrub_text(row.patch_summary or "")[:800],
                "outcome": row.outcome,
                "feedback_reason": scrub_text(row.feedback_reason or "")[:MAX_FEEDBACK_CHARS]
                or None,
            }
        )
    recurring = [
        {"error_signature": signature, "count": count}
        for signature, count in sorted(
            signature_counts.items(), key=lambda item: (-item[1], item[0])
        )
        if count >= 2
    ]
    return memories[:MAX_MEMORY_SUMMARY_ROWS], recurring


def build_evolve_context(
    *,
    repository: Repository,
    inventory: RepositoryInventory,
    recent_commits: Sequence[dict[str, Any]],
    churn: Sequence[dict[str, Any]],
    memory_failures: Sequence[dict[str, Any]],
    recurring_failures: Sequence[dict[str, Any]],
    focus: str | None,
) -> str:
    """Render the scrubbed, bounded JSON context passed to the LLM."""

    context = {
        "repository": {
            "full_name": scrub_text(repository.full_name)[:200],
            "default_branch": scrub_text(repository.default_branch or "")[:120],
            "language": repository.language,
            "test_command": scrub_text(repository.test_command or "")[:300],
        },
        "focus": scrub_text(focus or "").strip()[:500] or None,
        "inventory": inventory.as_dict(),
        "recent_commits": list(recent_commits[:MAX_RECENT_COMMITS]),
        "file_churn": list(churn[:MAX_CHURN_FILES]),
        "memory_failures": list(memory_failures[:MAX_MEMORY_SUMMARY_ROWS]),
        "recurring_failures": list(recurring_failures),
    }
    scrubbed = scrub_payload(context)
    rendered = json.dumps(scrubbed, ensure_ascii=False, separators=(",", ":"))
    if len(rendered) > MAX_CONTEXT_CHARS:
        rendered = rendered[:MAX_CONTEXT_CHARS] + "...[context truncated]"
    return scrub_text(rendered)


def build_evolve_user_prompt(context_json: str, *, max_risks: int) -> str:
    return (
        f"Analyze this repository context and return at most {max_risks} architecture risks.\n\n"
        f"Repository context (JSON):\n{context_json}\n\n"
        "Return the EvolveReport JSON object now."
    )


async def evolve_repository(
    *,
    db: AsyncSession,
    repository: Repository,
    org: Organization,
    checkout: str | Path,
    repository_root: str | Path | None = None,
    focus: str | None = None,
    max_risks: int = 5,
    router: LLMRouter | None = None,
) -> EvolveResult:
    """Run architecture evolution analysis for one org-scoped repository."""

    inventory = collect_repository_inventory(checkout, repository_root=repository_root)
    recent_commits, churn = collect_git_churn(checkout, repository_root=repository_root)
    memory_failures, recurring = await collect_memory_failures(db, repo_id=repository.id)
    context_json = build_evolve_context(
        repository=repository,
        inventory=inventory,
        recent_commits=recent_commits,
        churn=churn,
        memory_failures=memory_failures,
        recurring_failures=recurring,
        focus=focus,
    )
    active_router = router if router is not None else LLMRouter()
    result = await active_router.complete_json(
        EVOLVE_TASK,
        EVOLVE_SYSTEM_PROMPT,
        build_evolve_user_prompt(context_json, max_risks=max_risks),
        EvolveReport,
        org,
        None,
    )
    report = result.data
    if len(report.architecture_risks) > max_risks:
        report = report.model_copy(
            update={"architecture_risks": report.architecture_risks[:max_risks]}
        )
    return EvolveResult(report=report, llm=result)


__all__: Sequence[str] = (
    "EVOLVE_SYSTEM_PROMPT",
    "EVOLVE_TASK",
    "EvolveResult",
    "RepositoryInventory",
    "build_evolve_context",
    "build_evolve_user_prompt",
    "collect_git_churn",
    "collect_memory_failures",
    "collect_repository_inventory",
    "evolve_repository",
)
