"""Pipeline stage 2: root-cause diagnosis (exactly one structured LLM call).

The diagnose stage consumes the pure-code :class:`EvidenceBundle` from stage 1 plus
the top-K repository memories for the incident's repository, renders a compact
scrubbed prompt and makes a single ``llm_router.complete_json`` call returning a
strictly validated :class:`RootCauseHypothesis`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from app.models import Organization
from app.pipeline.stage_ingest import EvidenceBundle
from app.schemas import RootCauseHypothesis
from app.security import scrub_text
from app.services.llm_router import LLMResult, LLMRouter
from app.services.memory import MemoryMatch

DIAGNOSE_TASK = "diagnose"
MAX_MEMORY_MATCHES = 5
MAX_MEMORY_FIELD_CHARS = 1200
MAX_MEMORY_PROMPT_CHARS = 6000

DIAGNOSE_SYSTEM_PROMPT = """You are SentinelOS, a principal software engineer diagnosing production incidents.
You receive:
1. A compact, scrubbed evidence bundle extracted from logs, stack traces, diffs,
   failing tests, recent commits and related files.
2. Previously validated repository memories for similar incidents (may be empty).

Return ONLY a single JSON object with these exact keys and no others:
- "summary": concise root-cause explanation (1-4000 chars)
- "error_signature": stable normalized signature 3-512 chars capturing the failure class
- "target_files": non-empty list (max 20) of repo-relative POSIX paths most likely needing a fix
- "fix_plan": non-empty list (max 20) of concrete ordered steps
- "confidence": number between 0.0 and 1.0 reflecting evidence strength
- "evidence_refs": list (max 50) of short references to evidence/memories used

Rules:
- Never invent files, stack frames, commits or test results not present in the evidence.
- Prefer files where matching `symbol_definitions` or stack frames show the real `def`/`class` location in target_files, then other related_files.
- If evidence is weak or ambiguous, report a confidence below 0.5 instead of guessing.
- Do not include markdown fences, commentary or extra keys."""


@dataclass(frozen=True, slots=True)
class DiagnosisResult:
    """Validated root-cause hypothesis plus routing metadata."""

    hypothesis: RootCauseHypothesis
    llm: LLMResult[RootCauseHypothesis]
    memory_matches: tuple[MemoryMatch, ...] = ()


def render_memory_context(memory_matches: Sequence[MemoryMatch]) -> str:
    """Render scrubbed top-K memory summaries as compact JSON."""

    items: list[dict[str, object]] = []
    for match in memory_matches[:MAX_MEMORY_MATCHES]:
        memory = match.memory
        items.append(
            {
                "error_signature": scrub_text(memory.error_signature)[:512],
                "root_cause_summary": scrub_text(memory.root_cause_summary)[
                    :MAX_MEMORY_FIELD_CHARS
                ],
                "patch_summary": scrub_text(memory.patch_summary or "")[:MAX_MEMORY_FIELD_CHARS],
                "outcome": memory.outcome,
                "similarity": round(float(match.similarity), 4),
            }
        )
    rendered = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    if len(rendered) > MAX_MEMORY_PROMPT_CHARS:
        rendered = rendered[:MAX_MEMORY_PROMPT_CHARS] + "...[memory context truncated]"
    return rendered


def build_diagnosis_user_prompt(
    evidence: EvidenceBundle,
    memory_matches: Sequence[MemoryMatch] = (),
) -> str:
    """Build the scrubbed user prompt for the diagnosis call."""

    memory_context = render_memory_context(memory_matches)
    return (
        "Diagnose the following incident.\n\n"
        f"Incident evidence bundle (JSON):\n{evidence.compact_json()}\n\n"
        f"Top prior repository memories (JSON, may be empty):\n{memory_context}\n\n"
        "Return the RootCauseHypothesis JSON object now."
    )


async def diagnose(
    evidence: EvidenceBundle,
    *,
    org: Organization,
    incident_id: UUID | None = None,
    router: LLMRouter | None = None,
    memory_matches: Sequence[MemoryMatch] = (),
) -> DiagnosisResult:
    """Run the single diagnosis LLM call and return the validated hypothesis."""

    active_router = router if router is not None else LLMRouter()
    user_prompt = build_diagnosis_user_prompt(evidence, memory_matches)
    result = await active_router.complete_json(
        DIAGNOSE_TASK,
        DIAGNOSE_SYSTEM_PROMPT,
        user_prompt,
        RootCauseHypothesis,
        org,
        incident_id,
    )
    return DiagnosisResult(
        hypothesis=result.data,
        llm=result,
        memory_matches=tuple(memory_matches[:MAX_MEMORY_MATCHES]),
    )
