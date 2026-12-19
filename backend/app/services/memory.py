"""Repository incident memory: scrubbed storage and similarity retrieval.

Memories are always scoped to one ``repo_id``. Queries never return rows from
another repository (or rows with ``repo_id IS NULL``) and summaries are scrubbed
before they are written.

Similarity strategy:

* SQLite/local: cosine similarity over stored embeddings (plus deterministic
  lexical token-overlap similarity over ``error_signature``) computed in-process
  over repository-scoped candidates.
* PostgreSQL/Supabase: when the session dialect is ``postgresql``, ranking uses
  pgvector's cosine-distance operator (``<=>``) against the ``vector`` variant of
  ``repo_memory.embedding``, still strictly filtered by ``repo_id``.
* Every stored row receives a deterministic hashed bag-of-tokens embedding when
  the caller does not provide one, so pgvector ranking works without an external
  embedding provider. Callers may pass their own embedding vector instead.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from pgvector.sqlalchemy import Vector
from sqlalchemy import Float, bindparam, cast, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Select

from app.models import MemoryOutcome, RepoMemory
from app.security import scrub_text

EMBEDDING_DIMENSIONS = 256
MAX_ERROR_SIGNATURE_CHARS = 512
MAX_EMBEDDING_DIMENSIONS = 4096

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "at",
        "by",
        "for",
        "from",
        "in",
        "into",
        "is",
        "of",
        "on",
        "or",
        "the",
        "to",
        "with",
    }
)


# ===========================================================================
# Typed result and pure helpers
# ===========================================================================
@dataclass(frozen=True, slots=True)
class MemoryMatch:
    """A repository memory row plus its similarity components to the query."""

    memory: RepoMemory
    similarity: float
    token_similarity: float
    cosine_similarity: float | None = None


def tokenize_error_signature(text: str) -> tuple[str, ...]:
    """Deterministic lowercase tokenization used for lexical overlap and hashing."""

    scrubbed = scrub_text(text or "").lower()
    tokens = [match.group(0) for match in _TOKEN_RE.finditer(scrubbed)]
    filtered = [token for token in tokens if len(token) >= 2 and token not in _STOPWORDS]
    return tuple(filtered)


def token_similarity(left: str, right: str) -> float:
    """Dice coefficient over unique error-signature tokens (range ``0.0..1.0``)."""

    left_tokens = set(tokenize_error_signature(left))
    right_tokens = set(tokenize_error_signature(right))
    if not left_tokens or not right_tokens:
        return 0.0
    overlap = len(left_tokens & right_tokens)
    if overlap == 0:
        return 0.0
    return (2.0 * overlap) / (len(left_tokens) + len(right_tokens))


def embed_error_signature(text: str, *, dimensions: int = EMBEDDING_DIMENSIONS) -> list[float]:
    """Hash bag-of-tokens embedding (L2-normalized) with no network/model calls.

    Deterministic across processes and platforms (SHA-256 based, never Python's
    randomized ``hash()``).
    """

    if not isinstance(dimensions, int) or isinstance(dimensions, bool) or dimensions < 1:
        raise ValueError("dimensions must be a positive integer")
    if dimensions > MAX_EMBEDDING_DIMENSIONS:
        raise ValueError(f"dimensions must be <= {MAX_EMBEDDING_DIMENSIONS}")
    vector = [0.0] * dimensions
    tokens = tokenize_error_signature(text)
    if not tokens:
        return vector
    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "big") % dimensions
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[index] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0.0:
        return vector
    return [value / norm for value in vector]


def cosine_similarity(left: Sequence[float] | None, right: Sequence[float] | None) -> float | None:
    """Cosine similarity for equal-length vectors, else ``None``."""

    if left is None or right is None:
        return None
    if len(left) != len(right) or not left:
        return None
    try:
        dot = sum(float(a) * float(b) for a, b in zip(left, right, strict=True))
        left_norm = math.sqrt(sum(float(a) * float(a) for a in left))
        right_norm = math.sqrt(sum(float(b) * float(b) for b in right))
    except (TypeError, ValueError):
        return None
    if left_norm == 0.0 or right_norm == 0.0:
        return 0.0
    value = dot / (left_norm * right_norm)
    return max(-1.0, min(1.0, value))


def combine_similarity(token_score: float, cosine_score: float | None) -> float:
    """Blend lexical and vector evidence; both exact matches yield ``1.0``."""

    bounded_token = max(0.0, min(1.0, token_score))
    if cosine_score is None:
        return bounded_token
    bounded_cosine = max(0.0, min(1.0, cosine_score))
    return 0.5 * (bounded_token + bounded_cosine)


def _validate_embedding(embedding: Sequence[float]) -> list[float]:
    if isinstance(embedding, (str, bytes)) or not isinstance(embedding, Sequence):
        raise ValueError("embedding must be a sequence of finite numbers")
    if not embedding:
        raise ValueError("embedding must not be empty")
    if len(embedding) > MAX_EMBEDDING_DIMENSIONS:
        raise ValueError(f"embedding must have at most {MAX_EMBEDDING_DIMENSIONS} dimensions")
    cleaned: list[float] = []
    for value in embedding:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("embedding must contain only numbers")
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("embedding must contain only finite numbers")
        cleaned.append(numeric)
    return cleaned


def _clean_optional(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = scrub_text(text).strip()
    return cleaned or None


# ===========================================================================
# Store
# ===========================================================================
async def store_memory(
    session: AsyncSession,
    *,
    repo_id: UUID,
    error_signature: str,
    root_cause_summary: str,
    patch_summary: str | None = None,
    outcome: MemoryOutcome | str = MemoryOutcome.MERGED,
    feedback_reason: str | None = None,
    embedding: Sequence[float] | None = None,
) -> RepoMemory:
    """Scrub and persist one repository memory row.

    The caller owns the transaction (``await session.commit()``), matching the
    rest of the service layer. ``repo_id`` is mandatory: memories are never
    stored globally or without repository scoping.
    """

    if not isinstance(repo_id, UUID):
        raise ValueError("repo_id must be a UUID")
    if not isinstance(error_signature, str):
        raise ValueError("error_signature must be a string")
    signature = scrub_text(error_signature).strip()
    if not signature:
        raise ValueError("error_signature must not be blank")
    signature = signature[:MAX_ERROR_SIGNATURE_CHARS]
    summary = scrub_text(root_cause_summary or "").strip()
    if not summary:
        raise ValueError("root_cause_summary must not be blank")
    try:
        normalized_outcome = MemoryOutcome(outcome).value
    except ValueError as exc:
        raise ValueError(f"unsupported memory outcome: {outcome!r}") from exc

    vector = (
        _validate_embedding(embedding)
        if embedding is not None
        else embed_error_signature(signature)
    )
    memory = RepoMemory(
        repo_id=repo_id,
        error_signature=signature,
        root_cause_summary=summary,
        patch_summary=_clean_optional(patch_summary),
        outcome=normalized_outcome,
        feedback_reason=_clean_optional(feedback_reason),
        embedding=vector,
    )
    session.add(memory)
    await session.flush()
    return memory


# ===========================================================================
# Query
# ===========================================================================
def _dialect_name(session: AsyncSession) -> str:
    try:
        bind = session.get_bind()
    except Exception:
        return "sqlite"
    dialect = getattr(bind, "dialect", None)
    return str(getattr(dialect, "name", "sqlite") or "sqlite").lower()


def build_pgvector_cosine_statement(
    *,
    repo_id: UUID,
    embedding: Sequence[float],
    candidate_limit: int,
) -> Select[Any]:
    """Build the repository-scoped pgvector cosine-distance ranking query."""

    if not isinstance(repo_id, UUID):
        raise ValueError("repo_id must be a UUID")
    vector = _validate_embedding(embedding)
    if (
        not isinstance(candidate_limit, int)
        or isinstance(candidate_limit, bool)
        or candidate_limit < 1
    ):
        raise ValueError("candidate_limit must be a positive integer")
    query_vector = cast(
        bindparam("query_embedding", value=vector, type_=Vector()),
        Vector(),
    )
    stored_vector = cast(RepoMemory.embedding, Vector())
    distance = stored_vector.op("<=>", return_type=Float)(query_vector).label("distance")
    return (
        select(RepoMemory, distance)
        .where(RepoMemory.repo_id == repo_id, RepoMemory.embedding.is_not(None))
        .order_by(distance)
        .limit(candidate_limit)
    )


def _score_memory(
    memory: RepoMemory,
    *,
    query_signature: str,
    query_embedding: Sequence[float],
    vector_cosine: float | None = None,
) -> MemoryMatch:
    token_score = token_similarity(memory.error_signature, query_signature)
    if vector_cosine is not None:
        cosine_score: float | None = vector_cosine
    else:
        stored_embedding = memory.embedding if isinstance(memory.embedding, list) else None
        cosine_score = cosine_similarity(stored_embedding, query_embedding)
    combined = combine_similarity(token_score, cosine_score)
    return MemoryMatch(
        memory=memory,
        similarity=combined,
        token_similarity=token_score,
        cosine_similarity=cosine_score,
    )


async def _query_sqlite_candidates(
    session: AsyncSession,
    *,
    repo_id: UUID,
    query_signature: str,
    query_embedding: Sequence[float],
    candidate_limit: int,
    min_similarity: float,
    limit: int,
) -> list[MemoryMatch]:
    statement = (
        select(RepoMemory)
        .where(RepoMemory.repo_id == repo_id)
        .order_by(RepoMemory.created_at.desc(), RepoMemory.id.desc())
        .limit(candidate_limit)
    )
    result = await session.execute(statement)
    memories = list(result.scalars().all())
    matches: list[MemoryMatch] = []
    for memory in memories:
        match = _score_memory(
            memory,
            query_signature=query_signature,
            query_embedding=query_embedding,
        )
        if match.similarity >= min_similarity:
            matches.append(match)
    matches.sort(
        key=lambda item: (
            -item.similarity,
            -item.token_similarity,
            item.memory.error_signature,
            str(item.memory.id),
        )
    )
    return matches[:limit]


async def _query_postgres_candidates(
    session: AsyncSession,
    *,
    repo_id: UUID,
    query_signature: str,
    query_embedding: Sequence[float],
    candidate_limit: int,
    min_similarity: float,
    limit: int,
) -> list[MemoryMatch]:
    statement = build_pgvector_cosine_statement(
        repo_id=repo_id,
        embedding=query_embedding,
        candidate_limit=candidate_limit,
    )
    result = await session.execute(statement)
    matches: list[MemoryMatch] = []
    for row in result.all():
        memory, distance = row[0], row[1]
        try:
            cosine_score = max(0.0, min(1.0, 1.0 - float(distance)))
        except (TypeError, ValueError):
            cosine_score = 0.0
        match = _score_memory(
            memory,
            query_signature=query_signature,
            query_embedding=query_embedding,
            vector_cosine=cosine_score,
        )
        if match.similarity >= min_similarity:
            matches.append(match)
    matches.sort(
        key=lambda item: (
            -item.similarity,
            -item.token_similarity,
            item.memory.error_signature,
            str(item.memory.id),
        )
    )
    return matches[:limit]


async def query_similar_memories(
    session: AsyncSession,
    *,
    repo_id: UUID,
    error_signature: str,
    limit: int = 5,
    min_similarity: float = 0.0,
    candidate_limit: int = 200,
) -> list[MemoryMatch]:
    """Return repository-scoped memories ranked by error-signature similarity.

    ``min_similarity`` is inclusive and bounded to ``[0.0, 1.0]``. Rows belonging
    to other repositories (or ``repo_id IS NULL``) are never considered.
    """

    if not isinstance(repo_id, UUID):
        raise ValueError("repo_id must be a UUID")
    if not isinstance(error_signature, str):
        raise ValueError("error_signature must be a string")
    signature = scrub_text(error_signature).strip()[:MAX_ERROR_SIGNATURE_CHARS]
    if not signature:
        raise ValueError("error_signature must not be blank")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 50:
        raise ValueError("limit must be an integer between 1 and 50")
    if (
        not isinstance(candidate_limit, int)
        or isinstance(candidate_limit, bool)
        or candidate_limit < 1
    ):
        raise ValueError("candidate_limit must be a positive integer")
    if (
        isinstance(min_similarity, bool)
        or not isinstance(min_similarity, (int, float))
        or not math.isfinite(float(min_similarity))
        or not 0.0 <= float(min_similarity) <= 1.0
    ):
        raise ValueError("min_similarity must be between 0.0 and 1.0")
    threshold = float(min_similarity)
    effective_candidates = max(candidate_limit, limit)
    query_embedding = embed_error_signature(signature)

    if _dialect_name(session) == "postgresql":
        return await _query_postgres_candidates(
            session,
            repo_id=repo_id,
            query_signature=signature,
            query_embedding=query_embedding,
            candidate_limit=effective_candidates,
            min_similarity=threshold,
            limit=limit,
        )
    return await _query_sqlite_candidates(
        session,
        repo_id=repo_id,
        query_signature=signature,
        query_embedding=query_embedding,
        candidate_limit=effective_candidates,
        min_similarity=threshold,
        limit=limit,
    )
