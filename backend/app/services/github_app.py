"""GitHub App authentication, pull requests, triage comments and feedback sync.

Hard rules enforced here:

* GitHub App JWTs are signed with ``RS256`` using ``GITHUB_APP_ID`` and
  ``GITHUB_APP_PRIVATE_KEY`` and exchanged for repository-scoped, minimally
  permissioned installation tokens.
* ``GITHUB_TOKEN`` is accepted **only** when ``SENTINELOS_ENV=local``. In
  production a missing GitHub App credential fails cleanly as ``UNAVAILABLE``.
* Pull request bodies and triage comments are scrubbed of secrets/PII **before**
  any truncation or posting.
* Pull requests are never auto-merged (this module exposes no merge operation);
  merge/close/review-rejection feedback is written back into ``repo_memory``.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
import jwt
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import MemoryOutcome, RepoMemory
from app.security import scrub_text
from app.services.memory import store_memory
from app.services.repository import validate_git_ref
from app.settings import Settings, get_settings

GITHUB_API_BASE_URL = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
GITHUB_ACCEPT = "application/vnd.github+json"
GITHUB_APP_JWT_TTL_SECONDS = 540
GITHUB_APP_JWT_CLOCK_SKEW_SECONDS = 60
GITHUB_HTTP_TIMEOUT_SECONDS = 30.0
MAX_PR_TITLE_CHARS = 256
MAX_PR_BODY_CHARS = 60_000
MAX_COMMENT_CHARS = 60_000
MAX_LOG_EXCERPT_CHARS = 12_000
MAX_FEEDBACK_REASON_CHARS = 2_000
MAX_FAILED_JOBS_TO_FETCH = 3
GITHUB_LOG_TIMEOUT_SECONDS = 20.0
MAX_LOG_REDIRECTS = 3
MAX_JOB_LOG_DOWNLOAD_BYTES = 1_000_000
MAX_JOB_LOG_TAIL_BYTES = 100_000
JOB_LOG_CHUNK_BYTES = 16_384
_LOG_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_FORBIDDEN_BRANCHES = frozenset({"main", "master"})
WORKTREE_BRANCH_PREFIX_FOR_GITHUB = "sentinelos/fix-"
_REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PR_PERMISSIONS: dict[str, str] = {"contents": "write", "pull_requests": "write"}
_PUSH_PERMISSIONS: dict[str, str] = {"contents": "write"}
_COMMENT_PERMISSIONS: dict[str, str] = {"issues": "write"}
_ACTIONS_READ_PERMISSIONS: dict[str, str] = {"actions": "read"}


class GitHubError(RuntimeError):
    """Base class for GitHub service failures."""


class GitHubUnavailableError(GitHubError):
    """GitHub credentials/API are missing or unreachable (clean ``UNAVAILABLE``)."""


class GitHubValidationError(GitHubError, ValueError):
    """Invalid arguments were supplied to a GitHub operation."""


@dataclass(frozen=True, slots=True)
class PullRequestResult:
    html_url: str
    number: int
    api_url: str = ""
    state: str = "open"


@dataclass(frozen=True, slots=True)
class CommentResult:
    id: int
    html_url: str = ""


def _csv_placeholder_truncate(text: str, limit: int) -> str:
    """Head+tail truncation by characters with an explicit marker."""

    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    marker = "\n...[truncated]...\n"
    if limit <= len(marker):
        return text[:limit]
    budget = limit - len(marker)
    head = budget // 2
    tail = budget - head
    return text[:head] + marker + (text[-tail:] if tail > 0 else "")


def _scrub_and_limit(text: Any, limit: int) -> str:
    """Scrub secrets/PII first, then bound the result (never truncate first)."""

    raw = "" if text is None else str(text)
    cleaned = scrub_text(raw)
    return _csv_placeholder_truncate(cleaned, limit)


def _validate_repo_full_name(full_name: str) -> str:
    if not isinstance(full_name, str) or not _REPO_FULL_NAME_RE.fullmatch(full_name.strip()):
        raise GitHubValidationError("repository full_name must be 'owner/repo'")
    return full_name.strip()


def _normalize_private_key(private_key: str) -> str:
    value = (private_key or "").strip()
    if "\\n" in value and "-----BEGIN" in value:
        value = value.replace("\\n", "\n")
    return value


def build_github_app_jwt(
    app_id: str,
    private_key: str,
    *,
    now: float | None = None,
    ttl_seconds: int = GITHUB_APP_JWT_TTL_SECONDS,
) -> str:
    """Build the short-lived RS256 GitHub App JWT (never logged)."""

    clean_app_id = (app_id or "").strip()
    key = _normalize_private_key(private_key)
    if not clean_app_id or not key:
        raise GitHubUnavailableError(
            "GitHub App is UNAVAILABLE: GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are required"
        )
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or ttl_seconds < 1:
        raise ValueError("ttl_seconds must be a positive integer")
    if ttl_seconds > GITHUB_APP_JWT_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be <= {GITHUB_APP_JWT_TTL_SECONDS}")
    issued = int(time.time() if now is None else now)
    payload = {
        "iat": issued - GITHUB_APP_JWT_CLOCK_SKEW_SECONDS,
        "exp": issued + ttl_seconds,
        "iss": clean_app_id,
    }
    try:
        token = jwt.encode(payload, key, algorithm="RS256")
    except Exception as exc:
        raise GitHubUnavailableError(
            "GitHub App is UNAVAILABLE: GITHUB_APP_PRIVATE_KEY could not sign an RS256 JWT"
        ) from exc
    return token if isinstance(token, str) else token.decode("ascii")


def build_installation_clone_url(repo_full_name: str, token: str) -> str:
    """Build an authenticated HTTPS Git URL. Contains a secret; never log it."""

    full_name = _validate_repo_full_name(repo_full_name)
    if not isinstance(token, str) or not token.strip():
        raise GitHubUnavailableError("GitHub App is UNAVAILABLE: installation token is empty")
    encoded = quote(token.strip(), safe="")
    return f"https://x-access-token:{encoded}@github.com/{full_name}.git"


class GitHubAppClient:
    """Async GitHub App client with repository-scoped installation tokens."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.AsyncClient | None = None,
        api_base_url: str = GITHUB_API_BASE_URL,
        timeout_seconds: float = GITHUB_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self.settings = settings or get_settings()
        self.api_base_url = api_base_url.rstrip("/")
        self.timeout_seconds = float(timeout_seconds)
        self._injected_client = http_client
        self._http: httpx.AsyncClient | None = http_client
        self._token_cache: dict[tuple[Any, ...], tuple[str, float]] = {}
        self._installation_id_cache: dict[str, int] = {}

    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=self.timeout_seconds,
                follow_redirects=False,
                headers={
                    "Accept": GITHUB_ACCEPT,
                    "X-GitHub-Api-Version": GITHUB_API_VERSION,
                    "User-Agent": "SentinelOS",
                },
            )
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and self._injected_client is None:
            await self._http.aclose()
        if self._injected_client is None:
            self._http = None

    def _local_fallback_token(self) -> str | None:
        if self.settings.sentinelos_env != "local":
            return None
        token = self.settings.github_token.get_secret_value().strip()
        return token or None

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        token: str,
        json_body: Mapping[str, Any] | None = None,
        expected_statuses: tuple[int, ...] = (200, 201),
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": GITHUB_ACCEPT,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "SentinelOS",
        }
        try:
            response = await self._client().request(method, url, headers=headers, json=json_body)
        except httpx.HTTPError as exc:
            raise GitHubUnavailableError(
                f"GitHub API is UNAVAILABLE: {type(exc).__name__}"
            ) from exc
        if response.status_code not in expected_statuses:
            detail = _scrub_and_limit(response.text or "", 500)
            raise GitHubUnavailableError(
                f"GitHub API request failed with HTTP {response.status_code}"
                + (f": {detail}" if detail else "")
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise GitHubUnavailableError("GitHub API returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise GitHubUnavailableError("GitHub API returned an unexpected response")
        return data

    async def resolve_repository_installation_id(self, repo_full_name: str) -> int:
        """Resolve the GitHub App installation id for a repository using the App JWT."""

        full_name = _validate_repo_full_name(repo_full_name)
        cache_key = full_name.lower()
        cached = self._installation_id_cache.get(cache_key)
        if cached is not None:
            return cached
        app_jwt = build_github_app_jwt(
            self.settings.github_app_id,
            self.settings.github_app_private_key.get_secret_value(),
        )
        url = f"{self.api_base_url}/repos/{full_name}/installation"
        data = await self._request_json("GET", url, token=app_jwt, expected_statuses=(200,))
        raw_installation_id = data.get("id")
        if (
            isinstance(raw_installation_id, bool)
            or not isinstance(raw_installation_id, int)
            or raw_installation_id <= 0
        ):
            raise GitHubUnavailableError(
                "GitHub App installation lookup returned an incomplete response"
            )
        self._installation_id_cache[cache_key] = raw_installation_id
        return raw_installation_id

    async def _app_token_for(
        self,
        installation_id: int | None,
        *,
        permissions: Mapping[str, str],
        repository_full_name: str | None = None,
    ) -> str:
        """Resolve a GitHub token: App installation token, else local-only fallback."""

        local = self._local_fallback_token()
        app_id = (self.settings.github_app_id or "").strip()
        private_key = self.settings.github_app_private_key.get_secret_value().strip()
        if app_id and private_key:
            if installation_id is None:
                if repository_full_name:
                    try:
                        installation_id = await self.resolve_repository_installation_id(
                            repository_full_name
                        )
                    except GitHubUnavailableError:
                        if local is not None:
                            return local
                        raise
                elif local is not None:
                    return local
                else:
                    raise GitHubUnavailableError(
                        "GitHub App is UNAVAILABLE: missing installation_id"
                    )
            return await self._installation_token(
                installation_id,
                permissions=permissions,
                repository_full_name=repository_full_name,
            )
        if local is not None:
            return local
        raise GitHubUnavailableError(
            "GitHub App is UNAVAILABLE: configure GITHUB_APP_ID/GITHUB_APP_PRIVATE_KEY "
            "(GITHUB_TOKEN fallback is allowed only when SENTINELOS_ENV=local)"
        )

    async def _installation_token(
        self,
        installation_id: int,
        *,
        permissions: Mapping[str, str],
        repository_full_name: str | None = None,
    ) -> str:
        if isinstance(installation_id, bool) or not isinstance(installation_id, int):
            raise GitHubValidationError("installation_id must be an integer")
        if installation_id <= 0:
            raise GitHubValidationError("installation_id must be positive")
        normalized_permissions = {
            str(key): str(value) for key, value in permissions.items() if value
        }
        cache_key = (
            installation_id,
            tuple(sorted(normalized_permissions.items())),
            repository_full_name or "",
        )
        now = time.time()
        cached = self._token_cache.get(cache_key)
        if cached is not None and cached[1] - 60.0 > now:
            return cached[0]

        app_jwt = build_github_app_jwt(
            self.settings.github_app_id,
            self.settings.github_app_private_key.get_secret_value(),
        )
        body: dict[str, Any] = {"permissions": normalized_permissions}
        if repository_full_name:
            repo_name = _validate_repo_full_name(repository_full_name).split("/", 1)[1]
            body["repositories"] = [repo_name]
        url = f"{self.api_base_url}/app/installations/{installation_id}/access_tokens"
        data = await self._request_json(
            "POST",
            url,
            token=app_jwt,
            json_body=body,
            expected_statuses=(200, 201),
        )
        access_token = data.get("token") or data.get("access_token")
        if not isinstance(access_token, str) or not access_token.strip():
            raise GitHubUnavailableError(
                "GitHub App is UNAVAILABLE: installation token response was incomplete"
            )
        expires_at = now + 3000.0
        raw_expires = data.get("expires_at")
        if isinstance(raw_expires, str) and raw_expires.strip():
            try:
                parsed = datetime.fromisoformat(raw_expires.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                expires_at = parsed.timestamp()
            except ValueError:
                expires_at = now + 3000.0
        self._token_cache[cache_key] = (access_token, expires_at)
        return access_token

    async def get_installation_token(
        self,
        *,
        repo_full_name: str,
        installation_id: int | None = None,
        permissions: Mapping[str, str] | None = None,
    ) -> str:
        """Return a short-lived token scoped for git push (never logged)."""

        full_name = _validate_repo_full_name(repo_full_name)
        return await self._app_token_for(
            installation_id,
            permissions=permissions or _PUSH_PERMISSIONS,
            repository_full_name=full_name,
        )

    async def fetch_failed_workflow_run_logs(
        self,
        *,
        repo_full_name: str,
        run_id: int,
        installation_id: int | None = None,
        max_failed_jobs: int = MAX_FAILED_JOBS_TO_FETCH,
        max_log_chars: int = MAX_JOB_LOG_TAIL_BYTES,
    ) -> str:
        """Download scrubbed logs for failed jobs of one workflow run.

        Uses an installation token with ``actions: read`` for the jobs listing and
        log download request. GitHub responds to the logs endpoint with a redirect to
        a short-lived signed URL; redirects are followed manually without forwarding
        the GitHub ``Authorization`` header, so tokens never leak cross-origin.
        Downloads are bounded and only the tail of each job log is returned.
        """

        full_name = _validate_repo_full_name(repo_full_name)
        if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
            raise GitHubValidationError("run_id must be a positive integer")
        if (
            isinstance(max_failed_jobs, bool)
            or not isinstance(max_failed_jobs, int)
            or max_failed_jobs < 1
        ):
            raise GitHubValidationError("max_failed_jobs must be a positive integer")
        if (
            isinstance(max_log_chars, bool)
            or not isinstance(max_log_chars, int)
            or max_log_chars < 1
        ):
            raise GitHubValidationError("max_log_chars must be a positive integer")

        token = await self._app_token_for(
            installation_id,
            permissions=_ACTIONS_READ_PERMISSIONS,
            repository_full_name=full_name,
        )
        jobs_url = (
            f"{self.api_base_url}/repos/{full_name}/actions/runs/{run_id}/jobs"
            "?filter=latest&per_page=100"
        )
        data = await self._request_json("GET", jobs_url, token=token, expected_statuses=(200,))
        raw_jobs = data.get("jobs")
        if not isinstance(raw_jobs, list):
            raise GitHubUnavailableError("GitHub API returned an unexpected jobs response")

        failed_job_ids: list[int] = []
        for job in raw_jobs:
            if not isinstance(job, Mapping):
                continue
            if str(job.get("conclusion") or "").strip().lower() != "failure":
                continue
            job_id = job.get("id")
            if isinstance(job_id, bool) or not isinstance(job_id, int) or job_id <= 0:
                continue
            failed_job_ids.append(job_id)
            if len(failed_job_ids) >= max_failed_jobs:
                break
        if not failed_job_ids:
            raise GitHubUnavailableError("no failed jobs")

        parts: list[str] = []
        for job_id in failed_job_ids:
            logs_url = f"{self.api_base_url}/repos/{full_name}/actions/jobs/{job_id}/logs"
            logs = await self._fetch_job_log_tail(
                token=token,
                url=logs_url,
                max_log_chars=max_log_chars,
            )
            if logs.strip():
                parts.append(logs)
        if not parts:
            raise GitHubUnavailableError("failed job logs were empty")
        return "\n\n".join(parts)

    async def _fetch_job_log_tail(
        self,
        *,
        token: str,
        url: str,
        max_log_chars: int,
    ) -> str:
        """GET one job log stream with manual, auth-stripped redirect handling."""

        client = self._client()
        timeout = min(float(self.timeout_seconds), GITHUB_LOG_TIMEOUT_SECONDS)
        headers: dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Accept": GITHUB_ACCEPT,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "SentinelOS",
        }
        current_url = url
        for redirect_count in range(MAX_LOG_REDIRECTS + 1):
            try:
                async with client.stream(
                    "GET",
                    current_url,
                    headers=headers,
                    timeout=timeout,
                    follow_redirects=False,
                ) as response:
                    status_code = response.status_code
                    if status_code in _LOG_REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            raise GitHubUnavailableError(
                                "GitHub Actions job log redirect was missing a Location header"
                            )
                        next_url = str(response.url.join(location))
                        if httpx.URL(next_url).scheme not in {"http", "https"}:
                            raise GitHubUnavailableError(
                                "GitHub Actions job log redirect used an unsupported URL scheme"
                            )
                        if redirect_count >= MAX_LOG_REDIRECTS:
                            raise GitHubUnavailableError(
                                "GitHub Actions job log download exceeded the redirect limit"
                            )
                        # The redirect target is a separate signed storage host:
                        # never forward the GitHub bearer token (or any credential).
                        headers = {"Accept": "*/*", "User-Agent": "SentinelOS"}
                        current_url = next_url
                        continue
                    if status_code != 200:
                        raise GitHubUnavailableError(
                            f"GitHub Actions job log download failed with HTTP {status_code}"
                        )

                    tail = bytearray()
                    downloaded = 0
                    async for chunk in response.aiter_bytes(chunk_size=JOB_LOG_CHUNK_BYTES):
                        if not chunk:
                            continue
                        remaining = MAX_JOB_LOG_DOWNLOAD_BYTES - downloaded
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            chunk = chunk[:remaining]
                        downloaded += len(chunk)
                        tail.extend(chunk)
                        if len(tail) > MAX_JOB_LOG_TAIL_BYTES:
                            del tail[:-MAX_JOB_LOG_TAIL_BYTES]
                        if downloaded >= MAX_JOB_LOG_DOWNLOAD_BYTES:
                            break
                    decoded = bytes(tail).decode("utf-8", errors="replace")
                    cleaned = scrub_text(decoded)
                    if len(cleaned) > max_log_chars:
                        cleaned = cleaned[-max_log_chars:]
                    return cleaned
            except GitHubUnavailableError:
                raise
            except httpx.HTTPError as exc:
                raise GitHubUnavailableError(
                    f"GitHub Actions job log download is UNAVAILABLE: {type(exc).__name__}"
                ) from exc
        raise GitHubUnavailableError("GitHub Actions job log download exceeded the redirect limit")

    async def create_pull_request(
        self,
        *,
        repo_full_name: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str,
        installation_id: int | None = None,
    ) -> PullRequestResult:
        """Open a reviewable pull request. Never merges and never force-pushes."""

        full_name = _validate_repo_full_name(repo_full_name)
        head = validate_git_ref(head_branch)
        base = validate_git_ref(base_branch)
        if not head.startswith(WORKTREE_BRANCH_PREFIX_FOR_GITHUB):
            raise GitHubValidationError(
                f"head_branch must start with {WORKTREE_BRANCH_PREFIX_FOR_GITHUB!r}"
            )
        if head in _FORBIDDEN_BRANCHES or head.lower() in _FORBIDDEN_BRANCHES:
            raise GitHubValidationError("protected branches may never be used as a PR head")
        if head == base:
            raise GitHubValidationError("head_branch and base_branch must differ")
        if not isinstance(title, str) or not title.strip():
            raise GitHubValidationError("pull request title must not be blank")
        if not isinstance(body, str):
            raise GitHubValidationError("pull request body must be a string")

        clean_title = _scrub_and_limit(title.strip(), MAX_PR_TITLE_CHARS)
        clean_body = _scrub_and_limit(body, MAX_PR_BODY_CHARS)
        token = await self._app_token_for(
            installation_id,
            permissions=_PR_PERMISSIONS,
            repository_full_name=full_name,
        )
        url = f"{self.api_base_url}/repos/{full_name}/pulls"
        data = await self._request_json(
            "POST",
            url,
            token=token,
            json_body={
                "title": clean_title,
                "head": head,
                "base": base,
                "body": clean_body,
                "draft": False,
            },
            expected_statuses=(201,),
        )
        html_url = data.get("html_url")
        number = data.get("number")
        if not isinstance(html_url, str) or not html_url.strip():
            raise GitHubUnavailableError(
                "GitHub API is UNAVAILABLE: pull request response had no html_url"
            )
        if isinstance(number, bool) or not isinstance(number, int):
            raise GitHubUnavailableError(
                "GitHub API is UNAVAILABLE: pull request response had no number"
            )
        return PullRequestResult(
            html_url=html_url.strip(),
            number=number,
            api_url=str(data.get("url") or ""),
            state=str(data.get("state") or "open"),
        )

    async def post_triage_comment(
        self,
        *,
        repo_full_name: str,
        issue_number: int,
        body: str,
        installation_id: int | None = None,
    ) -> CommentResult:
        """Post a scrubbed diagnostic triage comment instead of a noisy PR."""

        full_name = _validate_repo_full_name(repo_full_name)
        if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number <= 0:
            raise GitHubValidationError("issue_number must be a positive integer")
        if not isinstance(body, str) or not body.strip():
            raise GitHubValidationError("triage comment body must not be blank")
        clean_body = _scrub_and_limit(body.strip(), MAX_COMMENT_CHARS)
        token = await self._app_token_for(
            installation_id,
            permissions=_COMMENT_PERMISSIONS,
            repository_full_name=full_name,
        )
        url = f"{self.api_base_url}/repos/{full_name}/issues/{issue_number}/comments"
        data = await self._request_json(
            "POST",
            url,
            token=token,
            json_body={"body": clean_body},
            expected_statuses=(201,),
        )
        comment_id = data.get("id")
        if isinstance(comment_id, bool) or not isinstance(comment_id, int):
            raise GitHubUnavailableError("GitHub API is UNAVAILABLE: comment response had no id")
        return CommentResult(id=comment_id, html_url=str(data.get("html_url") or ""))


# ===========================================================================
# Scrubbed Markdown builders
# ===========================================================================
def _bool_label(value: bool | None) -> str:
    if value is True:
        return "passed"
    if value is False:
        return "failed"
    return "not recorded"


def build_pr_body(
    *,
    incident_title: str,
    root_cause: str,
    error_signature: str | None = None,
    evidence_refs: Sequence[str] = (),
    target_files: Sequence[str] = (),
    regression_test_path: str | None = None,
    red_before_pass: bool | None = None,
    green_after_pass: bool | None = None,
    existing_tests_pass: bool | None = None,
    sandbox_provider: str | None = None,
    sandbox_duration_sec: float | None = None,
    cost_usd: float = 0.0,
    diff_sha256: str = "",
    test_sha256: str = "",
    stderr_excerpt: str | None = None,
) -> str:
    """Build a structured PR body, scrubbing secrets/PII before truncation."""

    lines: list[str] = [
        "## SentinelOS diagnostic fix",
        "",
        f"**Incident:** {incident_title}",
    ]
    if error_signature:
        lines.append(f"**Error signature:** `{error_signature}`")
    lines.extend(["", "### Root cause", "", root_cause or "Not recorded"])
    if evidence_refs:
        lines.extend(["", "### Evidence references", ""])
        lines.extend(f"- {item}" for item in evidence_refs)
    if target_files:
        lines.extend(["", "### Changed files", ""])
        lines.extend(f"- `{item}`" for item in target_files)
    if regression_test_path:
        lines.append(f"- `{regression_test_path}` (regression test)")
    lines.extend(
        [
            "",
            "### Sandbox verification",
            "",
            f"- Red-before: {_bool_label(red_before_pass)}",
            f"- Green-after: {_bool_label(green_after_pass)}",
            f"- Existing tests: {_bool_label(existing_tests_pass)}",
            f"- Provider: {sandbox_provider or 'not recorded'}",
            "- Duration: "
            + (
                f"{sandbox_duration_sec:.2f}s"
                if sandbox_duration_sec is not None
                else "not recorded"
            ),
            f"- LLM cost: ${float(cost_usd or 0.0):.4f}",
            "",
            "### Approval hashes",
            "",
            f"- `diff_sha256`: `{diff_sha256}`",
            f"- `test_sha256`: `{test_sha256}`",
            "",
            "> Opened for human review by SentinelOS; this PR is never auto-merged.",
        ]
    )
    if stderr_excerpt:
        lines.extend(["", "### Sandbox stderr excerpt", "", "```text", stderr_excerpt, "```"])
    return _scrub_and_limit("\n".join(lines) + "\n", MAX_PR_BODY_CHARS)


def build_triage_comment(
    *,
    incident_title: str,
    root_cause: str | None = None,
    reason: str = "Automated validation did not pass",
    confidence: float | None = None,
    evidence_refs: Sequence[str] = (),
    failed_checks: Sequence[str] = (),
    stderr_excerpt: str | None = None,
) -> str:
    """Build a scrubbed diagnostic triage comment (used instead of a noisy PR)."""

    lines: list[str] = [
        "## SentinelOS diagnostic triage",
        "",
        f"**Incident:** {incident_title}",
        f"**Outcome:** {reason or 'Blocked'}",
    ]
    if confidence is not None:
        lines.append(f"**Confidence:** {confidence:.2f}")
    if root_cause:
        lines.extend(["", "### Root cause / evidence", "", root_cause])
    if evidence_refs:
        lines.extend(["", "### Evidence references", ""])
        lines.extend(f"- {item}" for item in evidence_refs)
    if failed_checks:
        lines.extend(["", "### Failed checks", ""])
        lines.extend(f"- {item}" for item in failed_checks)
    if stderr_excerpt:
        lines.extend(["", "### Sandbox stderr excerpt", "", "```text", stderr_excerpt, "```"])
    lines.extend(["", "> No pull request was opened. A human-reviewed fix is required."])
    return _scrub_and_limit("\n".join(lines) + "\n", MAX_COMMENT_CHARS)


# ===========================================================================
# Pull request feedback -> repo_memory
# ===========================================================================
def derive_feedback_outcome(
    *,
    merged: bool = False,
    state: str | None = None,
    review_state: str | None = None,
    action: str | None = None,
    reason: str | None = None,
) -> MemoryOutcome:
    """Map a PR merge/close/review rejection event to a memory outcome."""

    normalized_action = (action or "").strip().lower()
    normalized_state = (state or "").strip().lower()
    normalized_review = (review_state or "").strip().lower()
    if merged or normalized_action in {"merged", "merge"}:
        return MemoryOutcome.MERGED
    if normalized_review in {"changes_requested", "rejected"} or normalized_action in {
        "review_rejected",
        "rejected",
    }:
        return MemoryOutcome.REJECTED
    if normalized_state == "closed" or normalized_action in {"closed", "close"}:
        return MemoryOutcome.CLOSED
    if reason and normalized_action in {"closed", "commented"}:
        return MemoryOutcome.REJECTED
    raise GitHubValidationError(
        "PR feedback requires merged=true, state='closed', or a rejection review/action"
    )


async def sync_pull_request_feedback(
    session: AsyncSession,
    *,
    repo_id: Any,
    error_signature: str,
    root_cause_summary: str,
    patch_summary: str | None = None,
    merged: bool = False,
    state: str | None = None,
    review_state: str | None = None,
    action: str | None = None,
    reason: str | None = None,
) -> RepoMemory:
    """Persist scrubbed PR feedback into ``repo_memory`` (caller commits)."""

    outcome = derive_feedback_outcome(
        merged=merged,
        state=state,
        review_state=review_state,
        action=action,
        reason=reason,
    )
    summary = (root_cause_summary or "").strip() or "No root cause summary recorded"
    signature = (error_signature or "").strip() or "unknown-error-signature"
    feedback_reason = (reason or "").strip() or None
    if feedback_reason is None:
        if outcome is MemoryOutcome.MERGED:
            feedback_reason = "Pull request merged"
        elif outcome is MemoryOutcome.CLOSED:
            feedback_reason = "Pull request closed without merge"
        else:
            feedback_reason = review_state or action or "Pull request rejected in review"
    return await store_memory(
        session,
        repo_id=repo_id,
        error_signature=signature,
        root_cause_summary=summary,
        patch_summary=patch_summary,
        outcome=outcome,
        feedback_reason=feedback_reason[:MAX_FEEDBACK_REASON_CHARS],
    )


async def post_triage_if_needed(
    client: GitHubAppClient,
    *,
    repo_full_name: str,
    issue_number: int,
    incident_title: str,
    validation_passed: bool,
    confidence: float | None,
    confidence_threshold: float = 0.5,
    installation_id: int | None = None,
    root_cause: str | None = None,
    reason: str | None = None,
    evidence_refs: Sequence[str] = (),
    failed_checks: Sequence[str] = (),
    stderr_excerpt: str | None = None,
) -> CommentResult | None:
    """Post a triage comment when sandbox validation failed or confidence is low."""

    low_confidence = confidence is not None and confidence < confidence_threshold
    if validation_passed and not low_confidence:
        return None
    if not validation_passed:
        outcome_reason = reason or "Sandbox validation failed"
    else:
        outcome_reason = (
            reason or f"Diagnosis confidence below threshold ({confidence_threshold:.2f})"
        )
    body = build_triage_comment(
        incident_title=incident_title,
        root_cause=root_cause,
        reason=outcome_reason,
        confidence=confidence,
        evidence_refs=evidence_refs,
        failed_checks=failed_checks,
        stderr_excerpt=stderr_excerpt,
    )
    return await client.post_triage_comment(
        repo_full_name=repo_full_name,
        issue_number=issue_number,
        body=body,
        installation_id=installation_id,
    )
