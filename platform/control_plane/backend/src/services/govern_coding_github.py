"""The `create_draft_pr` MCP tool for the coding pilot: one repository, drafts only.

Configuration (server side only; no argument can change any of it):

    CK_CODING_GITHUB_REPOSITORY   exact `owner/repo`, the approved synthetic repository. Unset: no tool.
    CK_CODING_GITHUB_BASE_BRANCH  default `main`
    CK_CODING_GITHUB_HEAD_PREFIX  default `pilot/`; must end with `/`
    CK_CODING_GITHUB_SECRET_ARN   Secrets Manager secret whose whole string is the GitHub token

The caller supplies an already pushed branch and the commit it expects there. The branch is
checked against that commit, a draft is opened, and the pull request is read back before success is
reported. The write is attempted once: after a timeout or an unreadable answer the pull request may
or may not exist, and a person has to look.

Failures raise `GitHubDraftPrError` with a fixed code. Provider text and the token never reach the
error, the result or the log.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import os
import re
from typing import Any, Callable, Mapping, Optional

import requests

from secure.secrets import SecretReference, resolve_secret_reference

logger = logging.getLogger(__name__)

TOOL_NAME = "create_draft_pr"
_API = "https://api.github.com"
_TIMEOUT = (5, 15)
_MAX_RESPONSE = 512 * 1024
_TITLE_MAX, _SUMMARY_MAX, _BRANCH_MAX = 120, 256, 200

_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.\.?\Z)[A-Za-z0-9._-]{1,100}\Z")
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_SECRET_ARN = re.compile(r"arn:aws[a-z-]*:secretsmanager:([a-z0-9-]+):\d{12}:secret:[A-Za-z0-9/_+=.@-]+\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{16,512}\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class GitHubDraftPrError(Exception):
    """`code` is machine-readable and carries nothing from the provider."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class DraftPrTool:
    """The fields of `govern_coding_mcp.Tool`."""

    description: str
    schema: dict[str, Any]
    run: Callable[[dict[str, Any]], Any]
    approval_required: bool = True
    #: Bound into the approval id and shown to the approver as the target.
    approval_scope: str = ""
    #: Arguments the approver is shown.
    review_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Config:
    repository: str
    base: str
    prefix: str
    secret_arn: str
    region: str


def _is_branch(name: str) -> bool:
    return (
        len(name) <= _BRANCH_MAX
        and bool(_BRANCH.match(name))
        and ".." not in name
        and not name.endswith((".", "/"))
        and all(part and not part.startswith(".") and not part.endswith(".lock") for part in name.split("/"))
    )


def _config(env: Mapping[str, str]) -> Optional[_Config]:
    repository = env.get("CK_CODING_GITHUB_REPOSITORY", "").strip()
    if not repository:
        return None
    if not _REPOSITORY.match(repository):
        raise ValueError("coding_github_repository_invalid")
    base = env.get("CK_CODING_GITHUB_BASE_BRANCH", "").strip() or "main"
    if not _is_branch(base):
        raise ValueError("coding_github_base_branch_invalid")
    prefix = env.get("CK_CODING_GITHUB_HEAD_PREFIX", "").strip() or "pilot/"
    if not prefix.endswith("/") or not _is_branch(prefix[:-1]):
        raise ValueError("coding_github_head_prefix_invalid")
    secret_arn = env.get("CK_CODING_GITHUB_SECRET_ARN", "").strip()
    match = _SECRET_ARN.match(secret_arn)
    if not match:
        raise ValueError("coding_github_secret_arn_invalid")
    return _Config(repository, base, prefix, secret_arn, match.group(1))


def _schema(config: _Config) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["title", "summary", "head", "commit_sha"],
        "properties": {
            "title": {"type": "string", "minLength": 1, "maxLength": _TITLE_MAX},
            "summary": {"type": "string", "minLength": 1, "maxLength": _SUMMARY_MAX},
            "head": {
                "type": "string", "maxLength": _BRANCH_MAX, "pattern": "^" + re.escape(config.prefix),
                "description": f"Pushed branch in {config.repository}, starting with {config.prefix}",
            },
            "commit_sha": {"type": "string", "pattern": "^[0-9a-f]{40}$", "minLength": 40, "maxLength": 40},
        },
    }


def _arguments(config: _Config, arguments: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Checked again here so the handler is safe without the schema validator in front of it."""
    if set(arguments) != {"title", "summary", "head", "commit_sha"} or not all(
        isinstance(value, str) for value in arguments.values()
    ):
        raise GitHubDraftPrError("invalid_arguments")
    title, summary = arguments["title"], arguments["summary"]
    head, sha = arguments["head"], arguments["commit_sha"]
    if not title.strip() or len(title) > _TITLE_MAX or _CONTROL.search(title):
        raise GitHubDraftPrError("invalid_arguments")
    if not summary.strip() or len(summary) > _SUMMARY_MAX:
        raise GitHubDraftPrError("invalid_arguments")
    if not head.startswith(config.prefix) or head == config.base or not _is_branch(head):
        raise GitHubDraftPrError("head_branch_not_allowed")
    if not _SHA.match(sha):
        raise GitHubDraftPrError("invalid_arguments")
    return title, summary, head, sha


def _call(http: Any, token: str, method: str, url: str, expected: int, body: Optional[dict] = None) -> tuple[int, Any]:
    """One request. `(status, json)`, with json None unless the status is `expected` and it parses.

    Status 0 means no usable answer arrived.
    """
    try:
        response = http.request(
            method, url, json=body, timeout=_TIMEOUT, allow_redirects=False, stream=True,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "coding-pilot",
            },
        )
        try:
            if response.status_code != expected:
                return response.status_code, None
            raw = bytearray()
            for chunk in response.iter_content(16 * 1024):
                raw.extend(chunk)
                if len(raw) > _MAX_RESPONSE:
                    return response.status_code, None
            return response.status_code, json.loads(bytes(raw))
        finally:
            response.close()
    except (requests.RequestException, ValueError, RecursionError) as exc:
        logger.warning("coding github request failed: %s", type(exc).__name__)
        return 0, None


def _is_requested_draft(config: _Config, pull: Any, head: str, sha: str) -> bool:
    try:
        repository = config.repository.lower()
        return (
            pull["draft"] is True
            and pull["state"] == "open"
            and type(pull["number"]) is int
            and pull["number"] > 0
            and pull["head"]["sha"] == sha
            and pull["head"]["ref"] == head
            and pull["head"]["repo"]["full_name"].lower() == repository
            and pull["base"]["ref"] == config.base
            and pull["base"]["repo"]["full_name"].lower() == repository
        )
    except (KeyError, TypeError, AttributeError):
        return False


def _create(config: _Config, http: Any, token: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    title, summary, head, sha = _arguments(config, arguments)
    repo_url = f"{_API}/repos/{config.repository}"

    # `head` passed `_is_branch`, so it holds no character that changes the URL's meaning.
    status, ref = _call(http, token, "GET", f"{repo_url}/git/ref/heads/{head}", 200)
    if status == 404:
        raise GitHubDraftPrError("head_branch_not_found")
    try:
        found = (ref["ref"], ref["object"]["type"], ref["object"]["sha"])
    except (KeyError, TypeError):
        raise GitHubDraftPrError("github_unavailable") from None
    if found != (f"refs/heads/{head}", "commit", sha):
        raise GitHubDraftPrError("head_sha_mismatch")

    status, pull = _call(http, token, "POST", f"{repo_url}/pulls", 201, {
        "title": title, "body": summary, "head": head, "base": config.base, "draft": True,
    })
    if 400 <= status < 500:
        raise GitHubDraftPrError("draft_pr_rejected")
    if pull is None:
        raise GitHubDraftPrError("draft_pr_outcome_unknown")
    # From here a pull request may exist, so no failure may suggest trying again.
    if not _is_requested_draft(config, pull, head, sha):
        raise GitHubDraftPrError("draft_pr_unverified")
    number = pull["number"]
    _, current = _call(http, token, "GET", f"{repo_url}/pulls/{number}", 200)
    if not _is_requested_draft(config, current, head, sha) or current["number"] != number:
        raise GitHubDraftPrError("draft_pr_unverified")
    return {"number": number, "url": f"https://github.com/{config.repository}/pull/{number}", "head_sha": sha}


def _resolve_token(config: _Config) -> str:
    return resolve_secret_reference(SecretReference(config.secret_arn), region=config.region)


def _session() -> requests.Session:
    session = requests.Session()
    # A netrc entry would otherwise replace the Authorization header.
    session.trust_env = False
    return session


def github_check_summary(pr_url: str, commit_sha: str) -> dict[str, Any]:
    """Read check runs for the verified commit in the configured pilot repository."""
    try:
        config = _config(os.environ)
        if not config or not _SHA.fullmatch(commit_sha) or not re.fullmatch(
            rf"https://github\.com/{re.escape(config.repository)}/pull/[1-9][0-9]*", pr_url,
        ):
            return {"state": "unavailable", "reason": "github_evidence_scope_changed"}
        token = _resolve_token(config)
        if not _TOKEN.fullmatch(token):
            return {"state": "unavailable", "reason": "github_token_unavailable"}
    except (ValueError, TypeError):
        return {"state": "unavailable", "reason": "github_evidence_scope_changed"}
    except Exception:
        return {"state": "unavailable", "reason": "github_token_unavailable"}

    with _session() as http:
        status, data = _call(
            http, token, "GET",
            f"{_API}/repos/{config.repository}/commits/{commit_sha}/check-runs?per_page=100", 200,
        )
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
        return {"state": "unavailable", "reason": "github_checks_unavailable"}
    checks = [
        {key: value[:120] for key in ("name", "status", "conclusion") if isinstance(value := row.get(key), str)}
        for row in data["check_runs"][:100] if isinstance(row, dict) and row.get("head_sha") == commit_sha
    ]
    total = data.get("total_count")
    state = "partial" if type(total) is not int or total != len(checks) else "observed" if checks else "empty"
    return {"state": state, "source": "github_checks", "commit_sha": commit_sha, "checks": checks}


def github_draft_pr_tool(
    env: Optional[Mapping[str, str]] = None,
    *,
    http: Any = None,
    resolve_token: Optional[Callable[[], str]] = None,
) -> Optional[DraftPrTool]:
    """None when no repository is configured; ValueError when the configuration is incomplete or wrong."""
    config = _config(os.environ if env is None else env)
    if config is None:
        return None

    def run(arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            _arguments(config, arguments)  # refuse before the secret is read
            try:
                token = (resolve_token or (lambda: _resolve_token(config)))()
            except Exception as exc:  # noqa: BLE001 - never carry vendor text onward
                logger.warning("coding github token unavailable: %s", type(exc).__name__)
                raise GitHubDraftPrError("github_token_unavailable") from None
            if not isinstance(token, str) or not _TOKEN.match(token):
                raise GitHubDraftPrError("github_token_unavailable")
            return _create(config, http or _session(), token, arguments)
        except GitHubDraftPrError as exc:
            logger.warning("coding draft PR not completed: %s", exc.code)
            raise

    return DraftPrTool(
        description=(
            f"Open a draft pull request in {config.repository} into {config.base} "
            "from a pushed branch at an exact commit, after operator approval."
        ),
        schema=_schema(config),
        run=run,
        approval_scope=f"{config.repository}:{config.base} ← {config.prefix}*",
        review_fields=("head", "commit_sha", "title", "summary"),
    )
