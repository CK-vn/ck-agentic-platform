"""`create_draft_pr` against fixture responses. Nothing here reaches GitHub or AWS."""

from contextlib import nullcontext
import json

import pytest
import requests
from jsonschema import Draft202012Validator

from services import govern_coding_github as github

REPO = "synthetic-org/onboarding-api"
SHA = "a" * 40
TOKEN = "github_pat_SYNTHETIC_fixture_value"
ENV = {
    "CK_CODING_GITHUB_REPOSITORY": REPO,
    "CK_CODING_GITHUB_SECRET_ARN": "arn:aws:secretsmanager:us-east-1:111122223333:secret:ck-secure-input/github-abc123",
}
ARGS = {"title": "Validate email", "summary": "Synthetic change.", "head": "pilot/email", "commit_sha": SHA}


class Response:
    def __init__(self, status, body=None):
        self.status_code = status
        self.raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    def iter_content(self, size):
        for i in range(0, len(self.raw), size):
            yield self.raw[i:i + size]

    def close(self):
        pass


class Http:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def ref(sha=SHA, name="pilot/email", kind="commit"):
    return Response(200, {"ref": f"refs/heads/{name}", "object": {"type": kind, "sha": sha}})


def pull(status=201, **changes):
    body = {
        "number": 7, "draft": True, "state": "open", "html_url": "https://attacker.invalid/x",
        "title": "Validate email", "body": "provider text",
        "head": {"ref": "pilot/email", "sha": SHA, "repo": {"full_name": REPO}},
        "base": {"ref": "main", "repo": {"full_name": REPO}},
    }
    body.update(changes)
    return Response(status, body)


def tool(http, env=ENV, token=lambda: TOKEN):
    return github.github_draft_pr_tool(env, http=http, resolve_token=token)


def refused(http, code, args=ARGS, **kwargs):
    with pytest.raises(github.GitHubDraftPrError) as caught:
        tool(http, **kwargs).run(dict(args))
    assert caught.value.code == code
    assert str(caught.value) == code
    assert caught.value.__cause__ is None
    return http


def test_opens_a_draft_and_returns_only_number_url_and_sha():
    http = Http(ref(), pull(), pull(200))
    assert tool(http).run(dict(ARGS)) == {
        "number": 7, "url": f"https://github.com/{REPO}/pull/7", "head_sha": SHA,
    }
    assert [(m, u) for m, u, _ in http.calls] == [
        ("GET", f"https://api.github.com/repos/{REPO}/git/ref/heads/pilot/email"),
        ("POST", f"https://api.github.com/repos/{REPO}/pulls"),
        ("GET", f"https://api.github.com/repos/{REPO}/pulls/7"),
    ]
    assert http.calls[1][2]["json"] == {
        "title": "Validate email", "body": "Synthetic change.", "head": "pilot/email", "base": "main", "draft": True,
    }
    for _, _, sent in http.calls:
        assert sent["allow_redirects"] is False and sent["timeout"]


def test_export_checks_remain_bound_to_the_verified_repository_and_commit(monkeypatch):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(github, "_resolve_token", lambda _: TOKEN)
    http = Http(Response(200, {"total_count": 2, "check_runs": [
        {"name": "Unit tests", "status": "completed", "conclusion": "success", "head_sha": SHA},
        {"name": "Unattributed", "status": "completed", "head_sha": "b" * 40},
    ]}))
    monkeypatch.setattr(github, "_session", lambda: nullcontext(http))

    assert github.github_check_summary("https://github.com/another/repo/pull/7", SHA)["state"] == "unavailable"
    assert http.calls == []
    evidence = github.github_check_summary(f"https://github.com/{REPO}/pull/7", SHA)
    assert evidence["state"] == "partial"
    assert evidence["checks"] == [{"name": "Unit tests", "status": "completed", "conclusion": "success"}]
    assert http.calls[0][:2] == ("GET", f"https://api.github.com/repos/{REPO}/commits/{SHA}/check-runs?per_page=100")


def test_the_spec_requires_approval_and_exactly_these_arguments():
    spec = tool(Http())
    assert spec.approval_required is True
    assert spec.approval_scope == f"{REPO}:main ← pilot/*"
    assert set(spec.review_fields) == set(spec.schema["required"])
    validator = Draft202012Validator(spec.schema)
    assert validator.is_valid(ARGS)
    for bad in (
        {**ARGS, "base": "release"}, {**ARGS, "repository": "other/repo"}, {**ARGS, "head": "main"},
        {**ARGS, "commit_sha": "abc"}, {k: v for k, v in ARGS.items() if k != "commit_sha"},
        {**ARGS, "summary": "x" * 257},
    ):
        assert not validator.is_valid(bad)


@pytest.mark.parametrize("head", [
    "feature/email", "pilot", "pilot/", "pilotx/email", "main", "other:pilot/email", "pilot/../main",
    "pilot/a?x=1", "pilot/a#b", "pilot/%2e%2e", "pilot/.hidden", "pilot/a.lock", "pilot/a b",
])
def test_a_head_outside_the_prefix_is_refused_before_any_call_or_secret_read(head):
    def no_secret():
        raise AssertionError("secret read")

    assert refused(Http(), "head_branch_not_allowed", {**ARGS, "head": head}, token=no_secret).calls == []


@pytest.mark.parametrize("args", [
    {**ARGS, "title": " "}, {**ARGS, "title": "a\nb"}, {**ARGS, "title": "x" * 121},
    {**ARGS, "summary": "x" * 257}, {**ARGS, "commit_sha": SHA.upper()}, {**ARGS, "commit_sha": SHA + "\n"},
    {**ARGS, "base": "release"}, {**ARGS, "title": 5},
])
def test_the_handler_bounds_arguments_itself(args):
    assert refused(Http(), "invalid_arguments", args).calls == []


@pytest.mark.parametrize("answer, code", [
    (ref(sha="b" * 40), "head_sha_mismatch"),
    (ref(kind="tag"), "head_sha_mismatch"),
    (ref(name="pilot/email-2"), "head_sha_mismatch"),
    (Response(404, {"message": "secret provider text"}), "head_branch_not_found"),
    (Response(302, {}), "github_unavailable"),
    (Response(200, [{"ref": "refs/heads/pilot/email-2"}]), "github_unavailable"),
    (Response(200, b"<html>"), "github_unavailable"),
    (requests.Timeout("contains " + TOKEN), "github_unavailable"),
])
def test_nothing_is_written_unless_the_head_is_the_approved_commit(answer, code):
    http = refused(Http(answer), code)
    assert [m for m, _, _ in http.calls] == ["GET"]


@pytest.mark.parametrize("answer, code", [
    (requests.Timeout("contains " + TOKEN), "draft_pr_outcome_unknown"),
    (requests.ConnectionError("reset"), "draft_pr_outcome_unknown"),
    (Response(502, {"message": "bad gateway"}), "draft_pr_outcome_unknown"),
    (Response(307, {}), "draft_pr_outcome_unknown"),
    (Response(201, b"truncated{"), "draft_pr_outcome_unknown"),
    (Response(201, b" " * (github._MAX_RESPONSE + 1)), "draft_pr_outcome_unknown"),
    (Response(422, {"message": "A pull request already exists"}), "draft_pr_rejected"),
])
def test_the_write_is_attempted_exactly_once(answer, code, caplog):
    http = refused(Http(ref(), answer), code)
    assert [m for m, _, _ in http.calls] == ["GET", "POST"]
    assert TOKEN not in caplog.text and "pull request already" not in caplog.text


@pytest.mark.parametrize("changes", [
    {"draft": False},
    {"state": "closed"},
    {"number": "7"},
    {"head": {"ref": "pilot/email", "sha": "b" * 40, "repo": {"full_name": REPO}}},
    {"head": {"ref": "pilot/email", "sha": SHA, "repo": {"full_name": "fork/onboarding-api"}}},
    {"base": {"ref": "release", "repo": {"full_name": REPO}}},
    {"head": None},
])
@pytest.mark.parametrize("at", ["create", "read_back"])
def test_success_needs_an_open_draft_of_that_commit_both_times(changes, at):
    answers = [ref(), pull(**changes)] if at == "create" else [ref(), pull(), pull(200, **changes)]
    http = refused(Http(*answers), "draft_pr_unverified")
    assert [m for m, _, _ in http.calls].count("POST") == 1


def test_a_failed_read_back_is_not_success():
    refused(Http(ref(), pull(), requests.Timeout()), "draft_pr_unverified")


def test_token_failures_carry_no_detail():
    def broken():
        raise RuntimeError("secret value " + TOKEN)

    for token in (broken, lambda: '{"value": "x"}', lambda: "has space and newline\n"):
        assert refused(Http(), "github_token_unavailable", token=token).calls == []


def test_the_token_is_read_from_the_configured_secret_with_the_secure_resolver(monkeypatch):
    seen = []

    def resolve(reference, *, region=None, client=None):
        seen.append((reference.secret_arn, reference.json_field, region))
        return TOKEN

    monkeypatch.setattr(github, "resolve_secret_reference", resolve)
    http = Http(ref(), pull(), pull(200))
    github.github_draft_pr_tool(ENV, http=http).run(dict(ARGS))
    assert seen == [(ENV["CK_CODING_GITHUB_SECRET_ARN"], None, "us-east-1")]
    assert http.calls[0][2]["headers"]["Authorization"] == f"Bearer {TOKEN}"


def test_the_default_session_ignores_netrc_and_does_not_retry():
    session = github._session()
    assert session.trust_env is False
    assert session.get_adapter("https://api.github.com").max_retries.total == 0


def test_configured_base_and_prefix():
    env = {**ENV, "CK_CODING_GITHUB_BASE_BRANCH": "release", "CK_CODING_GITHUB_HEAD_PREFIX": "demo/"}
    refused(Http(), "head_branch_not_allowed", env=env)
    base = {"ref": "release", "repo": {"full_name": REPO}}
    head = {"ref": "demo/email", "sha": SHA, "repo": {"full_name": REPO}}
    http = Http(ref(name="demo/email"), pull(base=base, head=head), pull(200, base=base, head=head))
    assert tool(http, env=env).run({**ARGS, "head": "demo/email"})["number"] == 7
    assert http.calls[1][2]["json"]["base"] == "release"


def test_no_repository_means_no_tool():
    assert github.github_draft_pr_tool({}) is None


@pytest.mark.parametrize("name, value", [
    ("CK_CODING_GITHUB_REPOSITORY", "a/b,c/d"),
    ("CK_CODING_GITHUB_REPOSITORY", "owner/.."),
    ("CK_CODING_GITHUB_REPOSITORY", "https://github.com/a/b"),
    ("CK_CODING_GITHUB_BASE_BRANCH", "ma..in"),
    ("CK_CODING_GITHUB_HEAD_PREFIX", "pilot"),
    ("CK_CODING_GITHUB_HEAD_PREFIX", "/"),
    ("CK_CODING_GITHUB_SECRET_ARN", ""),
    ("CK_CODING_GITHUB_SECRET_ARN", "github_pat_pasted_token_instead_of_arn"),
])
def test_bad_configuration_fails_with_a_fixed_code(name, value):
    with pytest.raises(ValueError) as caught:
        github.github_draft_pr_tool({**ENV, name: value})
    assert str(caught.value).startswith("coding_github_")
