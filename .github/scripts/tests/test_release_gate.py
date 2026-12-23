import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_gate as gate

REPO = "CK-vn/ck-agentic-platform"
SHA, OTHER = "a" * 40, "b" * 40


def ci_run(**changes):
    run = {
        "id": 10, "head_sha": SHA, "head_branch": "main", "event": "push",
        "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success",
        "head_repository": {"full_name": REPO},
    }
    return run | changes


class FakeGitHub:
    """Answers by path fragment; missing answers are 404s, as they would be."""

    def __init__(self, **answers):
        self.answers = {
            "/compare/": {"status": "ahead"},
            "/pulls": [{"merged_at": "2026-12-23T00:00:00Z",
                        "base": {"ref": "main", "repo": {"full_name": REPO}}}],
            "/ci.yml/runs": {"workflow_runs": [ci_run()]},
            "/jobs": {"jobs": [{"name": "CI required", "conclusion": "success"}]},
            "/deployment-branch-policies": {"branch_policies": [{"name": "main", "type": "branch"}]},
            "/environments/production": {
                "protection_rules": [{"type": "required_reviewers", "reviewers": [{}]},
                                     {"type": "branch_policy"}],
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
            },
            "/actions/runs/77": ci_run(id=77, path=gate.DEPLOY_PATH, event="workflow_dispatch"),
        } | answers

    def __call__(self, path):
        for fragment, answer in self.answers.items():
            if fragment in path:
                if answer is None:
                    break
                return answer
        raise gate.NotFound(path)


class GateCase(unittest.TestCase):
    def refused(self, func, *args, **answers):
        with self.assertRaises(gate.Refused) as caught:
            func(REPO, *args, get=FakeGitHub(**answers))
        return str(caught.exception)


class Commit(GateCase):
    def test_commit_on_main_through_a_merged_pr_is_accepted(self):
        for status in ("ahead", "identical"):
            gate.check_commit(REPO, SHA, get=FakeGitHub(**{"/compare/": {"status": status}}))

    def test_only_a_full_sha_is_accepted(self):
        for ref in ("main", SHA[:12], SHA.upper(), "v1.0", SHA + "\n", ""):
            self.assertIn("40-character", self.refused(gate.check_commit, ref))

    def test_commit_off_main_is_refused(self):
        for status in ("behind", "diverged"):
            self.assertIn("not on main", self.refused(gate.check_commit, SHA, **{"/compare/": {"status": status}}))
        self.assertIn("not a commit", self.refused(gate.check_commit, SHA, **{"/compare/": None}))

    def test_direct_push_or_unmerged_or_foreign_pr_is_refused(self):
        def pull(merged="x", ref="main", repo=REPO):
            return {"merged_at": merged, "base": {"ref": ref, "repo": {"full_name": repo}}}
        for pulls in ([], [pull(merged=None)], [pull(ref="dev")], [pull(repo="other/fork")]):
            self.assertIn("merged pull request", self.refused(gate.check_commit, SHA, **{"/pulls": pulls}))


class Ci(GateCase):
    def check(self, *runs, **answers):
        return self.refused(gate.check_ci, SHA, **{"/ci.yml/runs": {"workflow_runs": list(runs)}} | answers)

    def test_exact_sha_success_is_accepted(self):
        self.assertEqual(gate.check_ci(REPO, SHA, get=FakeGitHub()), 10)

    def test_runs_that_do_not_prove_this_commit_are_ignored(self):
        for change in ({"head_sha": OTHER}, {"head_branch": "feature"}, {"event": "pull_request"},
                       {"head_repository": {"full_name": "evil/fork"}}, {"head_repository": None},
                       {"path": ".github/workflows/other.yml"}):
            self.assertIn("no CI run", self.check(ci_run(**change)), change)

    def test_missing_ci_workflow_is_a_refusal_not_a_crash(self):
        self.assertIn("no ci.yml", self.refused(gate.check_ci, SHA, **{"/ci.yml/runs": None}))

    def test_newest_run_decides(self):
        self.assertIn("'failure'", self.check(ci_run(id=1), ci_run(id=2, conclusion="failure")))
        self.assertIn("still in_progress", self.check(ci_run(id=1), ci_run(id=2, status="in_progress", conclusion=None)))
        passing = {"/ci.yml/runs": {"workflow_runs": [ci_run(id=2), ci_run(id=1, conclusion="failure")]}}
        self.assertEqual(gate.check_ci(REPO, SHA, get=FakeGitHub(**passing)), 2)

    def test_run_success_without_the_aggregate_is_refused(self):
        for jobs in ([], [{"name": "CI required", "conclusion": "skipped"}], [{"name": "frontend", "conclusion": "success"}]):
            self.assertIn("CI required", self.check(ci_run(), **{"/jobs": {"jobs": jobs}}))


class Environment(GateCase):
    def test_protected_environment_is_accepted(self):
        gate.check_environment(REPO, get=FakeGitHub())

    def test_missing_environment_is_refused(self):
        self.assertIn("does not exist", self.refused(gate.check_environment, **{"/environments/production": None}))

    def test_auto_created_unprotected_environment_is_refused(self):
        bare = {"protection_rules": [], "deployment_branch_policy": None}
        self.assertIn("no required reviewer", self.refused(gate.check_environment, **{"/environments/production": bare}))

    def test_branch_policy_must_be_exactly_main(self):
        env = FakeGitHub().answers["/environments/production"]
        protected = env | {"deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False}}
        self.assertIn("exactly 'main'", self.refused(gate.check_environment, **{"/environments/production": protected}))
        for policies in ([], [{"name": "*"}], [{"name": "main"}, {"name": "dev"}], [{"name": "main", "type": "tag"}]):
            self.assertIn("exactly 'main'", self.refused(
                gate.check_environment, **{"/deployment-branch-policies": {"branch_policies": policies}}))


class Rollback(GateCase):
    def test_own_deployment_run_is_accepted(self):
        gate.check_deploy_run(REPO, "77", get=FakeGitHub())

    def test_state_from_any_other_run_is_refused(self):
        good = FakeGitHub().answers["/actions/runs/77"]
        for change in ({"path": gate.CI_PATH}, {"head_branch": "x"}, {"event": "pull_request"},
                       {"head_repository": {"full_name": "evil/fork"}}):
            self.assertIn("not a control-plane deployment",
                          self.refused(gate.check_deploy_run, "77", **{"/actions/runs/77": good | change}))
        self.assertIn("still", self.refused(gate.check_deploy_run, "77", **{"/actions/runs/77": good | {"status": "in_progress"}}))
        self.assertIn("numeric", self.refused(gate.check_deploy_run, "77/../78"))
        self.assertIn("does not exist", self.refused(gate.check_deploy_run, "99"))

    def test_only_main_may_run_the_workflow(self):
        gate.check_ref("refs/heads/main")
        for ref in ("refs/heads/feature", "refs/tags/main", "refs/pull/1/merge"):
            with self.assertRaises(gate.Refused):
                gate.check_ref(ref)


if __name__ == "__main__":
    unittest.main()
