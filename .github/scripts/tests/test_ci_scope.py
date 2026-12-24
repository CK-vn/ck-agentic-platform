import contextlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ci_scope

CP = "platform/control_plane/"


def needed(*paths):
    return {name for name, on in ci_scope.scopes_for(list(paths)).items() if on}


def needs(results=None, scope=None):
    scope = dict.fromkeys(ci_scope.SCOPES, "true") | (scope or {})
    jobs = {"scope": {"result": "success", "outputs": scope}, "pipeline": {"result": "success"}}
    jobs |= {name: {"result": "success"} for name in ci_scope.SCOPES}
    for name, result in (results or {}).items():
        jobs[name] = {**jobs[name], "result": result}
    return jobs


class Scopes(unittest.TestCase):
    def test_docs_only_change_needs_no_suite(self):
        self.assertEqual(needed("docs/plan.md", "README.md", "platform/docs/x.md"), set())

    def test_frontend_change_also_runs_backend_tests_that_read_frontend_sources(self):
        self.assertEqual(needed(CP + "frontend/src/App.tsx"), {"frontend", "backend"})

    def test_backend_source_change_runs_frontend_tests_that_read_backend_models(self):
        self.assertEqual(needed(CP + "backend/src/models/x.py"), {"frontend", "backend", "image"})

    def test_registry_change_runs_the_frontend_build_that_copies_it(self):
        self.assertIn("frontend", needed("applications/fsi_foundry/data/registry/offerings.json"))

    def test_lock_and_settings_changes_reach_the_jobs_that_consume_them(self):
        self.assertIn("image", needed(CP + "backend/requirements.lock"))
        self.assertIn("infra", needed(CP + "backend/src/core/config.py"))

    def test_a_template_the_pipeline_builds_is_checked_against_the_build_boundary(self):
        for path in (CP + "templates/llm-gateway/iac/terraform/main.tf", CP + "aaas/frontier_agents/security/iac/terraform/main.tf",
                     "applications/fsi_foundry/foundations/iac/shared/main.tf",
                     "applications/reference_implementations/market-surveillance/deploy.sh"):
            self.assertIn("infra", needed(path))
        self.assertNotIn("infra", needed(CP + "templates/auth-cognito/template.json"))

    def test_ci_change_runs_everything(self):
        self.assertEqual(needed(".github/workflows/ci.yml"), set(ci_scope.SCOPES))

    def test_prefix_does_not_match_a_sibling_directory(self):
        self.assertEqual(needed("platform/control_plane_old/x.py"), set())

    def test_non_pr_events_run_everything(self):
        for event in ("push", "workflow_dispatch"):
            self.assertTrue(all(ci_scope.detect(event).values()))


class PullRequestDiff(unittest.TestCase):
    def test_sees_only_the_pr_side_of_the_merge_commit_and_both_ends_of_a_rename(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                           check=True, capture_output=True)

        def commit(name, text):
            Path(name).write_text(text)
            git("add", "-A")
            git("commit", "-m", name)

        self.enterContext(contextlib.chdir(self.enterContext(tempfile.TemporaryDirectory())))
        git("init", "-b", "main")
        commit("moved.txt", "same content\n" * 20)
        git("switch", "-c", "pr")
        git("mv", "moved.txt", "new name.txt")
        commit("pr.txt", "x")
        git("switch", "main")
        commit("base-only.txt", "x")
        git("merge", "--no-ff", "-m", "merge", "pr")
        self.assertEqual(sorted(ci_scope.changed_paths()), ["moved.txt", "new name.txt", "pr.txt"])


class Verify(unittest.TestCase):
    def test_all_green(self):
        self.assertEqual(ci_scope.verify(needs()), [])

    def test_skip_is_fine_only_when_the_scope_said_so(self):
        self.assertEqual(ci_scope.verify(needs({"image": "skipped"}, {"image": "false"})), [])
        self.assertTrue(ci_scope.verify(needs({"image": "skipped"})))

    def test_failure_and_cancellation_are_red(self):
        for result in ("failure", "cancelled"):
            self.assertTrue(ci_scope.verify(needs({"backend": result})))
            self.assertTrue(ci_scope.verify(needs({"backend": result}, {"backend": "false"})))

    def test_always_on_jobs_may_not_be_skipped(self):
        self.assertTrue(ci_scope.verify(needs({"pipeline": "skipped"})))

    def test_failed_scope_job_cannot_make_everything_skippable(self):
        jobs = needs(dict.fromkeys(ci_scope.SCOPES, "skipped"))
        jobs["scope"] = {"result": "failure", "outputs": {}}
        self.assertTrue(ci_scope.verify(jobs))

    def test_job_dropped_from_needs_is_red(self):
        jobs = needs()
        del jobs["backend"]
        self.assertTrue(ci_scope.verify(jobs))


if __name__ == "__main__":
    unittest.main()
