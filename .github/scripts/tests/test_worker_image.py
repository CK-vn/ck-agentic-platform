import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import worker_image as wi

SHA = "a" * 40
BASE = "public.ecr.aws/lambda/python:3.11@sha256:" + "b" * 64
GOOD_LOG = f"ref x = {SHA}\nbase image {BASE}\nOK: the image built and both Lambda handlers passed inside it ({SHA}, linux/amd64)\n"
IMAGE = {"os": "linux", "architecture": "amd64"}


class Commit(unittest.TestCase):
    """Against a real repository with one branch commit and one commit on no branch."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.git("init", "-q")
        self.main = self.commit("one")
        self.git("update-ref", "refs/remotes/origin/feature", self.main)
        self.loose = self.commit("two")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message):
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def test_a_commit_on_a_branch_of_the_repository_is_accepted(self):
        self.assertEqual(wi.resolve(self.main, "workflow_dispatch"), {"sha": self.main, "in_repository": "true"})

    def test_a_manual_run_refuses_a_commit_on_no_branch(self):
        with self.assertRaisesRegex(wi.Refused, "no branch of this repository"):
            wi.resolve(self.loose, "workflow_dispatch")

    def test_a_pull_request_from_a_fork_is_checked_but_marked(self):
        self.assertEqual(wi.resolve(self.loose, "pull_request")["in_repository"], "false")

    def test_anything_but_a_full_commit_id_is_refused(self):
        self.git("tag", "-a", "-m", "t", "v1", self.main)
        tree, tag = self.git("rev-parse", "HEAD^{tree}"), self.git("rev-parse", "v1")
        for given in ("", "main", "HEAD", self.main[:12], self.main.upper(), self.main + "\n", "--all", "$(id)", f"{self.main}; id",
                      "0" * 40, tree, tag):
            with self.subTest(given=given), self.assertRaises(wi.Refused):
                wi.resolve(given, "workflow_dispatch")


class Harness(unittest.TestCase):
    def test_a_first_try_pass_gives_the_pinned_base(self):
        self.assertEqual(wi.check_harness(GOOD_LOG, "0\n", SHA), BASE)

    def test_everything_else_is_refused(self):
        for name, log, code in (
            ("failed", GOOD_LOG, "1"), ("no docker", GOOD_LOG, "3"), ("no result", "", "0"),
            ("another commit", GOOD_LOG.replace(SHA, "c" * 40), "0"),
            ("a retry", GOOD_LOG + "RETRY 1/3: the runtime interface emulator itself crashed\n", "0"),
            ("a moving base", GOOD_LOG.replace("@sha256:" + "b" * 64, ""), "0"),
        ):
            with self.subTest(name), self.assertRaises(wi.Refused):
                wi.check_harness(log, code, SHA)


class Native(unittest.TestCase):
    def test_host_docker_and_image_must_all_be_amd64(self):
        wi.check_native("x86_64", ("linux", "amd64"), IMAGE)
        for machine, server, image in (("aarch64", ("linux", "amd64"), IMAGE), ("x86_64", ("linux", "arm64"), IMAGE),
                                       ("x86_64", ("linux", "amd64"), IMAGE | {"architecture": "arm64"})):
            with self.subTest(machine=machine, server=server, image=image), self.assertRaises(wi.Refused):
                wi.check_native(machine, server, image)


class Contents(unittest.TestCase):
    def test_a_blob_id_is_gits(self):
        self.assertEqual(wi.blob_id(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a")

    def test_source_that_is_missing_added_or_changed_is_reported(self):
        self.assertEqual(wi.compare_source({"a.py": "1"}, {"a.py": "1"}), [])
        self.assertEqual(wi.compare_source({"a.py": "1", "b.py": "2"}, {"a.py": "9", "c.py": "3"}),
                         ["differs from the commit: a.py", "missing from the image: b.py", "not in the commit: c.py"])

    def test_the_installed_packages_must_be_the_lock_exactly(self):
        pins = wi.lock_pins("# c\nPyJWT[crypto]==2.8.0 \\\n    --hash=sha256:aa\nruamel.yaml==1.0 ; python_version > '3'\n    # via x==9\n")
        self.assertEqual(pins, {"pyjwt": "2.8.0", "ruamel-yaml": "1.0"})
        self.assertEqual(wi.compare_packages(pins, dict(pins)), [])
        self.assertEqual(len(wi.compare_packages(pins, {"pyjwt": "2.9.0", "extra": "1"})), 3)

    def test_the_task_root_is_split_into_source_and_packages(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            for name, data in {"task/secure/worker.py": b"hello\n", "task/main.py": b"", "task/boto3/x.py": b"no",
                               "task/Foo_Bar-1.2.dist-info/METADATA": b"Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.2\n\nName: other\n",
                               "task/boto3/_vendor/y-3.dist-info/METADATA": b"Name: y\nVersion: 3\n"}.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        buffer.seek(0)
        files, packages = wi.read_task_root(buffer, {"secure", "main.py"})
        self.assertEqual(files, {"secure/worker.py": wi.blob_id(b"hello\n"), "main.py": wi.blob_id(b"")})
        self.assertEqual(packages, {"foo-bar": "1.2"})


class Export(unittest.TestCase):
    def test_an_image_that_changed_after_the_check_is_not_exported(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(wi, "image_facts", return_value={"id": "other"}):
            Path(tmp, "identity.json").write_text('{"image": {"id": "verified"}}')
            with self.assertRaisesRegex(wi.Refused, "changed after"):
                wi.export("tag", Path(tmp), Path(tmp, "out"))
            self.assertFalse(Path(tmp, "out").exists())


class Workflow(unittest.TestCase):
    """What must stay true of the workflow: no credentials, and no way around a failure."""

    TEXT = (Path(__file__).resolve().parents[2] / "workflows" / "secure-worker-image.yml").read_text()

    def test_it_has_no_credentials_and_writes_nowhere(self):
        for word in ("secrets.", "id-token", "pull_request_target", "aws-actions/", "docker push", ": write", "continue-on-error"):
            self.assertNotIn(word, self.TEXT)

    def test_the_input_reaches_a_shell_only_as_a_variable(self):
        uses = [line.strip() for line in self.TEXT.splitlines() if "inputs." in line]
        self.assertEqual(len(uses), 1)
        self.assertTrue(uses[0].startswith("SHA: ${{"))


if __name__ == "__main__":
    unittest.main()
