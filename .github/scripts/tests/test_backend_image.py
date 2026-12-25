import contextlib
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backend_image as bi
from worker_image import Refused

SHA = "a" * 40
LAYERS = (b"layer one", b"layer two")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tar_of(files):
    """`files` is a list, so that a name can be repeated."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def docker_archive(layers=LAYERS, listed=None):
    """The files `docker save` writes for one image, and the image as Docker describes it."""
    diff_ids = ["sha256:" + digest(x) for x in layers]
    config = json.dumps({"rootfs": {"diff_ids": listed or diff_ids}}).encode()
    manifest = json.dumps({"config": {"digest": "sha256:" + digest(config)}, "layers": [{"digest": d} for d in diff_ids]}).encode()
    files = [("blobs/sha256/" + digest(x), x) for x in (*layers, config, manifest)]
    files += [("index.json", json.dumps({"manifests": [{"digest": "sha256:" + digest(manifest)}]}).encode()),
              ("manifest.json", json.dumps([{"Config": "blobs/sha256/" + digest(config), "RepoTags": ["backend:ci"],
                                             "Layers": ["blobs/sha256/" + digest(x) for x in layers]}]).encode())]
    return files, {"id": "sha256:" + digest(config), "layers": diff_ids}


class Temporary(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)


class Archive(Temporary):
    def check(self, files, image, cut=0):
        path, data = self.dir / "x.tar.gz", gzip.compress(tar_of(files))
        path.write_bytes(data[:len(data) - cut])
        bi.verify_archive(path, image)

    def refuses(self, files, image, why, cut=0):
        with self.assertRaisesRegex(Refused, why):
            self.check(files, image, cut)

    def test_a_complete_image_passes(self):
        self.check(*docker_archive())

    def test_another_image_is_refused(self):
        self.refuses(docker_archive()[0], docker_archive((b"other",))[1], "the config in the archive is")

    def test_changed_layer_content_is_refused_under_its_old_name(self):
        files, image = docker_archive()
        self.refuses([(n, b"changed" if d == LAYERS[0] else d) for n, d in files], image, "the content of blobs/sha256")

    def test_a_layer_swapped_for_another_valid_one_is_refused(self):
        files, image = docker_archive()
        other = ("blobs/sha256/" + digest(b"other"), b"other")
        files = [(n, d.replace(digest(LAYERS[0]).encode(), digest(b"other").encode()) if n == "manifest.json" else d) for n, d in files]
        self.refuses([*files, other], image, "a layer in the archive is not the image's")

    def test_a_config_that_lists_other_layers_is_refused(self):
        files, image = docker_archive(listed=["sha256:" + "0" * 64])
        self.refuses(files, image, "lists other layers")

    def test_missing_parts_are_refused(self):
        files, image = docker_archive()
        for missing in range(len(files)):
            if files[missing][0] != "index.json":
                with self.subTest(files[missing][0]):
                    self.refuses(files[:missing] + files[missing + 1:], image, "not one complete image")

    def test_an_index_that_names_another_image_is_refused(self):
        files, image = docker_archive()
        others = docker_archive((b"other",))[0]
        files = [f for f in files if f[0] != "index.json"] + [f for f in others if f[0] != "manifest.json"]
        self.refuses(files, image, "index.json in the archive names another image")

    def test_two_images_a_repeated_name_and_a_link_are_refused(self):
        files, image = docker_archive()
        double = [(n, json.dumps(json.loads(d) * 2).encode() if n == "manifest.json" else d) for n, d in files]
        self.refuses(double, image, "not one complete image")
        self.refuses([*files, files[0]], image, "repeated name")
        path = self.dir / "link.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            link = tarfile.TarInfo("manifest.json")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(link)
        with self.assertRaisesRegex(Refused, "a link"):
            bi.verify_archive(path, image)

    def test_a_file_cut_short_or_damaged_is_refused(self):
        files, image = docker_archive()
        for cut in (1, 8, 200):  # 8: only the gzip checksum is gone, the tar inside is whole
            with self.subTest(cut=cut):
                self.refuses(files, image, "cannot be read", cut)


class Inputs(Temporary):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)
        self.git("init", "-q")
        for name in (bi.DOCKERFILE, ".dockerignore", *bi.REQUIREMENTS, "app/x.py"):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text("COPY --from=builder /a /b\nCOPY app/ ./app/\n" if name == bi.DOCKERFILE else name)
        Path(".gitignore").write_text("*.log\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "one")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def test_the_commit_and_every_copied_path_are_recorded(self):
        got = bi.prepare()
        self.assertEqual((got["commit"], got["tree"]), (self.git("rev-parse", "HEAD"), self.git("rev-parse", "HEAD^{tree}")))
        self.assertEqual(set(got["git_objects"]), {bi.DOCKERFILE, ".dockerignore", *bi.REQUIREMENTS, "app"})
        self.assertEqual(got["git_objects"]["app"], self.git("rev-parse", "HEAD:app"))
        self.assertEqual(got["sha256"][bi.REQUIREMENTS[1]], digest(bi.REQUIREMENTS[1].encode()))

    def test_a_checkout_that_is_not_the_commit_is_refused(self):
        for name in ("app/x.py", "app/new.py", "app/ignored.log"):  # changed, untracked, ignored: all reach the build
            with self.subTest(name):
                before = Path(name).read_text() if Path(name).exists() else None
                Path(name).write_text("changed")
                with self.assertRaisesRegex(Refused, "not exactly the commit"):
                    bi.prepare()
                Path(name).unlink() if before is None else Path(name).write_text(before)
                bi.prepare()

    def test_the_real_dockerfile_is_understood(self):
        paths = bi.copied_paths((ROOT / bi.DOCKERFILE).read_text())
        self.assertIn("platform/control_plane/backend/src", paths)
        self.assertIn("platform/control_plane/templates", paths)
        self.assertIn("applications/fsi_foundry/foundations", paths)
        self.assertEqual([p for p in paths if not (ROOT / p).exists()], [])

    def test_a_copy_it_cannot_follow_is_refused(self):
        for line in ("COPY --chown=a x y", 'COPY ["a", "b"]', "COPY a* b/", "COPY a \\\n  b", "ADD a b"):
            with self.subTest(line), self.assertRaises(Refused):
                bi.copied_paths(line)


class Export(Temporary):
    """The command as CI runs it, with a stand-in for docker that serves one image."""

    def setUp(self):
        super().setUp()
        files, facts = docker_archive()
        self.facts = facts | {"os": "linux", "architecture": "amd64", "revision": SHA}
        self.tar = self.dir / "image.tar"
        self.tar.write_bytes(tar_of(files))
        self.out = self.dir / "out"
        self.out.mkdir()
        (self.out / "inputs.json").write_text(json.dumps({"commit": SHA, "tree": "t"}))
        (self.out / "smoke.exit").write_text("0\n")
        (self.out / "build.log").write_text("#5 [builder 1/5] FROM docker.io/library/python:3.11-slim@sha256:" + "b" * 64 + "\n")
        self.ran, self.head, self.save_exit = facts["id"], SHA, 0

    def export(self, machine="x86_64"):
        docker = self.dir / "docker"
        docker.write_text(f'#!/bin/sh\n[ "$1" = save ] || exit 9\ncat "{self.tar}"\nexit {self.save_exit}\n')
        docker.chmod(0o755)
        answers = {"git": self.head, "docker": self.ran}
        with (mock.patch.dict(os.environ, PATH=f"{self.dir}:{os.environ['PATH']}"),
              mock.patch.object(bi.wi, "text", lambda *cmd: answers[cmd[0]]),
              mock.patch.object(bi.wi, "run", lambda *cmd: b'{"Os": "linux", "Arch": "amd64", "Version": "1"}'),
              mock.patch.object(bi.wi, "image_facts", lambda tag: self.facts),
              mock.patch.object(bi.os, "uname", lambda: mock.Mock(machine=machine)),
              contextlib.redirect_stdout(io.StringIO()) as said):
            code = bi.main(["export", "--out", str(self.out), "--image", "backend:ci", "--container", "backend"])
        return code, said.getvalue()

    def refuses(self, why, **kwargs):
        code, said = self.export(**kwargs)
        self.assertEqual(code, 1)
        self.assertRegex(said, r"^::error title=Backend image::")
        self.assertIn(why, said)
        self.assertFalse((self.out / "identity.json").exists())
        self.assertFalse((self.out / bi.ARCHIVE).exists())

    def test_the_image_that_ran_is_saved_with_its_identity(self):
        code, said = self.export()
        self.assertEqual(code, 0, said)
        identity = json.loads((self.out / "identity.json").read_text())
        data = (self.out / bi.ARCHIVE).read_bytes()
        self.assertEqual((identity["commit"], identity["image"]["id"]), (SHA, self.facts["id"]))
        self.assertEqual(identity["archive"]["sha256"], digest(data))
        self.assertEqual(identity["archive"]["sha256_uncompressed"], digest(gzip.decompress(data)))
        self.assertEqual(identity["base_images"], ["docker.io/library/python:3.11-slim@sha256:" + "b" * 64])

    def test_a_failed_ping_is_not_exported(self):
        (self.out / "smoke.exit").write_text("1\n")
        self.refuses("did not answer /ping")

    def test_a_container_of_another_image_is_not_evidence(self):
        self.ran = "sha256:" + "0" * 64
        self.refuses("the checked container ran")

    def test_a_moved_checkout_or_another_label_is_refused(self):
        self.head = "c" * 40
        self.refuses("the checkout moved")
        self.head, self.facts["revision"] = SHA, "c" * 40
        self.refuses("the image is labelled")

    def test_a_host_or_image_that_is_not_amd64_is_refused(self):
        self.refuses("not a native amd64 host", machine="aarch64")
        self.facts["architecture"] = "arm64"
        self.refuses("not linux/amd64")

    def test_an_unknown_base_image_is_refused(self):
        (self.out / "build.log").write_text("FROM python:3.11-slim\n")
        self.refuses("which base image")

    def test_docker_save_failing_after_all_its_output_is_a_failure(self):
        self.save_exit = 1
        self.refuses("docker 1, gzip 0")

    def test_docker_saving_something_else_is_a_failure(self):
        self.tar.write_bytes(tar_of(docker_archive((b"other",))[0]))
        self.refuses("the config in the archive is")


class Workflow(unittest.TestCase):
    TEXT = (ROOT / ".github/workflows/ci.yml").read_text()
    JOB = TEXT.split("    name: Backend image\n")[1].split("    name: Infrastructure\n")[0]

    def test_the_job_has_no_credentials_and_no_way_around_a_failure(self):
        self.assertIn("\npermissions:\n  contents: read\n", self.TEXT)
        for word in ("secrets.", "id-token", ": write", "aws-actions/", "docker push", "--push", "continue-on-error", "|| true", "always()"):
            self.assertNotIn(word, self.JOB)
        self.assertNotIn("pull_request_target", self.TEXT)

    def test_the_image_is_kept_only_after_success_and_never_from_a_fork(self):
        keep = self.JOB.split("- name: Keep the image\n")[1]
        condition = keep.splitlines()[0]
        self.assertIn("github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository", condition)
        for status in ("failure()", "cancelled()", "always()"):  # without one of these, a step needs every earlier step to pass
            self.assertNotIn(status, condition)
        evidence = self.JOB.split("- name: Keep the logs and the identity\n")[1].split("- name:")[0]
        self.assertIn("!${{ runner.temp }}/backend/backend-image.tar.gz", evidence)


if __name__ == "__main__":
    unittest.main()
