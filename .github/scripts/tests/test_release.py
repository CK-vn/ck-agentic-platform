"""Release logic against a small stateful stand-in for ECS, ECR, S3 and CloudFront."""

import contextlib
import copy
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release

SHA, OLD_SHA = "a" * 40, "b" * 40
NEW, OLD, MOVED = ("sha256:" + c * 64 for c in "123")
CFG = {
    "AWS_ACCOUNT_ID": "111122223333", "AWS_REGION": "us-east-1", "ECR_REPOSITORY": "cp-backend",
    "ECS_CLUSTER": "cp", "ECS_SERVICE": "backend", "FRONTEND_BUCKET": "cp-web-bucket",
    "CLOUDFRONT_DISTRIBUTION_ID": "E1ABCDEFGHIJKL", "SITE_URL": "https://site.test",
}
BUILD = {"VITE_COGNITO_USER_POOL_ID": "us-east-1_Pool1", "VITE_COGNITO_CLIENT_ID": "c" * 26}
REPO_URI = "111122223333.dkr.ecr.us-east-1.amazonaws.com/cp-backend"
INDEX = b'<html><script type="module" src="/assets/index-AbCd1234.js"></script></html>'
OLD_INDEX = INDEX.replace(b"AbCd1234", b"Old_9876")


def task_definition(revision, digest):
    return {
        "taskDefinitionArn": f"arn:aws:ecs:us-east-1:111122223333:task-definition/cp:{revision}",
        "revision": revision, "status": "ACTIVE", "registeredAt": "x", "registeredBy": "y",
        "requiresAttributes": [{}], "compatibilities": ["FARGATE"],
        "family": "cp", "cpu": "1024", "taskRoleArn": "role", "futureSetting": {"keep": True},
        "runtimePlatform": {"cpuArchitecture": "X86_64"},
        "containerDefinitions": [
            {"name": "backend", "image": f"{REPO_URI}@{digest}",
             "environment": [{"name": "COGNITO_USER_POOL_ID", "value": "us-east-1_Pool1"},
                             {"name": "COGNITO_CLIENT_ID", "value": "c" * 26}],
             "secrets": [{"name": "DB_PASSWORD", "valueFrom": "secret"}]},
            {"name": "sidecar", "image": "sidecar:1"},
        ],
    }


class FakeAws:
    def __init__(self):
        self.definitions = {"cp:7": task_definition(7, OLD)}
        self.live = "cp:7"
        self.images = {OLD}
        self.tags = {}           # tag -> digest; assigning again moves the tag
        self.running = [OLD]     # what each task pulled when it started
        self.versioning = "Enabled"
        self.circuit_breaker = False
        self.log = []            # mutations, in order
        self.objects = {}        # key -> [(version, body, metadata)]
        for key, body in (("index.html", OLD_INDEX), ("offerings.json", b"old"),
                          ("assets/index-Old_9876.js", b"js")):
            self.put(key, body, {"commit": OLD_SHA})
        self.log.clear()

    def put(self, key, body, metadata):
        versions = self.objects.setdefault(key, [])
        versions.append((f"{key}@v{len(versions) + 1}", body, metadata))
        self.log.append(f"put {key}")

    def current(self, key):
        return self.objects[key][-1]

    # release.aws
    def aws(self, *args):
        opts = {a: args[i + 1] for i, a in enumerate(args[:-1]) if a.startswith("--")}
        opts["last"] = args[-1]
        return getattr(self, args[1].replace("-", "_"))(opts)

    def describe_services(self, _):
        return {"services": [{
            "status": "ACTIVE", "taskDefinition": f"arn/{self.live}", "desiredCount": 1, "runningCount": 1,
            "deployments": [{"status": "PRIMARY", "taskDefinition": f"arn/{self.live}",
                             "rolloutState": "COMPLETED", "runningCount": 1}]}]}

    def describe_task_definition(self, opts):
        name = release.short(opts["--task-definition"])
        if name not in self.definitions:
            raise release.ReleaseError("Unable to describe task definition.")
        return {"taskDefinition": copy.deepcopy(self.definitions[name]),
                "tags": [{"key": "team", "value": "cp"}, {"key": "aws:cloudformation:stack-name", "value": "s"}]}

    def register_task_definition(self, opts):
        request = json.loads(Path(opts["--cli-input-json"].removeprefix("file://")).read_text())
        self.registered = request
        name = f"cp:{max(int(n.split(':')[1]) for n in self.definitions) + 1}"
        self.definitions[name] = {k: v for k, v in copy.deepcopy(request).items() if k != "tags"}
        self.definitions[name]["status"] = "ACTIVE"
        self.log.append("register")
        return f"arn:aws:ecs:us-east-1:111122223333:task-definition/{name}"

    def update_service(self, opts):
        arn = opts["--task-definition"]
        assert arn.startswith("arn:aws:ecs:us-east-1:111122223333:task-definition/"), arn
        if self.definitions[release.short(arn)]["status"] != "ACTIVE":
            raise release.ReleaseError("TaskDefinition is inactive")
        self.log.append(f"update {release.short(arn)}")
        if not self.circuit_breaker:
            self.live = release.short(arn)
            image = release.backend_container(self.definitions[self.live])["image"]
            self.running = [image.split("@")[1] if "@" in image else self.tags[image.split(":")[1]]]
        return "backend"

    def list_tasks(self, _):
        return {"taskArns": ["t"] * len(self.running)}

    def describe_tasks(self, _):
        return {"tasks": [{"taskDefinitionArn": f"arn/{self.live}", "healthStatus": "HEALTHY",
                           "containers": [{"name": "sidecar", "imageDigest": MOVED},
                                          {"name": "backend", "imageDigest": digest}]}
                          for digest in self.running]}

    def get_bucket_versioning(self, _):
        return {"Status": self.versioning} if self.versioning else {}

    def list_object_versions(self, _):
        return {"Versions": [{"Key": k, "VersionId": v[0], "IsLatest": v is vs[-1]}
                             for k, vs in self.objects.items() for v in vs]}

    def head_object(self, opts):
        return {"Metadata": self.current(opts["--key"])[2]}

    def copy_object(self, opts):
        key = opts["--key"]
        wanted = opts["--copy-source"].split("versionId=")[1].replace("%40", "@")
        _, body, metadata = next(v for v in self.objects[key] if v[0] == wanted)
        self.put(key, body, metadata)
        return {}

    def get_object(self, opts):
        versions = self.objects[opts["--key"]]
        wanted = opts.get("--version-id", versions[-1][0])
        Path(opts["last"]).write_bytes(next(v[1] for v in versions if v[0] == wanted))
        return {}

    def create_invalidation(self, _):
        self.log.append("invalidate")
        return {"Invalidation": {"Id": "I1"}}

    def describe_images(self, opts):
        kind, value = opts["--image-ids"].split("=")
        if kind == "imageDigest" and value not in self.images:
            raise release.ReleaseError("ImageNotFoundException")
        return {"imageDetails": [{"imageDigest": value if kind == "imageDigest" else NEW}]}

    # release.run: raw commands
    def run(self, args, **_):
        if args[:3] == ["aws", "s3", "cp"]:
            meta = {"commit": args[args.index("--metadata") + 1].removeprefix("commit=")}
            cache = args[args.index("--cache-control") + 1]
            src, key = Path(args[3]), args[4].split("/", 3)[3]
            skipped = {args[i + 1] for i, a in enumerate(args) if a == "--exclude"}
            for path in ([p for p in src.rglob("*") if p.is_file()
                          and p.relative_to(src).as_posix() not in skipped] if src.is_dir() else [src]):
                name = f"{key}/{path.relative_to(src)}" if src.is_dir() else key
                self.put(name, path.read_bytes(), {**meta, "cache": cache})
        elif args[:2] == ["skopeo", "inspect"]:
            if "--config" in args:
                return json.dumps(self.image_config)
            return NEW + "\n"
        elif args[:2] == ["skopeo", "copy"]:
            self.images.add(NEW)
            self.log.append("push " + args[-1])
        return ""

    image_config = {"architecture": "amd64",
                    "config": {"Labels": {"org.opencontainers.image.revision": SHA}}}


class ReleaseCase(unittest.TestCase):
    def setUp(self):
        self.cloud = FakeAws()
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dist = self.tmp / "dist"
        (self.dist / "assets").mkdir(parents=True)
        for name, body in {"index.html": INDEX, "offerings.json": b"new", "brand/new.svg": b"svg",
                           "assets/index-AbCd1234.js": b"js", "assets/files/font-normal.woff2": b"f",
                           "build-info.json": json.dumps({"commit": SHA}).encode()}.items():
            (self.dist / name).parent.mkdir(parents=True, exist_ok=True)
            (self.dist / name).write_bytes(body)
        self.args = types.SimpleNamespace(state=self.tmp / "state.json", dist=self.dist, sha=SHA,
                                          image=self.tmp / "image.tar")
        self.smoke = mock.Mock()
        now = [0]  # sleeping advances the clock, so a wait that never ends times out at once
        self.clock = types.SimpleNamespace(
            monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
        env = BUILD | {"GITHUB_RUN_ID": "5", "GITHUB_RUN_ATTEMPT": "1"}
        for patcher in (mock.patch.object(release, "aws", self.cloud.aws),
                        mock.patch.object(release, "run", self.cloud.run),
                        mock.patch.object(release, "smoke", self.smoke),
                        mock.patch.object(release, "time", self.clock),
                        mock.patch.dict(release.os.environ, env)):
            self.enterContext(patcher)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def step(self, *names):
        for name in names:
            release.COMMANDS[name](self.args, CFG)

    def fails(self, name, text):
        before = len(self.cloud.log)
        with self.assertRaises(release.ReleaseError) as caught:
            self.step(name)
        self.assertIn(text, str(caught.exception))
        return self.cloud.log[before:]

    def deploy(self):
        self.step("preflight", "push-image", "backend", "frontend")

    def state(self):
        return json.loads(self.args.state.read_text())


class Deploy(ReleaseCase):
    def test_only_the_backend_image_changes_in_the_task_definition(self):
        self.deploy()
        got, old = self.cloud.registered, task_definition(7, OLD)
        self.assertEqual(got["containerDefinitions"][0]["image"], f"{REPO_URI}@{NEW}")
        got["containerDefinitions"][0]["image"] = old["containerDefinitions"][0]["image"]
        self.assertEqual(got.pop("tags"), [{"key": "team", "value": "cp"}])
        self.assertEqual(got, {k: v for k, v in old.items() if k not in release.READ_ONLY})
        self.assertEqual(self.cloud.live, "cp:8")

    def test_uploads_assets_first_and_index_last_with_the_right_cache_headers(self):
        self.deploy()
        puts = [e.removeprefix("put ") for e in self.cloud.log if e.startswith("put ")]
        self.assertEqual(puts[0], "assets/index-AbCd1234.js")
        self.assertEqual(len(puts), len(set(puts)), "a file was uploaded twice")
        self.assertEqual(puts[-2:], ["build-info.json", "index.html"])
        self.assertEqual(self.cloud.log[-1], "invalidate")
        for key, cache in (("assets/index-AbCd1234.js", release.IMMUTABLE), ("index.html", release.REVALIDATE),
                           ("offerings.json", release.REVALIDATE), ("brand/new.svg", release.REVALIDATE),
                           ("assets/files/font-normal.woff2", release.REVALIDATE)):
            self.assertEqual(self.cloud.current(key)[2]["cache"], cache, key)

    def test_state_is_safe_to_publish(self):
        self.deploy()
        text = self.args.state.read_text()
        for secret in (CFG["AWS_ACCOUNT_ID"], CFG["FRONTEND_BUCKET"], "arn:", "site.test"):
            self.assertNotIn(secret, text)

    def test_circuit_breaker_rollback_is_a_failure_not_a_stable_service(self):
        self.cloud.circuit_breaker = True
        self.step("preflight", "push-image")
        self.fails("backend", "instead of cp:8")
        self.assertEqual(self.state()["deployed"]["taskDefinition"], "cp:8")

    def test_rollout_that_never_settles_times_out(self):
        self.step("preflight", "push-image")
        service = self.cloud.describe_services({})["services"][0] | {"runningCount": 0}
        with mock.patch.object(self.cloud, "describe_services", lambda _: {"services": [service]}):
            with self.assertRaisesRegex(release.ReleaseError, "did not stabilize"):
                release.wait_for_rollout(CFG, "cp:7")

    def test_service_changed_after_preflight_stops_before_any_mutation(self):
        self.step("preflight", "push-image")
        self.cloud.definitions["cp:9"] = task_definition(9, OLD)
        self.cloud.live = "cp:9"
        self.assertEqual(self.fails("backend", "moved to cp:9"), [])

    def test_running_the_wrong_image_or_unhealthy_is_a_failure(self):
        for change, text in (({"healthStatus": "UNHEALTHY"}, "health UNHEALTHY"),
                             ({"containers": [{"name": "backend", "imageDigest": OLD}]}, "expected " + NEW)):
            task = self.cloud.describe_tasks({})["tasks"][0] | change
            with mock.patch.object(self.cloud, "describe_tasks", lambda _, t=task: {"tasks": [t]}):
                with self.assertRaisesRegex(release.ReleaseError, text):
                    release.check_running_tasks(CFG, "cp:7", NEW, timeout=0)


class Preflight(ReleaseCase):
    def test_wrong_artifacts_are_refused(self):
        with mock.patch.object(self.cloud, "image_config", {"architecture": "arm64", "config": FakeAws.image_config["config"]}):
            self.assertEqual(self.fails("preflight", "arm64"), [])
        with mock.patch.object(self.cloud, "image_config", {"architecture": "amd64", "config": {}}):
            self.fails("preflight", "image artifact was built from None")
        (self.dist / "build-info.json").write_text(json.dumps({"commit": OLD_SHA}))
        self.fails("preflight", "frontend artifact was built from")

    def test_frontend_built_for_another_user_pool_is_refused(self):
        with mock.patch.dict(release.os.environ, VITE_COGNITO_CLIENT_ID="d" * 26):
            self.assertEqual(self.fails("preflight", "VITE_COGNITO_CLIENT_ID does not match"), [])

    def test_unversioned_or_wrong_bucket_is_refused(self):
        self.cloud.versioning = None
        self.fails("preflight", "not versioned")
        self.cloud.versioning = "Enabled"
        del self.cloud.objects["index.html"]
        self.fails("preflight", "FRONTEND_BUCKET")

    def test_the_running_image_must_be_one_known_image_still_in_ecr(self):
        self.step("preflight")
        self.assertEqual(self.state()["previous"]["imageDigest"], OLD)
        for running, text in (([], "no task is running"), ([OLD, MOVED], "different images"),
                              ([None], "does not report"), ([MOVED], "ImageNotFound")):
            self.args.state.unlink(missing_ok=True)
            self.cloud.running = running
            self.assertEqual(self.fails("preflight", text), [])
            self.assertFalse(self.args.state.exists())
        task = self.cloud.describe_tasks({})["tasks"][0] | {"taskDefinitionArn": "arn/cp:6"}
        with mock.patch.object(self.cloud, "describe_tasks", lambda _: {"tasks": [task]}):
            self.fails("preflight", "not every running task uses cp:7")

    def test_symlinks_and_incomplete_builds_are_refused(self):
        (self.dist / "leak").symlink_to("/etc/hosts")
        self.fails("preflight", "symlink")
        (self.dist / "leak").unlink()
        (self.dist / "index.html").unlink()
        self.fails("preflight", "missing index.html")


class Rollback(ReleaseCase):
    def test_restores_the_exact_previous_release(self):
        self.deploy()
        self.step("rollback")
        self.assertEqual(self.cloud.live, "cp:7")
        self.assertEqual(self.cloud.log.count("register"), 1, "a pinned revision is reused as it is")
        self.assertEqual(self.cloud.current("index.html")[1], OLD_INDEX)
        self.assertEqual(self.cloud.current("offerings.json")[1], b"old")
        self.smoke.assert_called_once_with(CFG["SITE_URL"], OLD_INDEX, None)

    def test_works_after_a_deploy_that_stopped_before_the_frontend(self):
        self.step("preflight", "push-image", "backend")
        self.step("rollback")
        self.assertEqual(self.cloud.live, "cp:7")
        self.assertFalse([e for e in self.cloud.log if e.startswith("put")])

    def test_refuses_to_discard_a_newer_backend_or_frontend(self):
        self.deploy()
        self.cloud.definitions["cp:9"] = task_definition(9, OLD)
        self.cloud.live = "cp:9"
        self.assertEqual(self.fails("rollback", "cp:9 is live"), [])
        self.cloud.live = "cp:8"
        self.cloud.put("index.html", b"newer", {"commit": "c" * 40})
        self.assertEqual(self.fails("rollback", "newer frontend"), [])

    def test_refuses_before_changing_anything_if_the_old_image_is_gone(self):
        self.deploy()
        self.cloud.images.discard(OLD)
        self.assertEqual(self.fails("rollback", "ImageNotFound"), [])

    def test_a_deregistered_old_revision_is_replaced_by_a_fresh_copy(self):
        self.deploy()
        old = self.cloud.definitions["cp:7"]
        old["status"] = "INACTIVE"
        self.cloud.log.clear()
        self.step("rollback")
        self.assertEqual((self.cloud.live, self.cloud.running), ("cp:9", [OLD]))
        self.assertEqual(self.cloud.current("index.html")[1], OLD_INDEX)
        got = self.cloud.registered
        self.assertEqual(got.pop("tags"), [{"key": "team", "value": "cp"}])
        self.assertEqual(got, {k: v for k, v in old.items() if k not in release.READ_ONLY})
        self.assertEqual((self.cloud.log[0], self.cloud.log[-1]), ("register", "update cp:9"))
        # Running it again keeps that copy, and a copy deregistered since is replaced.
        self.cloud.log.clear()
        self.step("rollback")
        self.assertFalse([e for e in self.cloud.log if e.startswith(("register", "update"))])
        self.cloud.definitions["cp:9"]["status"] = "INACTIVE"
        self.step("rollback")
        self.assertEqual((self.cloud.live, self.cloud.running), ("cp:10", [OLD]))

    def test_nothing_changes_if_the_old_revision_was_deleted(self):
        self.deploy()
        del self.cloud.definitions["cp:7"]
        self.assertEqual(self.fails("rollback", "Unable to describe task definition"), [])
        self.assertEqual(self.cloud.current("index.html")[1], INDEX)

    def test_the_frontend_is_untouched_if_no_copy_can_be_registered(self):
        self.deploy()
        self.cloud.definitions["cp:7"]["status"] = "INACTIVE"
        with mock.patch.object(self.cloud, "register_task_definition", side_effect=release.ReleaseError("denied")):
            self.assertEqual(self.fails("rollback", "denied"), [])
        self.assertEqual(self.cloud.current("index.html")[1], INDEX)

    def test_a_deregistered_old_revision_does_not_excuse_discarding_a_newer_release(self):
        self.deploy()
        self.cloud.definitions["cp:7"]["status"] = "INACTIVE"
        self.cloud.definitions["cp:9"] = task_definition(9, MOVED)
        self.cloud.live = "cp:9"
        self.assertEqual(self.fails("rollback", "cp:9 is live"), [])
        self.cloud.live = "cp:8"
        self.cloud.put("index.html", b"newer", {"commit": "c" * 40})
        self.assertEqual(self.fails("rollback", "newer frontend"), [])

    def test_a_restored_task_running_another_image_is_a_failure(self):
        self.deploy()
        task = self.cloud.describe_tasks({})["tasks"][0]
        task |= {"taskDefinitionArn": "arn/cp:7", "containers": [{"name": "backend", "imageDigest": MOVED}]}
        with mock.patch.object(self.cloud, "describe_tasks", lambda _: {"tasks": [task]}):
            self.fails("rollback", f"a task runs image {MOVED}, expected {OLD}")

    def test_malformed_state_is_refused(self):
        self.step("preflight")
        previous = self.state()["previous"]
        for digest in (None, "", "latest"):
            self.args.state.write_text(json.dumps(self.state() | {"previous": previous | {"imageDigest": digest or ""}}))
            self.assertEqual(self.fails("rollback", "not a usable release state"), [])
        del previous["imageDigest"]
        self.args.state.write_text(json.dumps(self.state() | {"previous": previous}))
        self.assertEqual(self.fails("rollback", "not a usable release state"), [])
        for change in ({"schema": 2}, {"previous": {}}, {"previous": {"taskDefinition": "x", "objects": {}}},
                       {"previous": {"taskDefinition": "cp:7", "objects": {"a": "v"}}}):
            path = self.tmp / "bad.json"
            path.write_text(json.dumps(self.state() | change))
            with self.assertRaises(release.ReleaseError):
                release.load_state(path)


class RollbackFromMovedTag(ReleaseCase):
    """The old revision names a tag, and someone moves that tag after the release."""

    def setUp(self):
        super().setUp()
        self.old = self.cloud.definitions["cp:7"]
        self.old["containerDefinitions"][0]["image"] = f"{REPO_URI}:stable"
        self.cloud.tags["stable"] = OLD
        self.deploy()
        self.cloud.tags["stable"] = MOVED
        self.cloud.images.add(MOVED)
        self.cloud.log.clear()

    def test_the_original_image_runs_again_with_every_setting_kept(self):
        self.step("rollback")
        self.assertEqual(self.cloud.running, [OLD])
        self.assertEqual(self.cloud.live, "cp:9")
        got = self.cloud.registered
        self.assertEqual(got["containerDefinitions"][0]["image"], f"{REPO_URI}@{OLD}")
        self.assertEqual(got.pop("tags"), [{"key": "team", "value": "cp"}])
        got["containerDefinitions"][0]["image"] = f"{REPO_URI}:stable"
        self.assertEqual(got, {k: v for k, v in self.old.items() if k not in release.READ_ONLY})
        # Registering is checked before users see any change; the backend switches last.
        self.assertEqual((self.cloud.log[0], self.cloud.log[-1]), ("register", "update cp:9"))

    def test_the_stand_in_would_run_the_moved_image_from_the_old_revision(self):
        self.cloud.update_service({"--task-definition": self.old["taskDefinitionArn"]})
        self.assertEqual(self.cloud.running, [MOVED])

    def test_refuses_before_changing_anything_if_the_original_image_is_gone(self):
        self.cloud.images.discard(OLD)  # the tag still resolves, to the wrong image
        self.assertEqual(self.fails("rollback", "ImageNotFound"), [])

    def test_repeating_the_rollback_reuses_its_revision(self):
        self.step("rollback")
        self.cloud.definitions["cp:9"]["containerDefinitions"].reverse()  # ECS may reorder lists
        self.cloud.log.clear()
        self.step("rollback")
        self.assertEqual((self.cloud.live, self.cloud.running), ("cp:9", [OLD]))
        self.assertFalse([e for e in self.cloud.log if e.startswith(("register", "update"))])

    def test_a_rollback_that_stopped_after_the_frontend_can_be_run_again(self):
        with mock.patch.object(self.cloud, "update_service", side_effect=release.ReleaseError("throttled")):
            self.fails("rollback", "throttled")
        self.assertEqual((self.cloud.live, self.cloud.current("index.html")[1]), ("cp:8", OLD_INDEX))
        self.step("rollback")
        self.assertEqual((self.cloud.running, self.cloud.current("index.html")[1]), ([OLD], OLD_INDEX))

    def test_the_same_image_with_other_settings_is_a_newer_release(self):
        self.step("rollback")
        self.cloud.definitions["cp:9"]["cpu"] = "2048"
        self.assertEqual(self.fails("rollback", "cp:9 is live"), [])

    def test_a_service_still_on_the_tagged_revision_is_pinned_too(self):
        self.cloud.update_service({"--task-definition": self.old["taskDefinitionArn"]})
        self.step("rollback")
        self.assertEqual((self.cloud.live, self.cloud.running), ("cp:9", [OLD]))


class Config(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(release.load_config(CFG), CFG)

    def test_reports_every_problem_without_echoing_values(self):
        bad = CFG | {"AWS_ACCOUNT_ID": "", "SITE_URL": "http://site.test/path", "FRONTEND_BUCKET": "x;rm"}
        with self.assertRaises(release.ReleaseError) as caught:
            release.load_config(bad)
        text = str(caught.exception)
        self.assertIn("AWS_ACCOUNT_ID is not set", text)
        self.assertIn("SITE_URL is malformed", text)
        self.assertIn("FRONTEND_BUCKET is malformed", text)
        self.assertNotIn("x;rm", text)

    def test_documentation_placeholders_are_refused(self):
        for change in ({"AWS_ACCOUNT_ID": "123456789012"}, {"SITE_URL": "https://frontend.example.com"}):
            with self.assertRaisesRegex(release.ReleaseError, "placeholder"):
                release.load_config(CFG | change)


class Smoke(unittest.TestCase):
    def site(self, **changes):
        pages = {
            "/": (200, {"cache-control": release.REVALIDATE}, INDEX),
            "/assets/index-AbCd1234.js": (200, {"content-type": "text/javascript"}, b""),
            "/build-info.json": (200, {}, json.dumps({"commit": SHA}).encode()),
            "/api/v1/ping": (200, {}, b'{"ping":"pong"}'),
            "/api/v1/users/me": (401, {}, b""),
        } | changes
        return release.smoke_problems("https://s", INDEX, SHA, get=lambda u: pages[u.removeprefix("https://s")])

    def test_healthy_release(self):
        self.assertEqual(self.site(), [])

    def test_a_plain_200_is_not_enough(self):
        cases = {
            "/": (200, {}, OLD_INDEX),
            # The SPA router and error pages can answer 200 with HTML for anything.
            "/assets/index-AbCd1234.js": (200, {"content-type": "text/html"}, INDEX),
            "/build-info.json": (200, {}, INDEX),
            "/api/v1/ping": (200, {"content-type": "text/html"}, INDEX),
            "/api/v1/users/me": (200, {}, b"{}"),
        }
        for path, answer in cases.items():
            self.assertEqual(len(self.site(**{path: answer})), 1, path)


if __name__ == "__main__":
    unittest.main()
