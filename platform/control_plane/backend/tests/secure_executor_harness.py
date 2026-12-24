"""One CodeBuild job of the shared deploy executor, run locally (not a test module).

Runs the REAL `pre_build` and `build` commands of `modules/codebuild/buildspec.yml`, in one
shell as CodeBuild does, on an archive the REAL packager uploaded. Environment variables come
from the Step Functions input through the mapping read out of `modules/step_functions/main.tf`.

Every tool that could reach a network is a stub that records its exact argv. `/tmp/` is
rewritten to a private directory, in the buildspec and in the archived scripts. That is the
only change made to either.
"""

from __future__ import annotations

import atexit
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import yaml

CONTROL_PLANE = Path(__file__).resolve().parents[2]
REPO = CONTROL_PLANE.parents[1]
MODULES = CONTROL_PLANE / "infrastructure" / "modules"
SPEC = yaml.safe_load((MODULES / "codebuild" / "buildspec.yml").read_text())
_SFN = (MODULES / "step_functions" / "main.tf").read_text()
#: {environment variable: path in the execution input}
SFN_ENV = dict(re.findall(r'\{ Name = "(\w+)", "Value\.\$" = "\$\.([\w.]+)", Type = "PLAINTEXT" \}', _SFN))
assert {"DEPLOYMENT_NAME", "AWS_TARGET_REGION", "USE_CASE_ID", "ARCHIVE_KEY", "ACTION"} <= set(SFN_ENV)

#: Each creates a file named SENTINEL when a shell or Python evaluates it.
HOSTILE = [
    "$(touch SENTINEL)",
    "`touch SENTINEL`",
    "'; touch SENTINEL; '",
    '"; touch SENTINEL; "',
    '\\"$(touch SENTINEL)\\"',
    "a\ntouch SENTINEL\nb",
    "x; touch SENTINEL #",
    "x && touch SENTINEL || touch SENTINEL",
    '" + str(open("SENTINEL", "w")) + "',
    "' + str(open('SENTINEL', 'w')) + '",
    "${HOME} $HOME ${AWS_TARGET_REGION} $PATH",
    "a --profile evil --role-arn=arn:aws:iam::1:role/evil",
    "--help",
    "R&D team's \"best\" <agent> 50% \\ \u00e9\u4e16",
]
#: Values the platform's own release tools accept unchanged; none may be refused.
LEGITIMATE = ["R&D team's agent (v2) - 50% <beta>", "Zo\u00eb \u4e16 \"quoted\" $5", "a=b,c=d"]

_TOOLS = ("aws", "cdk", "terraform", "npm", "npx", "node", "docker", "curl", "uv", "pip", "pip3", "agentcore", "yum",
          "apt-get", "sleep", "sudo", "tsc", "ampx", "claude", "wget", "ssh", "finch")
_STUB = r'''#!/bin/sh
tool="${0##*/}"
{ printf '%s\0' "$tool" "$@"; printf '\1'; } >> "$CALLS"
case "$tool $*" in
  "aws sts get-caller-identity"*) echo 123456789012 ;;
  "aws configure export-credentials"*) exit 1 ;;
  "aws s3 cp s3://"*"/template.zip"*) cp "$ARCHIVE" "$4" ;;
  "aws s3api get-object "*) for last; do :; done; cp "$ARCHIVE" "$last" ;;
  "aws s3api list-object-versions"*) f="$HOME/versions/$4"; [ -f "$f" ] && cat "$f" && rm "$f" ;;
  "aws s3api list-objects-v2"*"--prefix gateway/"*|"aws s3api list-objects-v2"*"--prefix foundation/"*)
    [ -f "$HOME/fail-list" ] && exit 254; [ -f "$HOME/own-state" ] && echo 1 || echo 0 ;;
  "aws s3api list-objects-v2"*) [ -f "$HOME/fail-list" ] && exit 254; [ -f "$HOME/orphan-ui.json" ] && echo 1 || echo 0 ;;
  "aws s3 cp s3://"*"/ui/terraform.tfstate"*) [ -f "$HOME/fail-state-cp" ] && exit 1; [ -f "$HOME/orphan-ui.json" ] && cp "$HOME/orphan-ui.json" "$4" ;;
  "aws ecr list-images"*) f="$HOME/images/$4"; if [ -f "$f" ]; then cat "$f"; rm "$f"; else echo '[]'; fi ;;
  "terraform state pull"*) cat "$HOME/tfstate/${PWD##*/}.json" 2>/dev/null ;;
  "terraform apply"*) printf %s "$TF_VAR_fsi_app_signing_secret" > "$HOME/edge-key" ;;
  "terraform destroy"*) echo "${PWD##*/}" >> "$HOME/destroyed"; [ -f "$HOME/fail-${PWD##*/}" ] && exit 1 ;;
  "npx cdk destroy"*) [ -f "$HOME/fail-cdk" ] && exit 1 ;;
  "aws cloudformation wait stack-delete-complete"*) [ -f "$HOME/fail-wait" ] && exit 1 ;;
  "aws ssm get-parameters-by-path"*) echo 5 ;;
  "aws cloudformation describe-stacks"*"--output json"*) echo '[]' ;;
  "aws cloudfront list-distributions"*) echo E123 ;;
  "aws "*"--query"*) echo stub-value ;;
  "terraform output -json"*) cat "$HOME/tfoutput/${PWD##*/}.json" 2>/dev/null || echo '{}' ;;
  "terraform output -raw agentcore_ecr_repository"*) echo 123456789012.dkr.ecr.us-east-1.amazonaws.com/repo ;;
  "terraform output -raw"*) echo "tf-$3" ;;
  "node --version"*) echo v22.23.1 ;;
  "node -p"*) cat deployment-config.json ;;
  "npm run build"*) mkdir -p dist && echo ok > dist/index.html ;;
  "docker build"*) [ "$TOUCH" ] && touch "$TOUCH" ;;
esac
exit 0
'''
_BOTO3 = '''
class _Client:
    exceptions = type("E", (), {"UsernameExistsException": KeyError})
    def __init__(self, name): self.name = name
    def get_paginator(self, op): return self
    def paginate(self, **kw): return [{"StackSummaries": [{"StackName": "agentstack-x"}]}]
    def describe_stacks(self, **kw): return {"Stacks": [{"Outputs": []}]}
    def Table(self, name): return self
    def update_item(self, **kw): return {}
    def __getattr__(self, op):
        def refuse(*a, **kw): raise RuntimeError("no AWS in tests: " + op)
        return refuse
def client(name, *a, **kw): return _Client(name)
resource = client
'''


def _shared_tools() -> Path:
    """One stub, linked under every tool name (macOS vets each NEW executable file, slowly)."""
    root = Path(tempfile.mkdtemp(prefix="ck-executor-stubs-"))
    atexit.register(shutil.rmtree, root, True)
    (root / "boto3").mkdir()
    (root / "boto3" / "__init__.py").write_text(_BOTO3)
    (root / "stub").write_text(_STUB)
    (root / "py").write_text(f'#!/bin/sh\ncase "$*" in "-m pip"*) exit 0 ;; "-m app_factory.builder"*) exit 0 ;; esac\n'
                             f'PYTHONPATH="{root}" exec "{sys.executable}" "$@"\n')
    (root / "bin").mkdir()
    for name in ("stub", "py"):
        (root / name).chmod(0o755)
    for tool in _TOOLS:
        (root / "bin" / tool).symlink_to(root / "stub")
    (root / "bin" / "python3").symlink_to(root / "py")
    return root


TOOLS = _shared_tools()


def unpack(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {n: z.read(n) for n in z.namelist() if not n.endswith("/")}


def shell() -> str:
    return shutil.which(SPEC.get("env", {}).get("shell", "sh"))


class Job:
    def __init__(self, root: Path):
        self.root, self.work, self.log = root, root / "workspace", root / "calls"
        root.mkdir(parents=True)

    def private(self, text: str) -> str:
        return text.replace("/tmp/", f"{self.root}/")

    def env(self, **env):
        return {"PATH": f"{TOOLS}/bin:{os.environ['PATH']}", "HOME": str(self.root), "CALLS": str(self.log),
                "ARCHIVE": str(self.root / "archive.zip"), "STATE_BUCKET": "state", "LOCK_TABLE": "lock",
                "CONTROL_PLANE_REGION": "us-east-1", "CODEBUILD_BUILD_ID": "b:1",
                "LANG": os.environ.get("LANG", "C.UTF-8"), **env}

    @staticmethod
    def project(template_id: str) -> dict:
        """What the build project the state machine picks for this template says about itself
        (tests/build_authority checks both against the real plan)."""
        authority = {"llm-gateway": "gateway", "foundation-stack": "foundation"}.get(template_id, "shared")
        key = {"AVA_FSI_APP_SIGNING_SECRET": "key-of-the-apps"} if authority == "shared" else {"AVA_EDGE_SIGNING_SECRET": f"key-of-{authority}"}
        return {**key, "BUILD_AUTHORITY": authority, "BUILD_TEMPLATE_ID": "" if authority == "shared" else template_id,
                "BUILD_IAM_PATH": f"/ck-build/{authority}/",
                "BUILD_PERMISSIONS_BOUNDARY": f"arn:aws:iam::123456789012:policy/cp-build-{authority}-boundary"}

    def run(self, archive: bytes, execution_input: dict, **override):
        """`override` replaces environment variables after the state machine's mapping."""
        with zipfile.ZipFile(self.root / "archive.zip", "w") as z:
            for name, data in unpack(archive).items():
                try:
                    data = self.private(data.decode("utf-8")).encode("utf-8")
                except UnicodeDecodeError:
                    pass
                z.writestr(name, data)
        # The defaults `NormalizeBuildInput` adds in the state machine.
        source = {"codecommit_repo": "", "codecommit_branch": "", "codecommit_commit": "",
                  "s3_sha256": "", "s3_version_id": "", "state_expected": "", **execution_input}
        # The /tmp rewrite above changed the archive's bytes. Carry a digest that matched the
        # ORIGINAL bytes over to the rewritten ones; one that did not match stays wrong.
        if source["s3_sha256"] == hashlib.sha256(archive).hexdigest():
            source["s3_sha256"] = hashlib.sha256((self.root / "archive.zip").read_bytes()).hexdigest()
        env = {}
        for name, path in SFN_ENV.items():
            value = source
            for part in path.split("."):
                value = value[part]
            env[name] = str(value)
        script = "".join(f"{c}\n__rc=$?; [ $__rc -eq 0 ] || exit $__rc\n"
                         for phase in ("pre_build", "build") for c in SPEC["phases"][phase]["commands"])
        self.proc = subprocess.run([shell(), "-c", self.private(script)], cwd=self.root, capture_output=True, text=True,
                                   timeout=120, env=self.env(**{**self.project(env["TEMPLATE_ID"]), **env, **override}))
        self.assert_nothing_executed()
        return self.proc

    def assert_nothing_executed(self):
        found = [str(p) for p in self.root.rglob("*") if p.name in ("SENTINEL", "sentinel", "s")]
        assert not found, f"a parameter value was executed: {found}"

    def calls(self, *prefix):
        if not self.log.exists():
            return []
        records = [r.split("\0")[:-1] for r in self.log.read_text().split("\1") if r]
        return [r for r in records if r[:len(prefix)] == list(prefix)]

    def outputs(self):
        return json.loads((self.root / "outputs.json").read_text())
