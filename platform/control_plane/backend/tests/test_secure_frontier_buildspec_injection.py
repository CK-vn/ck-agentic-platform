"""Frontier Agents: request values are data, never shell text.

Runs the REAL `build` command of `modules/frontier_agents_pipeline/buildspec.yml`. The end
to end cases feed it what the real route put into Step Functions, mapped to environment
variables the way the state machine does, on the archive the route uploaded. Only the
tools (`terraform`, `cdk`, `npm`, `aws`) are stubs: they record their exact argv.
"""

from __future__ import annotations

import io
import json
import logging
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml
from moto import mock_aws

from secure_alt_deploy_world import REGION, World

MODULE = Path(__file__).resolve().parents[2] / "infrastructure" / "modules" / "frontier_agents_pipeline"
SPEC = yaml.safe_load((MODULE / "buildspec.yml").read_text())
DOMAIN = "app-0123abcd.securityagent.global.app.aws"

#: Each one creates `SENTINEL` when any shell evaluates it.
HOSTILE = [
    '"; touch SENTINEL; "',
    "'; touch SENTINEL; '",
    "$(touch SENTINEL)",
    "`touch SENTINEL`",
    '\\"$(touch SENTINEL)\\"',
    "x && touch SENTINEL",
    "x | touch SENTINEL",
    "x > SENTINEL",
    "${IFS}$(touch${IFS}SENTINEL)",
    '" -c evil=1 --force "',
    "--role-arn=arn:aws:iam::1:role/evil",
    "* ? [a] ~ $HOME !! # \\ %s %n",
    "R&D team's <agent> \u00e9\u4e16",
    "file:///etc/passwd",
]


class Build:
    """One CodeBuild job's `build` phase in a private directory."""

    def __init__(self, root: Path):
        if not shutil.which("jq"):
            pytest.skip("jq is required for the buildspec regression")
        self.root, self.work, self.log = root, root / "workspace", root / "calls"
        self.work.mkdir()
        (root / "bin").mkdir()
        for tool in ("aws", "cdk", "terraform", "npm"):
            stub = root / "bin" / tool
            # NUL-separated argv, one record per line-feed-terminated marker.
            stub.write_text('#!/bin/sh\n{ printf "%s\\0" "' + tool + '" "$@"; printf "\\1"; } >> "$CALLS"\n'
                            '[ "$1" = sts ] && echo 123456789012\nexit 0\n')
            stub.chmod(0o755)

    def run(self, parameters, iac_type="cdk", action="deploy", **env):
        (command,) = [c for c in SPEC["phases"]["build"]["commands"] if "PARAMETERS_JSON" in c]
        proc = subprocess.run(
            [shutil.which(SPEC.get("env", {}).get("shell", "sh")), "-c", command.replace("/tmp/", f"{self.root}/")],
            cwd=self.work, capture_output=True, text=True, timeout=60,
            env={"PATH": f"{self.root}/bin:{os.environ['PATH']}", "CALLS": str(self.log), "HOME": str(self.root),
                 "IAC_TYPE": iac_type, "ACTION": action, "AGENT_ID": "aws-security", "DEPLOYMENT_ID": "dep-1",
                 "AWS_TARGET_REGION": REGION, "STATE_BUCKET": "state", "LOCK_TABLE": "lock",
                 "PARAMETERS_JSON": parameters if isinstance(parameters, str) else json.dumps(parameters), **env})
        assert not list(self.root.rglob("*SENTINEL*")), "a parameter value was executed"
        return proc

    def calls(self):
        if not self.log.exists():
            return []
        return [r.split("\0")[:-1] for r in self.log.read_text().split("\1") if r]

    def call(self, *prefix):
        (one,) = [c for c in self.calls() if c[:len(prefix)] == list(prefix)]
        return one


@pytest.fixture
def build(tmp_path):
    b = Build(tmp_path)
    (b.work / "template.yaml").write_text("Resources: {}\n")
    return b


def _context(argv):
    return [argv[i + 1] for i, a in enumerate(argv) if a == "-c"]


def test_no_shell_evaluation_is_left():
    text = (MODULE / "buildspec.yml").read_text()
    commands = "\n".join(c for p in SPEC["phases"].values() for c in p["commands"])
    assert "eval" not in commands.split()
    assert "sh -c" not in commands and "DEPLOY_CMD" not in text


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_cdk_receives_each_value_as_one_argument(build, value, action):
    proc = build.run({"agent_space_name": value, "agent_space_description": value, "create_application": "false",
                      "existing_application_domain": DOMAIN}, action=action)
    assert proc.returncode == 0, proc.stderr
    argv = build.call("cdk", action)
    assert sorted(_context(argv)) == sorted([
        f"agentSpaceName={value}", f"agentSpaceDescription={value}", "createApplication=false",
        f"existingApplicationDomain={DOMAIN}", f"awsRegion={REGION}"])
    fixed = {"deploy": ["cdk", "deploy", "--all", "--require-approval", "never", "--outputs-file", f"{build.root}/cdk-outputs.json"],
             "destroy": ["cdk", "destroy", "--all", "--force", "--require-approval", "never"]}[action]
    assert sorted(argv) == sorted(fixed + [x for c in _context(argv) for x in ("-c", c)])


@pytest.mark.parametrize("value", HOSTILE)
def test_cloudformation_receives_each_value_as_one_argument(build, value):
    proc = build.run({"agent_space_name": value, "name_postfix": "a1"}, iac_type="cloudformation")
    assert proc.returncode == 0, proc.stderr
    argv = build.call("aws", "cloudformation", "deploy")
    i = argv.index("--parameter-overrides")
    assert sorted(argv[i + 1:]) == sorted([f"AgentSpaceName={value}", "NamePostfix=a1"])
    assert argv[argv.index("--template-file") + 1] == f"{build.work}/template.yaml"


@pytest.mark.parametrize("value", HOSTILE)
def test_terraform_receives_each_value_as_data(build, value):
    assert build.run({"agent_space_name": value}, iac_type="terraform").returncode == 0
    assert json.loads((build.work / "terraform.auto.tfvars.json").read_text()) == {"agent_space_name": value}
    assert build.call("terraform", "apply") == ["terraform", "apply", "-auto-approve", "-input=false"]


@pytest.mark.parametrize("iac_type", ["terraform", "cdk", "cloudformation"])
@pytest.mark.parametrize("parameters, env", [
    ({"agent_space_name": "a\ntouch SENTINEL"}, {}),
    ({"agent_space_name": "a\r\nb"}, {}),
    ({"agent_space_name": "a\u0000b"}, {}),
    ({"agent_space_name": {"nested": "x"}}, {}),
    ({"agent_space_name": ["x"]}, {}),
    ({"$(touch SENTINEL)": "x"}, {}),
    ({"service_account_id": "1"}, {}),
    ('{"agent_space_name": "x"', {}),
    ('["x"]', {}),
    ("", {}),
    ({}, {"AWS_TARGET_REGION": "us-east-1 --role-arn=evil"}),
    ({}, {"AWS_TARGET_REGION": "$(touch SENTINEL)"}),
    ({}, {"ACTION": "Destroy"}),
    ({}, {"AGENT_ID": "../other"}),
    ({}, {"DEPLOYMENT_ID": 'x","S":"y'}),
])
def test_input_outside_the_contract_stops_the_build_before_any_tool_runs(build, parameters, env, iac_type):
    assert build.run(parameters, iac_type=iac_type, **env).returncode != 0
    assert build.calls() == []


@pytest.mark.parametrize("iac_type, tool", [("terraform", "terraform"), ("cdk", "cdk"), ("cloudformation", "aws")])
def test_a_failing_tool_fails_the_build(build, iac_type, tool):
    (build.root / "bin" / tool).write_text("#!/bin/sh\nexit 3\n")
    assert build.run({"agent_space_name": "x"}, iac_type=iac_type).returncode != 0


# --- from the real route to the real buildspec --------------------------------------------------


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.DEBUG)
    with mock_aws():
        yield World(monkeypatch)


#: `EnvironmentVariablesOverride` of the state machine, for the names the build reads.
SFN_ENV = {"DEPLOYMENT_ID": "deployment_id", "AGENT_ID": "agent_id", "IAC_TYPE": "iac_type",
           "AWS_TARGET_REGION": "aws_region", "ACTION": "action"}


def test_the_state_machine_mapping_used_here_is_the_real_one():
    tf = (MODULE / "main.tf").read_text()
    for name, path in SFN_ENV.items():
        assert f'{{ Name = "{name}", "Value.$" = "$.{path}", Type = "PLAINTEXT" }}' in tf
    assert '{ Name = "PARAMETERS_JSON", "Value.$" = "States.JsonToString($.parameters)", Type = "PLAINTEXT" }' in tf


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("iac_type", ["terraform", "cdk", "cloudformation"])
def test_an_approved_deploy_with_hostile_text_runs_no_command(world, tmp_path, iac_type, value):
    params = {"agent_space_name": "Space", "agent_space_description": value}
    r = world.post("frontier", params, agent_id="aws-security", iac_type=iac_type)
    assert r.status_code == 202, r.text
    assert world.approve().status_code == 200
    (sfn,) = world.sfn.inputs
    b = Build(tmp_path)
    archive = world.s3.get_object(Bucket=sfn["s3_bucket"], Key=sfn["s3_key"])["Body"].read()
    zipfile.ZipFile(io.BytesIO(archive)).extractall(b.work)
    proc = b.run(sfn["parameters"], **{k: sfn[v] for k, v in SFN_ENV.items() if k not in ("IAC_TYPE", "ACTION")},
                 iac_type=sfn["iac_type"], action=sfn["action"])
    assert proc.returncode == 0, proc.stderr
    if iac_type == "cdk":
        assert f"agentSpaceDescription={value}" in b.call("cdk", "deploy")
    elif iac_type == "cloudformation":
        assert f"AgentSpaceDescription={value}" in b.call("aws", "cloudformation", "deploy")
    else:
        assert json.loads((b.work / "terraform.auto.tfvars.json").read_text())["agent_space_description"] == value


@pytest.mark.parametrize("over", [
    {"parameters": {"agent_space_name": "a\ntouch SENTINEL"}},
    {"parameters": {"agent_space_name": "a\u0007b"}},
    {"parameters": {"agent_space_name": {"nested": "x"}}},
    {"parameters": {"agent_space_name": 7}},
    {"parameters": {"agent_space_name": "x" * 2000}},
    {"parameters": {"$(touch SENTINEL)": "x"}},
    {"aws_region": "us-east-1 --role-arn=evil"},
    {"aws_region": "$(touch SENTINEL)"},
])
def test_unsupported_frontier_input_is_refused_before_any_write(world, over):
    params = over.pop("parameters", {})
    assert world.post("frontier", params, **over).status_code == 400
    assert world.writes() == []


def test_a_cloudformation_noecho_parameter_is_refused_and_the_cdk_one_is_passed(world, tmp_path):
    """The CloudFormation template marks ExternalId NoEcho; no secure input exists for it."""
    params = {"agent_space_name": "Space", "external_id": "ext-1"}
    r = world.post("frontier", params, agent_id="aws-security", iac_type="cloudformation")
    assert r.status_code == 400 and "external_id" in r.text and world.writes() == []
    assert world.post("frontier", params, agent_id="aws-security", iac_type="cdk").status_code == 202
    assert world.approve().status_code == 200
    b = Build(tmp_path)
    assert b.run(world.sfn.inputs[0]["parameters"]).returncode == 0
    assert "externalId=ext-1" in b.call("cdk", "deploy")
