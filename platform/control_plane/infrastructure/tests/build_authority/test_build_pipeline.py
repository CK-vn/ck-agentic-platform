"""Which build runs a template, with which role, and what of its result is trusted.

Everything here is read from a real `terraform plan` of the modules. The only calls a plan makes go
to a local server, and a dead proxy stops any other.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest

from policies import ACCOUNT, HERE, PREFIX, boundary_arn, decide

PIPELINE = HERE / "pipeline"
IDENTITY = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
            b"<Arn>arn:aws:iam::111122223333:user/offline</Arn><UserId>offline</UserId><Account>111122223333</Account>"
            b"</GetCallerIdentityResult></GetCallerIdentityResponse>")


class _FakeAws(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        asked = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("X-Amz-Target") == "AWSStepFunctions.ValidateStateMachineDefinition":
            answer = b'{"result":"OK","diagnostics":[],"truncated":false}'
        else:
            assert b"Action=GetCallerIdentity" in asked
            answer = IDENTITY
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


@functools.lru_cache(maxsize=None)
def planned() -> dict:
    """{address: values} of every resource, `{}` fields left out where only AWS knows them."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeAws)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    offline = {**os.environ, "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1"}

    def terraform(*args, env=None):
        done = subprocess.run(["terraform", *args], cwd=PIPELINE, capture_output=True, text=True, env=env)
        assert done.returncode == 0, done.stdout[-1500:] + done.stderr[-3000:]
        return done.stdout

    with tempfile.TemporaryDirectory() as folder:
        plan = str(Path(folder) / "plan")
        terraform("init", "-input=false", "-no-color")
        terraform("plan", "-input=false", "-no-color", "-lock=false", f"-out={plan}",
                  f"-var=fake_aws=http://127.0.0.1:{server.server_port}", env=offline)
        shown = json.loads(terraform("show", "-json", plan))
    server.shutdown()

    def walk(module):
        yield from module.get("resources", [])
        for child in module.get("child_modules", []):
            yield from walk(child)
    return {r["address"]: r.get("values", {}) for r in walk(shown["planned_values"]["root_module"])}


def definition(module: str) -> dict:
    return json.loads(planned()[f"module.{module}.aws_sfn_state_machine.deployment"]["definition"])


#: The rendered definition the backend suite runs against moto (backend CI has no terraform).
RENDERED = HERE.parents[2] / "backend" / "tests" / "secure_state_machine.json"


def test_the_backend_runs_the_definition_terraform_renders():
    """Write it again after a change to the state machine: CK_WRITE_SFN=1 pytest <this file> -k backend_runs."""
    if os.environ.get("CK_WRITE_SFN"):
        RENDERED.write_text(json.dumps(definition("step_functions"), indent=1, sort_keys=True) + "\n")
    assert json.loads(RENDERED.read_text()) == definition("step_functions")


# --- a small interpreter for the Choice and Pass states, so that routes are followed and not matched ---

def look(path: str, data):
    for part in re.findall(r"\w+|\[\d+\]", path.removeprefix("$")):
        data = data[int(part[1:-1])] if part[0] == "[" else data[part]
    return data


def holds(rule: dict, data) -> bool:
    if "And" in rule:
        return all(holds(r, data) for r in rule["And"])
    if "Not" in rule:
        return not holds(rule["Not"], data)
    if "IsPresent" in rule:
        try:
            look(rule["Variable"], data)
            return rule["IsPresent"]
        except (KeyError, IndexError):
            return not rule["IsPresent"]
    return look(rule["Variable"], data) == rule["StringEquals"]


def follow(states: dict, name: str, data: dict) -> tuple:
    """Walk Choice and Pass states from `name`; the first Task state reached, and its input."""
    while states[name]["Type"] in ("Choice", "Pass"):
        state = states[name]
        if state["Type"] == "Choice":
            name = next((c["Next"] for c in state["Choices"] if holds(c, data)), state["Default"])
            continue
        if name == "NormalizeBuildInput":
            defaults = json.loads(re.search(r"StringToJson\('(.*?)'\)", state["Parameters"]["result.$"]).group(1))
            data = {**defaults, **data}
        else:
            data = {**data, state["ResultPath"].removeprefix("$."): state.get("Result", state.get("Parameters"))}
        name = state["Next"]
    return name, data


BUNDLE = {"s3_bucket": "b", "s3_key": "k", "s3_sha256": "0" * 64}
GIT = {"codecommit_repo": "somebody-elses", "codecommit_branch": "main", "codecommit_commit": "a" * 40}


@pytest.mark.parametrize("template, project, prefix", [
    ("llm-gateway", f"{PREFIX}-gateway-deployment", "gateway/"),
    ("foundation-stack", f"{PREFIX}-foundation-deployment", "foundation/"),
    ("market-surveillance", f"{PREFIX}-deployment", ""),
    ("LLM-Gateway", f"{PREFIX}-deployment", ""),
    ("", f"{PREFIX}-deployment", ""),
])
def test_the_template_decides_the_project_and_the_output_place(template, project, prefix):
    states = definition("step_functions")["States"]
    task, data = follow(states, "NormalizeBuildInput", {"template_id": template, **BUNDLE})
    # The lease is read once more, and then the build starts.
    assert (task, states[task]["Next"]) == ("RecheckLease", "InvokeCodeBuild")
    assert data["build"] == {"project": project, "output_prefix": prefix}


@pytest.mark.parametrize("template", ["llm-gateway", "foundation-stack"])
@pytest.mark.parametrize("source", [GIT, {**GIT, **BUNDLE}, {"s3_bucket": "b", "s3_key": "k"}, {**BUNDLE, "s3_sha256": ""}, {}])
def test_an_isolated_build_starts_only_from_a_packaged_bundle(template, source):
    task, data = follow(definition("step_functions")["States"], "NormalizeBuildInput", {"template_id": template, **source})
    assert task == "RecordFailureWrite"
    assert "No build was started" in data["failureInfo"]["error"]["Cause"]


def test_an_execution_input_cannot_choose_the_project():
    hostile = {"template_id": "x", **BUNDLE, "build": {"project": f"{PREFIX}-gateway-deployment", "output_prefix": "gateway/"}}
    _, data = follow(definition("step_functions")["States"], "NormalizeBuildInput", hostile)
    assert data["build"]["project"] == f"{PREFIX}-deployment"


def test_one_codebuild_task_and_no_state_drops_the_input():
    """The lifecycle lease keeps its key and token in the input, so no state may replace it."""
    states = definition("step_functions")["States"]
    assert [n for n, s in states.items() if "codebuild:startBuild" in s.get("Resource", "")] == ["InvokeCodeBuild"]
    assert states["InvokeCodeBuild"]["Parameters"]["ProjectName.$"] == "$.build.project"
    for name, state in states.items():
        if name != "NormalizeBuildInput" and state["Type"] in ("Task", "Pass") and not state.get("End"):
            assert "ResultPath" in state and state["ResultPath"] != "$" and "OutputPath" not in state, name


@pytest.mark.parametrize("module, builds", [
    ("step_functions", lambda exported: {"buildStatus": {"Builds": [{"ExportedEnvironmentVariables": exported}]}}),
    ("frontier", lambda exported: {"buildResult": {"Build": {"ExportedEnvironmentVariables": exported}}}),
])
def test_outputs_are_stored_by_the_state_machine_from_the_exact_version(module, builds):
    states = definition(module)["States"]
    for exported, action, expected in [
        ([{"Name": "OUTPUTS_VERSION", "Value": "v1"}], "deploy", "ReadOutputArtifact"),
        ([{"Name": "OUTPUTS_VERSION", "Value": ""}], "deploy", "failed"),
        ([], "deploy", "failed"),
        ([], "destroy", "succeeded"),
    ]:
        task, _ = follow(states, "FindOutputs", {"action": action, **builds(exported)})
        if expected == "failed":
            assert task in ("RecordFailureWrite", "RecordFailure")
        elif expected == "succeeded":
            assert task in ("RecordSuccessDestroy", "MarkDeployed")
        else:
            assert task == expected
    assert states["ReadOutputArtifact"]["Next"] == "StoreBuildOutputs"
    assert states["ReadOutputArtifact"]["Parameters"]["VersionId.$"].endswith("ExportedEnvironmentVariables[0].Value")
    stored = states["StoreBuildOutputs"]["Parameters"]
    assert stored["UpdateExpression"] == "SET outputs = :o"
    assert stored["Key"]["pk"] == {"S.$": "States.Format('DEPLOY#{}', $.deployment_id)"}


@pytest.mark.parametrize("module", ["step_functions", "frontier"])
def test_the_definition_is_valid_states_language(module):
    done = subprocess.run(["node", "asl.mjs"], cwd=HERE, input=json.dumps(definition(module)), capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


# --- projects and roles ---

PROJECTS = {
    'module.codebuild.aws_codebuild_project.deployment["shared"]': "shared",
    'module.codebuild.aws_codebuild_project.deployment["gateway"]': "gateway",
    'module.codebuild.aws_codebuild_project.deployment["foundation"]': "foundation",
    "module.frontier.aws_codebuild_project.deploy": "frontier",
}


def build_roles() -> dict:
    return {v["name"]: a for a, v in planned().items() if ".aws_iam_role.codebuild" in a}


def test_every_build_role_has_the_guard_and_no_policy_from_anywhere_else():
    roles = build_roles()
    assert len(roles) == len(PROJECTS)
    inline = [a for a, v in planned().items() if ".aws_iam_role_policy." in a and v.get("role") in roles]
    foreign = [a for a, v in planned().items() if ".aws_iam_role_policy_attachment." in a and v["role"] in roles
               and not re.search(r'module\.authority(\["\w+"\])?\.aws_iam_role_policy_attachment\.(guard|allow)\[', a)]
    assert inline == [] and foreign == []
    for role in roles:
        attached = [a for a, v in planned().items() if ".aws_iam_role_policy_attachment." in a and v["role"] == role]
        assert sum(".guard[" in a for a in attached) == 7 and sum(".allow[" in a for a in attached) == 2, role


def test_only_its_own_project_can_use_a_build_role():
    for name, address in build_roles().items():
        (statement,) = json.loads(planned()[address]["assume_role_policy"])["Statement"]
        assert statement["Principal"] == {"Service": "codebuild.amazonaws.com"}
        assert statement["Condition"]["StringEquals"] == {"aws:SourceAccount": ACCOUNT}
        project = statement["Condition"]["ArnLike"]["aws:SourceArn"].split(":project/")[1]
        assert "*" not in project
        # The project named in the trust policy is the one that is given this role.
        (owner,) = [a for a in PROJECTS if planned()[a]["name"] == project]
        key = re.search(r'\["\w+"\]$', owner)
        assert address.endswith(key.group(0) if key else "aws_iam_role.codebuild")


@pytest.mark.parametrize("address, authority", PROJECTS.items())
def test_a_project_is_told_its_own_authority(address, authority):
    environment = planned()[address]["environment"][0]
    told = {v["name"]: v.get("value") for v in environment["environment_variable"]}
    assert told["BUILD_IAM_PATH"] == f"/ck-build/{authority}/"
    assert told["BUILD_PERMISSIONS_BOUNDARY"] == boundary_arn(authority)
    if authority != "frontier":
        assert told["BUILD_AUTHORITY"] == authority
        assert told["BUILD_TEMPLATE_ID"] == {"shared": "", "gateway": "llm-gateway", "foundation": "foundation-stack"}[authority]
        # Exactly the key of the gate its own template deploys, by reference and never as a value.
        keys = {v["name"]: (v["type"], v["value"]) for v in environment["environment_variable"] if "SIGNING" in v["name"]}
        name, audience = {"shared": ("AVA_FSI_APP_SIGNING_SECRET", "fsi-app"), "gateway": ("AVA_EDGE_SIGNING_SECRET", "litellm-admin"),
                          "foundation": ("AVA_EDGE_SIGNING_SECRET", "langfuse-admin")}[authority]
        assert keys == {name: ("SECRETS_MANAGER", f"ck-edge-signing/{PREFIX}/{audience}")}
        assert environment["privileged_mode"] == (authority != "gateway")
        # The state machine must not be able to overrule what the project says about itself.
        sent = {v["Name"] for v in definition("step_functions")["States"]["InvokeCodeBuild"]["Parameters"]["EnvironmentVariablesOverride"]}
        assert not sent & {"BUILD_AUTHORITY", "BUILD_TEMPLATE_ID", "BUILD_IAM_PATH", "BUILD_PERMISSIONS_BOUNDARY", "LOCK_TABLE"}


def test_no_build_role_can_write_the_buildspec_even_with_administrator_rights():
    """The bucket policy alone, without the guard on the role."""
    policy = json.loads(planned()["module.codebuild.aws_s3_bucket_policy.buildspec"]["policy"])
    (statement,) = policy["Statement"]
    denied = statement["Condition"]["ArnLike"]["aws:PrincipalArn"]
    builders = {f"arn:aws:iam::{ACCOUNT}:role/{r}" for r in build_roles() if "frontier" not in r}
    assert builders <= set(denied) and f"arn:aws:iam::{ACCOUNT}:role/ck-build/*" in denied
    # Principal-less copy, so that the simulator can evaluate it beside an administrator policy.
    guard = {"Version": "2012-10-17", "Statement": [{k: v for k, v in statement.items() if k not in ("Principal", "Condition")}]}
    admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    target = f"arn:aws:s3:::{PREFIX}-buildspec/deployment.yml"
    answers = decide([{"action": a, "resource": target} for a in ("s3:PutObject", "s3:DeleteObject", "s3:GetObject")], identity=[admin, guard])
    assert [a["decision"] for a in answers] == ["ExplicitlyDenied", "ExplicitlyDenied", "Allowed"]


def test_the_state_machine_role_may_start_exactly_the_three_projects():
    policy = json.loads(planned()["module.step_functions.aws_iam_role_policy.step_functions_codebuild[0]"]["policy"])
    assert {r.split(":project/")[1] for r in policy["Statement"][0]["Resource"]} == {
        planned()[a]["name"] for a, authority in PROJECTS.items() if authority != "frontier"}


def test_every_control_resource_carries_the_protected_name():
    """The guard protects names. A resource of these modules without the prefix would be open."""
    named = {a: v["name"] for a, v in planned().items() if isinstance(v.get("name"), str)} | {
        a: v["bucket"] for a, v in planned().items() if ".aws_s3_bucket." in a}
    stray = {a: n for a, n in named.items() if PREFIX not in n and ".aws_iam_role_policy." not in a}
    assert stray == {}
