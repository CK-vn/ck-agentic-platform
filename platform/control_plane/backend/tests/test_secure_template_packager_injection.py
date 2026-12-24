"""Ordinary templates: a parameter value is data in the archive, the build and the IaC.

Real `/deployments` route -> real packager -> the archive it uploaded -> the real shared
buildspec -> the template's real scripts. Only tools that reach a network are stubs; see
`secure_executor_harness`. A value that any shell or Python evaluates leaves a sentinel file.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from moto import mock_aws

from secure_alt_deploy_world import REGION, World
from secure_executor_harness import CONTROL_PLANE, HOSTILE, LEGITIMATE, REPO, Job, shell, unpack
from secure_gate_fakes import policy

from api.routes import deployments
from secure import deploy_inputs
from services.template_catalog import TemplateCatalog
from services.zip_service import ZipService

pytestmark = pytest.mark.usefixtures("released_gateway_image")

TFVARS = "deploy.auto.tfvars.json"
REFERENCE = REPO / "applications" / "reference_implementations"
#: The one raw secret the matrix supplies (the platform externalizes it). In no archive, ever.
ADMIN_PASSWORD = "Granite7TypedByOperator"
PLACEHOLDER = re.compile(rb"\$\{([A-Z_]+)\}")


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.WARNING)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        w.policies.policies = [policy(mode="auto_approve")]
        w.archives, create = [], ZipService.create_zip
        monkeypatch.setattr(ZipService, "create_zip", lambda self, files: w.archives.append(create(self, files)) or w.archives[-1])
        yield w


@pytest.fixture
def job(tmp_path):
    if not shutil.which("jq"):
        pytest.skip("jq is required for the executor regressions")
    return Job(tmp_path / "job")


#: Takes only its own name as project_name (template.json declares a one-value enum).
FIXED_NAME = "market-surveillance"


def _deploy(world, template_id, params=None, **over):
    """(archive bytes, execution input) of an accepted deployment."""
    extra = {"langfuse_admin_email": "ops@example.com", "langfuse_admin_password": ADMIN_PASSWORD} if template_id == "foundation-stack" else {}
    extra |= {p.name: REGION if "region" in p.name else "x1" for p in deployments.get_catalog().get_template(template_id).metadata.parameters or []
              if p.required and p.name not in extra}
    name = {} if template_id == FIXED_NAME else {"project_name": "p1"}
    r = world.post("create", {**name, **extra, **(params or {})}, template_id=template_id, **over)
    assert r.status_code == 201, r.text
    # A template without pipeline jobs is packaged and delivered to S3, and starts nothing.
    data, sent = world.archives[-1], world.sfn.inputs[-1] if world.sfn.inputs else {}
    world.finish()
    assert ADMIN_PASSWORD.encode() not in b"".join(unpack(data).values())
    if not sent:
        return data, sent
    # moto garbles a body sent in more than one chunk (1 MiB each), so read the original.
    stored = world.s3.get_object(Bucket=sent["s3_bucket"], Key=sent["s3_key"])["Body"].read()
    assert stored == data or len(data) > 1024 * 1024
    return data, sent


def _catalog(monkeypatch, tmp_path, files):
    root = tmp_path / "catalog" / "t1"
    meta = {"id": "t1", "name": "T", "description": "d", "parameters": [],
            "deployment_patterns": [{"id": "terraform", "path": "iac/terraform"}],
            "jobs": [{"name": "onboarding", "incoming_event": "a", "outgoing_event": "b"}]}
    for name, text in {**files, "template.json": json.dumps(meta)}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    catalog = TemplateCatalog(templates_dir=str(root.parent))
    monkeypatch.setattr(deployments, "get_catalog", lambda: catalog)
    return root


def _templates():
    from core.config import settings

    catalog = TemplateCatalog(settings.TEMPLATES_DIR, extra_dirs=[str(REFERENCE)])
    return sorted(t.metadata.id for t in catalog.list_templates())


TEMPLATES = _templates()


def test_the_matrix_covers_the_reference_implementations_and_platform_templates():
    assert {"foundation-stack", "llm-gateway", *(p.parent.name for p in REFERENCE.glob("*/template.json"))} <= set(TEMPLATES)


# --- the packager ---------------------------------------------------------------------------


@pytest.mark.parametrize("template_id", TEMPLATES)
def test_the_archive_is_the_template_source_plus_a_data_file(world, template_id):
    """A caller may name ANY variable a script uses, declared or not, so all are tried."""
    template = deployments.get_catalog().get_template(template_id)
    root, schema = Path(template.path), deploy_inputs.template_inputs(template)
    names = {m.decode().lower() for p in root.rglob("*") if p.is_file() for m in PLACEHOLDER.findall(p.read_bytes())}
    # Left out: values the API refuses here or, for the foundation stack's name, replaces itself.
    left_out = {"aws_region", "framework"} | ({"project_name"} if template_id in ("foundation-stack", FIXED_NAME) else set())
    params = {}
    for i, name in enumerate(sorted(names | {"home", "account_id", "script_dir", "project_name"})):
        normal = name.replace("_", "")
        if name not in left_out and normal not in schema.sensitive and not deploy_inputs._SENSITIVE_NAME.search(normal):
            params[name] = HOSTILE[i % len(HOSTILE)]
    assert len(params) >= 3
    data, sent = _deploy(world, template_id, params)
    files = unpack(data)
    values = [f for f in files if Path(f).name == TFVARS]
    assert TFVARS in values
    for name in values:
        assert {k: v for k, v in json.loads(files.pop(name)).items() if k in params} == params
    changed = [name for name, content in files.items() if content != (root / name).read_bytes()]
    assert changed == [], "parameter values were written into template source"


@pytest.mark.parametrize("value", HOSTILE)
def test_no_value_reaches_an_archived_script(world, monkeypatch, tmp_path, value):
    source = '#!/bin/sh\necho "${PROJECT_NAME}" ${ANY_NAME} \'${HOME}\'\n'
    _catalog(monkeypatch, tmp_path, {"deploy.sh": source, "x.py": 'NAME = "${PROJECT_NAME}"\n'})
    files = unpack(_deploy(world, "t1", {"project_name": value, "any_name": value, "home": value})[0])
    assert files["deploy.sh"].decode() == source
    assert files["x.py"] == b'NAME = "${PROJECT_NAME}"\n'
    assert json.loads(files[TFVARS]) == {"project_name": value, "any_name": value, "home": value}


# --- the executor and the template scripts --------------------------------------------------

SCRIPTED = sorted(p.parent.name for p in REFERENCE.glob("*/deploy.sh"))
#: Runs under stubs all the way to its own last step; the others need real cloud answers.
COMPLETES = {"deploy": {"merchant-onboarding", "secure-agentcore-app", "shopping-concierge-agent"},
             "destroy": {"merchant-onboarding", "secure-agentcore-app", "shopping-concierge-agent", "kyc-governance-insights"}}
#: Text parameters each template's scripts read.
READS = {"secure-agentcore-app": "admin_email", "kyc-governance-insights": "governance_ssm_prefix", "agent-safety": "agent_name"}


@pytest.mark.parametrize("action", ["deploy", "destroy"])
# The fixed-name template accepts no other project_name and one deployment per account; its
# script's handling of a hostile stored value is in test_secure_destroy_teardown.
@pytest.mark.parametrize("template_id", [t for t in SCRIPTED if t != FIXED_NAME])
def test_the_real_scripts_never_execute_a_value(world, tmp_path, template_id, action):
    field = READS.get(template_id, "project_name")
    archives = [_deploy(world, template_id, {"project_name": value, field: value}, deployment_name=value.replace("\n", " "),
                        key=f"idem-{template_id}-{i:04d}") for i, value in enumerate(HOSTILE)]

    def build(i):
        data, sent = archives[i]
        job = Job(tmp_path / f"job{i}")
        proc = job.run(data, {**sent, "action": action})
        assert job.calls("aws", "sts"), proc.stderr  # the build started
        if template_id in COMPLETES[action]:
            assert proc.returncode == 0, (HOSTILE[i], proc.stdout[-1500:], proc.stderr[-1500:])

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(build, range(len(archives))))


@pytest.mark.parametrize("value", HOSTILE + LEGITIMATE)
def test_a_cdk_context_value_arrives_unchanged(world, job, value):
    data, sent = _deploy(world, "merchant-onboarding", {"project_name": value})
    assert job.run(data, sent).returncode == 0, job.proc.stderr
    (argv,) = job.calls("npx", "cdk", "deploy")
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--context"] == [f"project_name={value}", f"aws_region={REGION}"]


@pytest.mark.parametrize("value", HOSTILE + LEGITIMATE + ["ops+alerts@example.com"])
def test_the_admin_email_reaches_cloudformation_unchanged(world, job, value):
    """`admin_email` reached this script ONLY through text substitution into Python source."""
    data, sent = _deploy(world, "secure-agentcore-app", {"admin_email": value})
    assert job.run(data, sent).returncode == 0, job.proc.stderr
    written = json.loads((job.work / "infrastructure/cloudformation/parameters/dev-parameters.json").read_text())
    assert {p["ParameterKey"]: p["ParameterValue"] for p in written}["AdminEmail"] == value


def test_the_admin_email_default_is_kept(world, job):
    data, sent = _deploy(world, "secure-agentcore-app")
    assert job.run(data, sent).returncode == 0, job.proc.stderr
    written = json.loads((job.work / "infrastructure/cloudformation/parameters/dev-parameters.json").read_text())
    assert {p["ParameterKey"]: p["ParameterValue"] for p in written}["AdminEmail"] == "admin@example.com"


@pytest.mark.parametrize("value, identifier", [
    ("x'or(\nopen('s','w')\n)or'x", "xoropenswor"),        # 14-character lines of valid Python
    ("'or exit()#", "orexit"),
    ('a","b":"c', "abc"),                                 # JSON in deployment-config.json
    ("My-Shop_2", "myshop2"),                              # the supported form, unchanged
    ("a-very-long-project-name", "averylongproje"),
])
@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_the_amplify_identifier_is_alphanumeric(world, job, value, identifier, action):
    data, sent = _deploy(world, "shopping-concierge-agent", {"project_name": value})
    assert job.run(data, {**sent, "action": action}).returncode == 0, job.proc.stderr
    config = json.loads((job.work / "deployment-config.json").read_text())
    assert set(config) == {"deploymentId"}
    assert re.fullmatch("[a-z0-9]{1,14}", config["deploymentId"]) and config["deploymentId"].startswith(identifier[:8])
    assert "Collected" in job.proc.stdout or action == "destroy"


def test_a_name_with_no_usable_character_is_refused(world, job):
    data, sent = _deploy(world, "shopping-concierge-agent", {"project_name": "\u4e16--"})
    assert job.run(data, sent).returncode != 0
    assert job.calls("npm") == []


@pytest.mark.parametrize("framework", ["langchain_langgraph", "strands"])
def test_the_kyc_teardown_uses_the_deployed_framework_state(world, job, framework):
    """`framework` also reached destroy.sh only through substitution of its state key."""
    data, sent = _deploy(world, "kyc-governance-insights", {"framework": framework})
    assert job.run(data, {**sent, "action": "destroy"}).returncode == 0, job.proc.stderr
    keys = {a for c in job.calls("terraform", "init") for a in c if "key=" in a}
    assert keys == {f"-backend-config=key=foundry/kyc_governance_insights/{framework}/{m}/terraform.tfstate" for m in ("ui", "runtime", "infra")}


@pytest.mark.parametrize("action", ["deploy", "destroy"])
@pytest.mark.parametrize("framework", ["../../other", "x y", "$(touch SENTINEL)"])
def test_an_unknown_kyc_framework_is_refused(world, job, framework, action):
    data, sent = _deploy(world, "kyc-governance-insights", {"framework": framework})
    assert job.run(data, {**sent, "action": action}).returncode != 0
    assert job.calls("terraform") == []


# --- the executor's own IaC branches ----------------------------------------------------------


@pytest.mark.parametrize("value", [v for v in HOSTILE + LEGITIMATE if len(v) <= 100])
def test_the_deployment_name_is_one_argument(world, monkeypatch, tmp_path, job, value):
    _catalog(monkeypatch, tmp_path, {"cdk.json": "{}"})
    data, sent = _deploy(world, "t1", deployment_name=value, iac_type="cdk")
    assert job.run(data, sent).returncode == 0, job.proc.stderr
    (argv,) = job.calls("cdk", "deploy")
    assert argv == ["cdk", "deploy", "--all", "--require-approval", "never", "--context",
                    f"deploymentId={sent['deployment_id']}", "--context", f"projectName={value}",
                    "--outputs-file", f"{job.root}/cdk_outputs.json"]


@pytest.mark.parametrize("value", [v for v in HOSTILE + LEGITIMATE if len(v) <= 100])
def test_the_cloudformation_project_name_is_one_argument(world, monkeypatch, tmp_path, job, value):
    _catalog(monkeypatch, tmp_path, {"template.yaml": "Resources: {}\n"})
    data, sent = _deploy(world, "t1", deployment_name=value, iac_type="cloudformation")
    assert job.run(data, sent).returncode == 0, job.proc.stderr
    (argv,) = job.calls("aws", "cloudformation", "deploy")
    i = argv.index("--parameter-overrides")
    assert argv[i + 1:i + 4] == [f"ProjectName={value}", "--region", REGION]
    assert re.fullmatch(r"[A-Za-z0-9-]{1,128}", argv[argv.index("--stack-name") + 1])


def _tfvars(directory: Path) -> dict:
    """What Terraform would load, later files winning. Text HCL is not data: refuse it."""
    merged = {}
    for f in sorted(directory.glob("*.auto.tfvars*")):
        assert f.name.endswith(".json"), f"{f.name} is built from text"
        merged.update(json.loads(f.read_text()))
    return merged


HCL = 'x"\ncreate_fleet_dashboard = true\nimage_tag = "evil'


@pytest.mark.parametrize("value", HOSTILE + [HCL, "${file(\"/etc/passwd\")}", "%{ if true }x%{ endif }"])
def test_foundry_values_reach_terraform_as_data(world, job, value):
    r = world.post("foundry", {"GUARDRAIL_ID": value, "GUARDRAIL_VERSION": value}, deployment_name=value[:100])
    assert r.status_code == 201, r.text
    sent = world.sfn.inputs[-1]
    data = world.s3.get_object(Bucket=sent["s3_bucket"], Key=sent["s3_key"])["Body"].read()
    platform = {"LANGFUSE_HOST": value, "AVA_FSI_APP_SIGNING_SECRET": "platform-signing", "AVA_UI_LOGIN_URL": "https://ava.example.com/login?a=b&c=d"}
    assert job.run(data, sent, **platform).returncode == 0, job.proc.stderr[-2000:]
    runtime = _tfvars(job.work / "runtime")
    assert {k: runtime[k] for k in ("guardrail_id", "guardrail_version", "langfuse_host")} == dict.fromkeys(
        ("guardrail_id", "guardrail_version", "langfuse_host"), sent["parameters"]["GUARDRAIL_ID"])
    assert sent["parameters"]["GUARDRAIL_ID"] == value
    assert [runtime[k] for k in ("enable_agentcore_observability", "enable_xray_transaction_search", "create_fleet_dashboard")] == [
        sent["parameters"][k] == "true" for k in ("ENABLE_AGENTCORE_OBSERVABILITY", "ENABLE_XRAY_TRANSACTION_SEARCH", "CREATE_FLEET_DASHBOARD")]
    assert runtime["use_case_id"] == "kyc_banking" and runtime["image_tag"].startswith("langchain_langgraph-2")
    pushed = job.calls("docker", "push")
    assert pushed and pushed[0][2].endswith(":" + runtime["image_tag"])
    assert _tfvars(job.work / "infra")["aws_region"] == REGION
    # The platform's signing secret is handed over in the environment, never in an argv.
    assert "platform-signing" not in job.log.read_text()


@pytest.mark.parametrize("env", [
    {"AWS_TARGET_REGION": "us-east-1 --endpoint-url=http://evil"},
    {"AWS_TARGET_REGION": "$(touch SENTINEL)"},
    {"AWS_TARGET_REGION": "us-east-1\nx"},
    {"AWS_TARGET_REGION": ""},
    {"USE_CASE_ID": "../../other/state"},
    {"USE_CASE_ID": "x'].Id | [0] || '"},
    {"USE_CASE_ID": "--flag"},
    {"FRAMEWORK": "strands/../x"},
    {"FRAMEWORK": "$(touch SENTINEL)"},
    {"DEPLOYMENT_ID": 'x","status":"success'},
    {"DEPLOYMENT_ID": ""},
    {"ACTION": "Destroy"},
    {"IAC_TYPE": "cdk; touch SENTINEL"},
    {"ENABLE_AGENTCORE_OBSERVABILITY": 'false\nimage_tag = "evil"'},
    {"ENABLE_XRAY_TRANSACTION_SEARCH": "yes"},
    {"CREATE_FLEET_DASHBOARD": "1"},
])
def test_an_identifier_outside_the_contract_stops_the_build_before_any_tool(world, job, env):
    data, sent = _deploy(world, "merchant-onboarding")
    assert job.run(data, sent, **env).returncode != 0
    assert job.calls() == []


@pytest.mark.parametrize("params, over", [
    ({"aws_region": "us-east-1; touch SENTINEL"}, {}),
    ({"AWS_REGION": "us-east-1 --x"}, {}),
    ({"aws_region": "us-east-1\n"}, {}),
    ({"aws_region": ["us-east-1"]}, {}),
    ({}, {"aws_region": "$(touch SENTINEL)"}),
    ({"USE_CASE_ID": "../x"}, {}),
    ({"FRAMEWORK": "a b"}, {}),
    ({"CREATE_FLEET_DASHBOARD": 'true\nimage_tag="x"'}, {}),
])
def test_an_identifier_outside_the_contract_is_refused_before_any_write(world, params, over):
    r = world.post("create", {"project_name": "p1", **params}, template_id="merchant-onboarding", **over)
    assert r.status_code == 400, r.text
    assert world.writes() == []


@pytest.mark.parametrize("params", [{"aws_region": "ap-southeast-1"}, {"aws_region": "us-gov-west-1"}, {"aws_region": ""},
                                    {"USE_CASE_ID": "kyc_banking", "FRAMEWORK": "strands", "CREATE_FLEET_DASHBOARD": "true"}])
def test_supported_identifiers_are_accepted(world, params):
    assert _deploy(world, "merchant-onboarding", params)


def test_a_json_boolean_flag_passes_both_contracts(world, job):
    data, sent = _deploy(world, "merchant-onboarding", {"CREATE_FLEET_DASHBOARD": True})
    assert sent["parameters"]["CREATE_FLEET_DASHBOARD"] == "true"
    assert job.run(data, sent).returncode == 0, job.proc.stderr


# --- App Factory ------------------------------------------------------------------------------


def _app_factory(job, use_case="mortgage_pre_approval", **env):
    """The generate-then-deploy script on the real sources; `python3 -m app_factory.builder` is
    the code generator itself (a model run) and is replaced by a no-op."""
    af = REPO / "applications" / "app_factory"
    for src, dst in {af: "app_factory", REPO / "applications/fsi_foundry/foundations/iac/agentcore": "iac",
                     REPO / "applications/fsi_foundry/foundations/docker": "docker"}.items():
        shutil.copytree(src, job.work / dst, ignore=shutil.ignore_patterns("node_modules", ".terraform", "ui-template"))
    docs = job.root / "app_factory_workspace/applications/fsi_foundry/use_cases" / use_case / "docs"
    docs.mkdir(parents=True)
    (docs / "use-case.md").write_text("about\n")
    proc = subprocess.run(["bash", "-c", job.private((af / "deploy.sh").read_text())], cwd=job.work, capture_output=True,
                          text=True, timeout=120, env=job.env(
        SUBMISSION_ID="s-1", USE_CASE_ID=use_case, FRAMEWORK="strands", AWS_TARGET_REGION=REGION, DEPLOYMENT_ID="d-1",
        ARCHIVE_BUCKET="b", APP_FACTORY_TABLE_NAME="t", **env))
    job.assert_nothing_executed()
    return proc


def test_the_app_factory_build_writes_data(job):
    proc = _app_factory(job)
    assert proc.returncode == 0, proc.stderr[-2000:]
    iac = job.root / "app_factory_workspace/applications/fsi_foundry/foundations/iac/agentcore"
    assert _tfvars(iac / "infra")["use_case_id"] == "mortgage_pre_approval"
    assert _tfvars(iac / "runtime")["image_tag"] == "strands-latest"
    assert job.outputs()["about_markdown"] == "about\n"


@pytest.mark.parametrize("use_case", ["a';touch SENTINEL;'", 'x"""+str(open("SENTINEL","w"))+"""', "a.b", "x y", "$(touch SENTINEL)"])
def test_an_app_factory_name_that_is_not_an_identifier_is_refused(job, use_case):
    proc = _app_factory(job, use_case)
    assert proc.returncode != 0
    assert job.calls() == []


@pytest.mark.parametrize("name, ok", [("mortgage-pre-approval", True), ("Mortgage Pre Approval", True), ("x;touch SENTINEL", False),
                                      ("a import *; import os #", False), ("../x", False), ("", False), ("caf\u00e9", False)])
def test_the_app_factory_route_accepts_only_identifiers(name, ok):
    from fastapi import HTTPException

    from api.routes import app_factory

    if ok:
        assert re.fullmatch("[a-z0-9_]+", app_factory._use_case_name({"use_case_name": name}))
    else:
        with pytest.raises(HTTPException) as e:
            app_factory._use_case_name({"use_case_name": name})
        assert e.value.status_code == 400


def test_the_app_factory_builder_puts_no_name_into_python_source():
    text = (REPO / "applications/app_factory/builder.py").read_text()
    assert not re.search(r'''f["'][^"'\n]*import[^"'\n]*\{''', text)


# --- Terraform: provisioners and rendered edge functions ------------------------------------------

IAC_ROOTS = [CONTROL_PLANE / "templates", REFERENCE, REPO / "applications/fsi_foundry/foundations/iac"]
#: Interpolations that no request can influence.
FIXED = re.compile(r"^(path\.module|data\.aws_(region|caller_identity)\.current\.\w+|aws_ecr_repository\.\w+\.repository_url)$")
#: G's image-build file: `litellm_version` is held to an exact release by its variable's validation.
#: market-surveillance: deploy.sh deletes the parameter file, so these variables keep their defaults.
NOT_PARAMETERS = {"platform/control_plane/templates/llm-gateway/iac/terraform/modules/litellm/ecr.tf",
                  "applications/reference_implementations/market-surveillance/infrastructure/modules/db-seeder/main.tf",
                  "applications/reference_implementations/market-surveillance/infrastructure/modules/api-gateway/main.tf",
                  "applications/reference_implementations/market-surveillance/infrastructure/modules/ecr/main.tf"}


def _provisioners():
    for root in IAC_ROOTS:
        for path in sorted(root.rglob("*.tf")):
            if ".terraform" in path.parts:
                continue
            for m in re.finditer(r'provisioner "local-exec" \{\n(.*?)\n  \}\n', path.read_text(), re.S):
                yield str(path.relative_to(REPO)), m[1]


def test_no_provisioner_command_contains_a_variable():
    found = {}
    for path, block in _provisioners():
        command = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n\s*EOT", block, re.S)[1]
        exprs = [e for e in re.findall(r"(?<!\$)\$\{([^}]*)\}", command) if not FIXED.match(e)]
        if exprs and path not in NOT_PARAMETERS:
            found[path] = exprs
    assert found == {}


def test_the_excluded_provisioners_really_have_no_parameter():
    variables = (CONTROL_PLANE / "templates/llm-gateway/iac/terraform/variables.tf").read_text()
    assert 'regex("^v[0-9]+\\\\.[0-9]+\\\\.[0-9]+$", var.litellm_version)' in variables
    script = (REFERENCE / "market-surveillance/deploy.sh").read_text()
    for d in ("", "infrastructure/foundations/", "infrastructure/app-infra/"):
        assert f"rm -f {d}{TFVARS}\n" in script


def _provision(job, path, value):
    """Render one provisioner as Terraform does and run it with every input set to `value`."""
    (block,) = [b for p, b in _provisioners() if p == path]
    body = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n(\s*)EOT", block, re.S)[1]
    indent = min(len(line) - len(line.lstrip()) for line in body.splitlines() if line.strip())
    body = "\n".join(line[indent:] for line in body.splitlines())
    given = lambda e: {"path.module": str(job.root)}.get(e) or ("false" if "force" in e or "patch" in e else REGION if "region" in e else value)  # noqa: E731
    command = re.sub(r"(?<!\$)\$\{([^}]*)\}", lambda m: given(m[1]), body).replace("$${", "${")
    env_block = re.search(r"environment = \{\n(.*?)\n    \}", block, re.S)
    env = {k: given(e) for k, e in re.findall(r"^\s*(\w+)\s*=\s*(.+)$", env_block[1], re.M)} if env_block else {}
    proc = subprocess.run(["/bin/sh", "-c", job.private(command)], cwd=job.root, env=job.env(**env), capture_output=True, text=True, timeout=60)
    job.assert_nothing_executed()
    return proc


PROVISIONERS = [
    "platform/control_plane/templates/foundation-stack/iac/terraform/modules/langfuse/ecr.tf",
    "platform/control_plane/templates/foundation-stack/iac/terraform_eks/modules/langfuse/eks.tf",
    "platform/control_plane/templates/foundation-stack/iac/terraform_eks/modules/langfuse/langfuse.tf",
    "platform/control_plane/templates/foundation-stack/iac/terraform_eks_pods/modules/langfuse/eks.tf",
    "platform/control_plane/templates/foundation-stack/iac/terraform_eks_pods/modules/langfuse/langfuse.tf",
    "applications/reference_implementations/kyc-governance-insights/iac/terraform/runtime/main.tf",
    "applications/fsi_foundry/foundations/iac/agentcore/runtime/main.tf",
]


@pytest.mark.parametrize("path", PROVISIONERS)
def test_a_provisioner_receives_values_as_data(tmp_path, path):
    for i, value in enumerate(v for v in HOSTILE if "/" not in v):
        job = Job(tmp_path / str(i))
        _provision(job, path, value)
        words = [a for c in job.calls() for a in c]
        assert any(value in a for a in words), "the value did not arrive unchanged"


EDGE = ["applications/reference_implementations/kyc-governance-insights/iac/terraform/ui/cloudfront/jwt_auth.js.tftpl",
        "applications/reference_implementations/market-surveillance/infrastructure/modules/cloudfront/ava_sso_function.js.tftpl",
        "applications/reference_implementations/sales-recommend/infrastructure/modules/cloudfront/ava_sso_function.js.tftpl",
        "applications/fsi_foundry/foundations/iac/agentcore/ui/cloudfront/jwt_auth.js.tftpl",
        "platform/control_plane/templates/foundation-stack/iac/terraform/modules/langfuse/lambda_auto_login.js",
        "platform/control_plane/templates/llm-gateway/iac/terraform/modules/litellm/cf_auth.js.tftpl"]


@pytest.mark.parametrize("path", EDGE)
@pytest.mark.parametrize("value", ["https://ava.example.com/login?a=b&c=d", '";globalThis.SENTINEL=1;"', "';globalThis.SENTINEL=1;'", "a\\", "a\nb"])
def test_an_edge_function_holds_values_as_string_literals(path, value):
    """`ava_ui_login_url` is a root variable, so a request parameter of that name sets it."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node is required to load the rendered function")

    def render(m):
        inner = re.fullmatch(r"jsonencode\((\w+)\)", m[1])
        return json.dumps(value) if inner else value

    text = re.sub(r"(?<!\$)\$\{([^}]*)\}", render, (REPO / path).read_text())
    lines = [line for line in text.replace(value, "\0").splitlines() if re.match(r"(var|const) \w*(SIGNING_SECRET|LOGIN_URL) =", line)]
    assert len(lines) == 2
    program = "\n".join(lines).replace("\0", value)
    names = re.findall(r"(?:var|const) (\w+) =", program)
    program += f"\nconsole.log(JSON.stringify([{','.join(names[:2])}, typeof globalThis.SENTINEL]))"
    out = subprocess.run([node, "-e", program], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [value, value, "undefined"]


def test_values_in_rendered_terraform_text_are_encoded():
    """`project_name` reaches a CloudFront function and the Helm values of the EKS variants."""
    helm = CONTROL_PLANE / "templates/foundation-stack/iac"
    files = [REFERENCE / "sales-recommend/infrastructure/modules/cloudfront/main.tf",
             *(helm / v / "modules/langfuse/langfuse.tf" for v in ("terraform_eks", "terraform_eks_pods"))]
    for path in files:
        lines = [line.strip() for line in path.read_text().splitlines()
                 if re.match(r"\s*(url: |'www-authenticate': )", line)]
        assert lines and all("${jsonencode(" in line for line in lines), path


# --- project downloads ------------------------------------------------------------------------------


@pytest.mark.parametrize("value", HOSTILE)
def test_a_generated_project_never_embeds_unsafe_text(value):
    from services.substitution_service import SubstitutionService

    with pytest.raises(ValueError, match="PROJECT_NAME") as e:
        SubstitutionService().substitute_variables({"run.sh": b"echo ${PROJECT_NAME}\n"}, {"PROJECT_NAME": value})
    assert value not in str(e.value)


def test_a_generated_project_keeps_the_supported_values():
    from services.substitution_service import SubstitutionService

    files = {"a.tf": b'x = "${PROJECT_NAME}-${AWS_REGION}" # ${UNKNOWN}\n', "b": b"\xff${PROJECT_NAME}", "c": b"none"}
    out = SubstitutionService().substitute_variables(files, {"PROJECT_NAME": "my-agent.v2", "AWS_REGION": REGION, "TAGS": {"a b": HOSTILE[0]}})
    assert out == {"a.tf": b'x = "my-agent.v2-us-east-1" # ${UNKNOWN}\n', "b": files["b"], "c": b"none"}


def test_only_the_project_download_uses_text_substitution():
    src = CONTROL_PLANE / "backend" / "src"
    users = {p.relative_to(src).as_posix() for p in src.rglob("*.py") if "substitute_variables(" in p.read_text()}
    assert users == {"services/substitution_service.py", "services/bootstrap_engine.py", "api/routes/projects.py"}


# --- nothing equivalent is left -------------------------------------------------------------------

#: Shell values in interpreter source that no request can influence: (file, variable).
CONSTANT = {
    ("applications/reference_implementations/market-surveillance/deploy.sh", "ENVIRONMENT"),       # ENVIRONMENT="dev"
    ("applications/reference_implementations/market-surveillance/deploy.sh", "SEED_RESPONSE"),     # a fixed path
    ("applications/reference_implementations/market-surveillance/scripts/deploy-backend.sh", "ci_name"),  # loop over literals
    ("applications/reference_implementations/case-management/deploy.sh", "DEPLOYED_STATE"),        # a fixed path
    ("applications/reference_implementations/agentcore-in-a-box/deploy.sh", "OUTPUTS_FILE"),       # "u" + deployment id
}
_VAR = re.compile(r"(?<!\\)\$\{?([A-Za-z_]\w*)")


def _executor_scripts():
    yield from (p for root in (REFERENCE, REPO / "applications/app_factory", CONTROL_PLANE / "templates")
                for p in sorted(root.rglob("*.sh")) if "node_modules" not in p.parts)


def test_no_script_the_executor_runs_builds_code_from_a_value():
    found = set()
    for path in _executor_scripts():
        text, name = path.read_text(), str(path.relative_to(REPO))
        code = [m[1] for m in re.finditer(r'(?:python3?|node)\s+-[cep]\s+"((?:[^"\\]|\\.)*)"', text)]
        code += [m[2] for m in re.finditer(r"(?:python3?|node|bash|sh)\b[^\n|]*<<-?[ ]*([A-Z]+)\b[^\n]*\n(.*?)\n\1\b", text, re.S)]
        code += [m[0] for m in re.finditer(r"^[^#\n]*(?:^|[\s;&|(])(?:eval|(?:ba)?sh -c)\s[^\n]*", text, re.M)
                 if "aws configure export-credentials" not in m[0] and "yq eval" not in m[0]]
        found |= {(name, v) for c in code for v in _VAR.findall(c)}
    assert found - CONSTANT == set()


def test_no_foundry_test_script_puts_agent_output_into_python_source():
    """`POST /deployments/{id}/run-script` runs these in the backend on what an agent answered."""
    scripts = sorted((REPO / "applications/fsi_foundry/scripts/use_cases").rglob("*.sh"))
    assert scripts
    found = {(p.name, v) for p in scripts for m in re.finditer(r'python3?\s+-c\s+"((?:[^"\\]|\\.)*)"', p.read_text())
             for v in _VAR.findall(m[1])}
    assert found == set()


def test_the_buildspec_builds_no_configuration_from_text():
    text = (CONTROL_PLANE / "infrastructure/modules/codebuild/buildspec.yml").read_text()
    commands = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"<<-?\s*[A-Za-z]", commands), "an unquoted heredoc expands values into text"
    for name in ("AWS_TARGET_REGION", "DEPLOYMENT_NAME", "DEPLOYMENT_ID", "ARCHIVE_KEY", "ARCHIVE_BUCKET", "STATE_BUCKET"):
        assert not re.search(rf'''(?:^|[ =/'])\$\{{?{name}\}}?(?:[ /'.]|$)''',
                             re.sub(r'"[^"\n]*"', '""', commands), re.M), f"{name} is expanded unquoted"
