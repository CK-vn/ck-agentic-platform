"""IAM the Secure gateway runtime reads need, scoped as tightly as AWS allows.

Derived from the actual calls in lane E's gateway code (`secure/gateway.py`, `api/routes/llm_gateway.py`):

* `ssm.get_parameter(Name=<binding.config_parameter_arn>)`: a plain String read (no
  WithDecryption), one call per registered binding, in the binding's region. AWS supports
  resource-level scoping, so it is granted only on the exact ARNs passed in
  `SecureConfigParameterArns` (the same list the registry reconcile uses); never a wildcard.
* `bedrock.get_foundation_model_availability(modelId=...)`: per the AWS Service Authorization
  Reference this action has NO resource type and NO condition key, so `Resource: *` is the only
  possible scope. It is read-only and never accepts a marketplace agreement. It is already
  covered by the older `bedrock:Get*` statement; the dedicated statement keeps the dependency
  explicit if that broad statement is ever narrowed.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path

import pytest

AWS_BACKEND = Path(__file__).resolve().parents[2] / "infrastructure" / "aws-backend"
pytestmark = pytest.mark.skipif(not AWS_BACKEND.is_dir(), reason="infrastructure/ is not mounted in this environment")


def _service():
    return json.loads((AWS_BACKEND / "service.json").read_text())


def _all_statements():
    """(policy name, condition or None, statement) for every task-role statement."""
    for pol in _service()["Resources"]["TaskRole"]["Properties"]["Policies"]:
        cond = None
        if "Fn::If" in pol:
            cond, pol, _ = pol["Fn::If"]
        for st in pol["PolicyDocument"]["Statement"]:
            scond = cond
            if "Fn::If" in st:
                scond, st, _ = st["Fn::If"]
            yield pol["PolicyName"], scond, st


def _grants(action: str):
    for name, cond, st in _all_statements():
        actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        if st["Effect"] == "Allow" and any(fnmatch.fnmatchcase(action, a) for a in actions):
            yield name, cond, st


def test_the_availability_probe_has_its_own_explicit_read_only_statement():
    hits = [(n, st) for n, _c, st in _grants("bedrock:GetFoundationModelAvailability") if n == "SecureGatewayModelAvailability"]
    assert len(hits) == 1
    st = hits[0][1]
    assert st["Action"] == ["bedrock:GetFoundationModelAvailability"]
    assert st["Resource"] == "*"  # the action supports no resource type and no condition key
    assert "Condition" not in st


def test_the_availability_grant_adds_no_other_bedrock_action():
    for name, _c, st in _all_statements():
        if name == "SecureGatewayModelAvailability":
            assert st["Action"] == ["bedrock:GetFoundationModelAvailability"]
            assert not any(a.endswith("*") for a in st["Action"])


def test_the_binding_config_read_is_the_exact_arn_list_parameter():
    params = _service()["Parameters"]
    assert params["SecureConfigParameterArns"]["Type"] == "CommaDelimitedList" and params["SecureConfigParameterArns"]["Default"] == ""
    reads = [(n, c, st) for n, c, st in _grants("ssm:GetParameter") if n == "SecureIntegrationReadAdapters"]
    assert len(reads) == 1
    _n, cond, st = reads[0]
    assert cond == "HasSecureConfigParams" and st["Resource"] == {"Ref": "SecureConfigParameterArns"}
    assert st["Action"] == ["ssm:GetParameter"]  # not GetParameters/ByPath/History, no WithDecryption target (no kms:Decrypt)


def test_no_statement_reads_ssm_parameters_on_a_wildcard():
    for name, _c, st in _grants("ssm:GetParameter"):
        res = st["Resource"]
        text = json.dumps(res)
        assert "*" not in text, f"{name} grants ssm:GetParameter on a wildcard: {text}"
    for name, _c, st in _grants("ssm:GetParametersByPath"):
        raise AssertionError(f"{name} allows listing parameters by path")
    for name, _c, st in _grants("kms:Decrypt"):
        raise AssertionError(f"{name} allows kms:Decrypt; the gateway config is a plain String parameter")
