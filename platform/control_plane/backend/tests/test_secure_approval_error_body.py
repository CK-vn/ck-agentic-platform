"""`/approve`: the 502 that explains a refused execution must reach the caller.

Separate from the deploy-input work on purpose: this is the only behaviour changed in
`approval_requests.py`. DynamoDB returns numbers as `Decimal`, which JSONResponse cannot
serialize, so the row inside the error detail turned the explanation into a bare 500.
"""

from __future__ import annotations

import pytest
from moto import mock_aws

from secure_alt_deploy_world import REGION, World


@pytest.fixture
def world(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        yield World(monkeypatch)


def test_the_reason_survives_the_decimals_of_the_approval_row(world):
    world.seed_platform()
    assert world.post("foundry").status_code == 202
    world.seed_deployment("foundation-stack", {"langfuse_host": "https://other.example.com"}, "fdn-1")
    r = world.approve()
    assert r.status_code == 502, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "decision_recorded_side_effect_failed" and "new approval" in detail["message"]
    assert detail["request"]["quorum"] == 1 and detail["request"]["status"] == "approved"
    assert "command_payload" not in detail["request"]
