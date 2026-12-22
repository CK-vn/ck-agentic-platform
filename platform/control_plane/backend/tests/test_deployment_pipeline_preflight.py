"""Missing deployment infrastructure must fail before storage side effects."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from api.routes import deployments
from models.deployment import DeploymentCreate


def test_unconfigured_pipeline_refuses_before_creating_resources(monkeypatch):
    template = SimpleNamespace(metadata=SimpleNamespace(parameters=[], type="foundation"))
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _: template))
    monkeypatch.setattr(deployments, "has_pipeline_jobs", lambda _: True)
    monkeypatch.setattr(deployments.settings, "STATE_MACHINE_ARN", "")
    storage = Mock()
    monkeypatch.setattr(deployments, "get_deploy_svc", storage)
    request = Request({"type": "http", "headers": []})
    payload = DeploymentCreate(deployment_name="langfuse", template_id="foundation-stack", iac_type="terraform", aws_region="us-east-1", parameters={})
    with pytest.raises(HTTPException) as result:
        deployments.create_deployment(payload, request)
    assert result.value.status_code == 503
    assert "pipeline" in result.value.detail
    storage.assert_not_called()
