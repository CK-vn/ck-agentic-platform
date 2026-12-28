"""Protected coding qualification and live evidence for a Secure gateway binding."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from time import monotonic
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    ValidationError,
)

if TYPE_CHECKING:
    from .contracts import IntegrationBinding

Protocol = Literal["anthropic_messages", "openai_responses"]
PROTOCOLS: Mapping[str, Protocol] = {"claude-code": "anthropic_messages", "codex-cli": "openai_responses"}
OBSERVATION_TTL = timedelta(minutes=5)
_READBACK_SECONDS = 8


class Qualification(BaseModel):
    """The exact passing rehearsal tuple submitted for independent Secure approval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    integration_id: str = Field(pattern=r"^sec-[0-9a-f]{16}$")
    protocol: Protocol
    model_alias: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 .:/_+-]{0,127}$")
    client_version: str = Field(min_length=1, max_length=64)
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    guardrail_id: str = Field(min_length=1, max_length=64)
    guardrail_version: StrictInt = Field(ge=1)
    guardrail_revision: StrictInt = Field(ge=1)
    config_version: StrictInt = Field(ge=1)
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    task_definition_arn: str = Field(pattern=r"^arn:aws(?:-cn|-us-gov)?:ecs:[a-z0-9-]+:\d{12}:task-definition/[A-Za-z0-9_-]+:[1-9]\d*$")
    rehearsed_at: AwareDatetime
    rehearsal_result: Literal["passed"]


class ApprovedQualification(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence: Qualification
    binding_identity: str = Field(pattern=r"^[0-9a-f]{64}$")
    approval_id: str = Field(pattern=r"^cmd-[0-9a-f]{32}$")


class _Readback(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    nonce: str
    task_arn: str
    guardrail_id: str
    guardrail_version: StrictInt = Field(ge=1)
    guardrail_revision: StrictInt = Field(ge=1)
    mode: Literal["enforce", "observe"]
    protocols: tuple[Protocol, ...] = Field(min_length=1, max_length=2)
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ProtectedRouteError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def binding_identity(binding: IntegrationBinding) -> str:
    from . import commands

    return commands.revision_of({
        "integration_id": binding.id, "gateway_endpoint": binding.gateway_endpoint,
        "cluster_arn": binding.cluster_arn, "service_arn": binding.service_arn,
        "config_parameter_arn": binding.config_parameter_arn, "master_secret_arn": binding.master_secret_arn,
    })


def validate_qualification(binding: IntegrationBinding, evidence: Qualification, now: datetime) -> None:
    if evidence.integration_id != binding.id or evidence.rehearsed_at > now:
        raise ProtectedRouteError("protected_qualification_mismatch")
    global_bindings = [g for g in binding.guardrail_bindings if g.scope == "global"]
    if len(global_bindings) != 1:
        raise ProtectedRouteError("protected_guardrail_mismatch")
    guardrail = global_bindings[0]
    if (guardrail.mode != "enforce" or not guardrail.input_enabled or not guardrail.output_enabled
            or (guardrail.guardrail_id, guardrail.numeric_version, guardrail.revision)
            != (evidence.guardrail_id, evidence.guardrail_version, evidence.guardrail_revision)):
        raise ProtectedRouteError("protected_guardrail_mismatch")


def qualification_for(binding: IntegrationBinding, protocol: Protocol, alias: str,
                      client_version: str, now: datetime) -> Qualification:
    approved = binding.protected_qualifications.get(protocol)
    if approved is None:
        raise ProtectedRouteError("protected_qualification_missing")
    evidence = approved.evidence
    if (approved.binding_identity != binding_identity(binding)
            or (evidence.protocol, evidence.model_alias, evidence.client_version) != (protocol, alias, client_version)):
        raise ProtectedRouteError("protected_qualification_mismatch")
    validate_qualification(binding, evidence, now)
    return evidence


@dataclass(frozen=True)
class _ServingFleet:
    deployment_id: str
    target_group: str
    # Sorted tuples of ECS task ARN, target IP, and observed container image digest.
    tasks: tuple[tuple[str, str, str], ...]


def _serving_fleet(binding: IntegrationBinding, evidence: Qualification, ecs: Any, elb: Any,
                   verify_ingress: Callable[[Mapping[str, Any]], None] | None) -> _ServingFleet:
    response = ecs.describe_services(cluster=binding.cluster_arn, services=[binding.service_arn])
    service, = response["services"]
    name = binding.service_arn.rsplit("/", 1)[-1]
    if (response.get("failures") or service["clusterArn"] != binding.cluster_arn
            or service["serviceArn"] != binding.service_arn or service["serviceName"] != name
            or service["status"] != "ACTIVE"):
        raise ProtectedRouteError("protected_fleet_unavailable")
    count = service["desiredCount"]
    deployments = service["deployments"]
    if (not 1 <= count <= 100 or service["runningCount"] != count or service["pendingCount"]
            or len(deployments) != 1 or deployments[0]["status"] != "PRIMARY"
            or deployments[0].get("rolloutState") != "COMPLETED"):
        raise ProtectedRouteError("protected_fleet_unsettled")
    if service["taskDefinition"] != evidence.task_definition_arn:
        raise ProtectedRouteError("protected_config_mismatch")

    load_balancer, = service["loadBalancers"]
    group, port, container_name = (load_balancer["targetGroupArn"], load_balancer["containerPort"],
                                   load_balancer["containerName"])
    task_list = ecs.list_tasks(cluster=binding.cluster_arn, serviceName=name, desiredStatus="RUNNING")
    task_arns = set(task_list["taskArns"])
    if task_list.get("nextToken") or len(task_arns) != count:
        raise ProtectedRouteError("protected_fleet_unsettled")
    response = ecs.describe_tasks(cluster=binding.cluster_arn, tasks=sorted(task_arns))
    tasks = response["tasks"]
    if response.get("failures") or len(tasks) != count or {t["taskArn"] for t in tasks} != task_arns:
        raise ProtectedRouteError("protected_fleet_unavailable")

    serving = []
    for task in tasks:
        if (task["clusterArn"] != binding.cluster_arn or task["group"] != f"service:{name}"
                or task["taskDefinitionArn"] != evidence.task_definition_arn
                or task["lastStatus"] != "RUNNING" or task["desiredStatus"] != "RUNNING"):
            raise ProtectedRouteError("protected_fleet_unsettled")
        container, = [c for c in task["containers"] if c["name"] == container_name]
        if container["lastStatus"] != "RUNNING" or container.get("imageDigest") != evidence.image_digest:
            raise ProtectedRouteError("protected_image_mismatch")
        interface, = container["networkInterfaces"]
        serving.append((task["taskArn"], interface["privateIpv4Address"], container["imageDigest"]))

    # The complete registered set must match. A draining/foreign target can still handle traffic.
    targets = elb.describe_target_health(TargetGroupArn=group)["TargetHealthDescriptions"]
    addresses = {(t["Target"]["Id"], t["Target"]["Port"]) for t in targets}
    if (len(addresses) != count or len(targets) != count or addresses != {(ip, port) for _, ip, _ in serving}
            or any(t["TargetHealth"]["State"] != "healthy" for t in targets)):
        raise ProtectedRouteError("protected_fleet_unsettled")
    if verify_ingress is not None:
        verify_ingress(service)
    return _ServingFleet(deployments[0]["id"], group, tuple(sorted(serving)))


def observe(binding: IntegrationBinding, evidence: Qualification, readback: Callable[[str], Any],
            now: Callable[[], datetime], aws_client: Callable[[str, str], Any], *,
            verify_ingress: Callable[[Mapping[str, Any]], None] | None = None) -> datetime:
    """Bound a new authenticated observation by live ECS/ALB snapshots and the approved tuple.

    The nonce makes cached readbacks unusable. Every task must answer through the bound
    HTTPS endpoint. AWS independently supplies the task identity, address and image digest.
    """
    from botocore.exceptions import BotoCoreError, ClientError
    from core.aws_clients import RoleAssumptionError

    from .clients import VendorFailure

    started = now()
    try:
        ecs, elb, ssm = (aws_client(service, binding.region) for service in ("ecs", "elbv2", "ssm"))

        def snapshot() -> _ServingFleet:
            # The SSM version rejects drift, and the workers must prove which config they loaded.
            config = ssm.get_parameter(Name=binding.config_parameter_arn)["Parameter"]
            value = config.get("Value")
            if (config.get("Version") != evidence.config_version or not isinstance(value, str) or not value
                    or sha256(value.encode("utf-8")).hexdigest() != evidence.config_sha256):
                raise ProtectedRouteError("protected_config_mismatch")
            return _serving_fleet(binding, evidence, ecs, elb, verify_ingress)

        fleet = snapshot()
        all_tasks = {arn for arn, _, _ in fleet.tasks}
        seen = set()
        deadline = monotonic() + _READBACK_SECONDS
        for _ in range(4 * len(all_tasks)):
            require_fresh(started, now())
            if monotonic() >= deadline:
                raise ProtectedRouteError("protected_observation_incomplete")
            nonce = uuid4().hex
            marker = _Readback.model_validate(readback(nonce))
            if marker.nonce != nonce or marker.task_arn not in all_tasks:
                raise ProtectedRouteError("protected_observation_mismatch")
            if marker.mode != "enforce":
                raise ProtectedRouteError("protected_mode_not_enforcing")
            if marker.config_sha256 != evidence.config_sha256:
                raise ProtectedRouteError("protected_config_mismatch")
            if ((marker.guardrail_id, marker.guardrail_version, marker.guardrail_revision)
                    != (evidence.guardrail_id, evidence.guardrail_version, evidence.guardrail_revision)
                    or evidence.protocol not in marker.protocols):
                raise ProtectedRouteError("protected_observation_mismatch")
            seen.add(marker.task_arn)
            if seen == all_tasks:
                break
        else:
            raise ProtectedRouteError("protected_observation_incomplete")
        if fleet != snapshot():
            raise ProtectedRouteError("protected_fleet_unsettled")
    except (VendorFailure, ValidationError):
        raise ProtectedRouteError("protected_observation_unavailable") from None
    except (BotoCoreError, ClientError, RoleAssumptionError, KeyError, TypeError, ValueError):
        raise ProtectedRouteError("protected_fleet_unavailable") from None
    require_fresh(started, now())
    return started


def require_fresh(observed_at: datetime, now: datetime) -> None:
    if not timedelta(0) <= now - observed_at < OBSERVATION_TTL:
        raise ProtectedRouteError("protected_observation_stale")


def observe_live(binding: IntegrationBinding, evidence: Qualification, now: Callable[[], datetime], *,
                 require_private_ingress: bool = False) -> datetime:
    from core import aws_clients

    from .clients import AwsSecretResolver
    from .clients.litellm import LiteLLMClient
    from .registry import AwsDeploymentSource, AwsInventory

    def verify_ingress(service: Mapping[str, Any]) -> None:
        # Re-read the trusted deployment for each live snapshot. Use the exact
        # ECS response whose target group is checked against the serving tasks.
        record = AwsDeploymentSource.from_control_plane().get_gateway_record(binding.gateway_id)
        if not AwsInventory(aws_clients.client).confirms_private_binding(record, binding, service):
            raise ProtectedRouteError("protected_ingress_unconfirmed")

    client = LiteLLMClient(binding, resolve_secret=AwsSecretResolver())
    return observe(binding, evidence, client.protected_readback, now, aws_clients.client,
                   verify_ingress=verify_ingress if require_private_ingress else None)
