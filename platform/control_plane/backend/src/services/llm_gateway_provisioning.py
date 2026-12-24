"""
LLM Gateway Virtual-Key Provisioning Service.

Mints a per-deployment LiteLLM virtual key for each Foundry use case
deploy so every agent gets its own attributable spend, budget, and
audit trail. Mirrors the LangfuseProvisioningService shape — Control
Plane calls provision_virtual_key(...) before kicking the pipeline,
stores the resulting Secrets Manager secret ARN, and the AgentCore
runtime resolves the key from that ARN at runtime via
foundations/src/utils/llm_gateway.py.

When no LLM Gateway record exists (apart from destroyed ones), Foundry use cases use direct
Bedrock, and the approval says so. A gateway that exists but is not ready is NOT "no
gateway": `read_active_gateway` raises, and the deploy waits.

ONE KEY, ONE OWNER. A key's secret is named by a hash of the full identity (use case,
framework, deployment id, gateway) and tagged with it. A key is reused, revoked or deleted
only when every tag matches. Keys from before this rule were shared by all deployments of a
use case; they are never adopted and never revoked here (platform/control_plane/docs/llm-gateway-key-ownership.md).

This module makes ONE attempt to mint or revoke. When to revoke, retries and the record of what
happened belong to `services.gateway_key_cleanup`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Mapping, NamedTuple, Optional

from core import safe_fetch
from core.safe_fetch import SafeFetchError
from core import aws_clients
from core.config import settings
from secure.commands import CommandError
from services import gateway_key_ledger as ledger

logger = logging.getLogger(__name__)

#: `managed_by` tag on every virtual-key secret this service stores.
KEY_MANAGED_BY = "ava-llm-gateway-provisioning"


#: `purpose` tag. Shared keys from before one-key-one-owner do not carry it.
KEY_PURPOSE = "foundry-virtual-key"

#: Outcomes of `revoke_virtual_key`. `kept` is final: the key is not provably this deployment's.
#: `retry` is not: the key may still work, and another attempt may succeed.
KEY_REVOKED, KEY_ABSENT, KEY_KEPT, KEY_RETRY = "revoked", "absent", "kept", "retry"

_PROVISIONED_BY = "ava-control-plane"
_KEY_HASH = re.compile(r"^[0-9a-f]{64}$")


class Revocation(NamedTuple):
    """How one attempt ended, and why, as a fixed code that is safe to store and show."""

    outcome: str
    code: str


class GatewayNotReady(CommandError):
    """A gateway exists but cannot be used now. Retryable, and never "no gateway"."""

    status_code, code = 503, "llm_gateway_not_ready"


class KeyOwnershipError(Exception):
    """A key secret exists under this deployment's name but is not provably its own."""


def virtual_key_secret_name(use_case_name: str, framework: str, deployment_id: str, gateway_id: str) -> str:
    """Secrets Manager name of a deployment's virtual key. The readable parts are cut; the
    hash covers the whole identity. The agentcore IAM policy needs the `llm-gateway-` prefix."""
    safe = lambda value, limit: re.sub(r"[^a-zA-Z0-9_-]", "-", value)[:limit]  # noqa: E731
    identity = json.dumps([KEY_PURPOSE, use_case_name, framework, deployment_id, gateway_id])
    digest = hashlib.sha256(identity.encode()).hexdigest()[:40]
    return f"llm-gateway-foundry-{safe(use_case_name, 24)}-{safe(framework, 16)}-{digest}"


def _key_tags(use_case_name: str, framework: str, deployment_id: str, gateway: Mapping[str, str]) -> Dict[str, str]:
    """Everything that must match before a key is reused, revoked or deleted."""
    return {
        "managed_by": KEY_MANAGED_BY, "purpose": KEY_PURPOSE, "use_case": use_case_name,
        "framework": framework, "deployment_id": deployment_id,
        "gateway_deployment_id": str(gateway.get("deployment_id") or ""),
        "gateway_endpoint": str(gateway.get("endpoint") or ""),
    }


def key_alias(secret_name: str) -> str:
    """The key's name on the gateway. As unique as the secret's, so it finds a key whose value was lost."""
    return secret_name.removeprefix("llm-gateway-")


def _tags_of(description: Mapping[str, Any]) -> Dict[str, str]:
    return {t["Key"]: t["Value"] for t in description.get("Tags") or []}


def _gateway_of(record: Mapping[str, Any], region: str) -> Optional[Dict[str, str]]:
    """The gateway a deployment record describes; None when its outputs are incomplete."""
    outputs = record.get("outputs") or {}
    endpoint, master = str(outputs.get("gateway_endpoint") or ""), str(outputs.get("master_key_secret_arn") or "")
    if not endpoint or not master:
        return None
    return {"deployment_id": str(record.get("deployment_id", "")), "endpoint": endpoint,
            "master_key_secret_arn": master, "region": str(record.get("region", region))}


def _not_ready(reason: str) -> GatewayNotReady:
    return GatewayNotReady(f"{reason}, then try again. Nothing was written, and the deploy does not fall back "
                           "to direct Bedrock.", retryable=True)


class LLMGatewayProvisioningService:
    """Provisions LiteLLM virtual keys for FSI Foundry deployments."""

    def __init__(self, region: str, deployments_table_name: str, approved_gateway: Optional[Dict[str, str]] = None):
        """`approved_gateway`: use exactly this gateway and never look for another one."""
        self.region = region
        self.deployments_table_name = deployments_table_name
        self._sm = aws_clients.client("secretsmanager", region)
        self._ddb = aws_clients.resource("dynamodb", region).Table(deployments_table_name)
        self._cached_gateway: Optional[Dict[str, str]] = approved_gateway

    # ------------------------------------------------------------------
    # Gateway discovery
    # ------------------------------------------------------------------

    def find_active_gateway(self) -> Optional[Dict[str, str]]:
        """The approved gateway when this service was given one, else `read_active_gateway`.

        A failed or inconclusive read RAISES: only a successful read may answer "none"."""
        if self._cached_gateway is None:
            self._cached_gateway = self.read_active_gateway() or {}
        return self._cached_gateway or None

    def read_active_gateway(self) -> Optional[Dict[str, str]]:
        """The one ready gateway, or None when no gateway record exists.

        An approval binds this fact, and None means direct Bedrock, outside the gateway's
        guardrails, budget and audit. So None needs every record to be `destroyed`. A record
        that is pending, failed, incomplete or one of several raises GatewayNotReady, and an
        unreadable table raises too."""
        query = {
            "FilterExpression": "template_id = :t",
            "ExpressionAttributeValues": {":t": "llm-gateway"},
            "ConsistentRead": True,  # a redeploy changes this record moments before a deploy reads it
        }
        resp = self._ddb.scan(**query)
        items = list(resp.get("Items") or [])
        while resp.get("LastEvaluatedKey"):
            resp = self._ddb.scan(**query, ExclusiveStartKey=resp["LastEvaluatedKey"])
            items += resp.get("Items") or []
        live = [i for i in items if i.get("status") != "destroyed"]
        if not live:
            logger.info("llm_gateway_provisioning: no gateway record")
            return None

        states = ", ".join(sorted(f"{i.get('deployment_id')} ({i.get('status') or 'no status'})" for i in live))
        if len(live) > 1:
            raise _not_ready(f"More than one LLM gateway exists: {states}. Destroy the ones that are not in use")
        (inst,) = live
        if inst.get("status") != "deployed":
            raise _not_ready(f"The LLM gateway is not ready: {states}. Wait for its deployment to finish, or "
                             "redeploy or destroy it")
        gateway = _gateway_of(inst, self.region)
        if not gateway:
            raise _not_ready(f"The LLM gateway {states} has not reported its endpoint and master key. Redeploy it")
        return gateway

    def _minting_gateway(self, gateway_id: str, endpoint: str) -> Optional[Dict[str, str]]:
        """The gateway a key was minted on: {} when it was destroyed (its keys died with
        it), None when it cannot be called as that same gateway now."""
        item = self._ddb.get_item(Key={"pk": f"DEPLOY#{gateway_id}", "sk": "META"}, ConsistentRead=True).get("Item")
        if not item or item.get("template_id") != "llm-gateway":
            return None
        if item.get("status") == "destroyed":
            return {}
        gateway = _gateway_of(item, self.region) if item.get("status") == "deployed" else None
        return gateway if gateway and gateway["endpoint"] == endpoint else None

    # ------------------------------------------------------------------
    # Virtual key lifecycle
    # ------------------------------------------------------------------

    def provision_virtual_key(
        self,
        use_case_name: str,
        framework: str,
        deployment_id: str,
        enabled_models: Optional[List[str]] = None,
        max_budget_usd: float = 100.0,
        budget_duration: str = "30d",
    ) -> Optional[Dict[str, str]]:
        """Mint this deployment's own key on the gateway and write it to Secrets Manager.

        Returns:
            dict with gateway_endpoint + virtual_key_secret_arn, or None
            if no gateway is deployed / minting failed. A caller whose approved
            plan has a gateway must treat None as a failed deploy, never as
            "skip gateway routing" (`applications._gateway_parameters`).

        Raises KeyOwnershipError when a secret with this deployment's key name exists but is
        not provably this deployment's; nothing is minted or overwritten.

        Raises secure.deploy_admission.NotAdmitted unless called under a claimed
        `application:deploy` approval lease (F1): minting a key and storing it in Secrets
        Manager are protected effects. Callers that catch broad exceptions must not
        catch this one into a "skip" — `applications.py` calls `require()` first.
        """
        from secure import deploy_admission

        deploy_admission.require((deploy_admission.ACTION_DEPLOY,))
        gateway = self.find_active_gateway()
        if not gateway:
            return None

        secret_name = virtual_key_secret_name(use_case_name, framework, deployment_id, gateway.get("deployment_id", ""))
        tags = _key_tags(use_case_name, framework, deployment_id, gateway)
        existing = self._own_key(secret_name, tags)
        if existing:
            logger.info("llm_gateway_provisioning: reusing this deployment's key %s", secret_name)
            return {
                "gateway_endpoint": gateway["endpoint"],
                "virtual_key_secret_arn": existing,
                "virtual_key_secret_name": secret_name,
            }

        master_key = self._master_key(gateway)
        if not master_key:
            return None

        # Before the mint, so that no key can exist without a row that gets it cleaned up,
        # whatever happens to this process next.
        if not ledger.open_row(
                self._ddb, deployment_id=deployment_id, use_case=use_case_name, framework=framework, region=self.region,
                secret_name=secret_name, gateway=gateway, state_machine_arn=settings.STATE_MACHINE_ARN or ""):
            logger.warning("llm_gateway_provisioning: deployment %s already has a key row; nothing was minted", deployment_id)
            return None

        # Mint the virtual key via LiteLLM admin API
        try:
            payload = {
                "key_alias": key_alias(secret_name),
                "metadata": {
                    "use_case": use_case_name,
                    "framework": framework,
                    "deployment_id": deployment_id,
                    "provisioned_by": _PROVISIONED_BY,
                },
                "max_budget": max_budget_usd,
                "budget_duration": budget_duration,
            }
            if enabled_models:
                payload["models"] = enabled_models

            # fetch_internal, not fetch: `gateway["endpoint"]` is platform
            # configuration read out of our own deployment record, and depending on
            # the topology it is either a private ALB address or a public CloudFront
            # domain, so the address class is not a useful gate on it either way.
            # What fetch_internal buys us is that a redirect is an error instead of a
            # hop - urllib's redirect handler forwarded this Authorization header
            # verbatim, replaying the gateway master key to whatever host a 302
            # named. Nothing here validates the endpoint's shape, so this rests on
            # `outputs.gateway_endpoint` staying platform-written; a caller-supplied
            # URL would have to go through safe_fetch.fetch instead.
            resp = safe_fetch.fetch_internal(
                f"{gateway['endpoint'].rstrip('/')}/key/generate",
                method="POST",
                body=json.dumps(payload),
                headers={
                    "Authorization": f"Bearer {master_key}",
                    "Content-Type": "application/json",
                },
                timeout=15,
            )
            # urlopen raised on 4xx/5xx; fetch_internal returns the response, so an
            # error body would otherwise be parsed as if it were a minted key.
            if not (200 <= resp.status < 300):
                logger.warning(
                    "llm_gateway_provisioning: /key/generate returned status %s", resp.status
                )
                return None
            if resp.truncated:
                # A minted-key document does not approach safe_fetch's cap, so this
                # is not the gateway's answer at all. Say that, instead of letting it
                # surface as the invalid_json_response a cut body would otherwise
                # cause and reading "no key" out of a document we truncated.
                logger.warning(
                    "llm_gateway_provisioning: /key/generate body exceeded the read cap"
                )
                return None
            key_response = resp.json()

            virtual_key = key_response.get("key") or key_response.get("token", "")
            if not virtual_key:
                # %r, not %s: this is the gateway's own text, and a CR/LF in it would
                # forge a log record.
                logger.warning(
                    "llm_gateway_provisioning: /key/generate returned no key: %r",
                    str(key_response)[:200],
                )
                return None
        except SafeFetchError as exc:
            logger.warning(
                "llm_gateway_provisioning: /key/generate failed: %s (%s)", exc.reason, exc.detail
            )
            return None
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: /key/generate failed: %s", exc)
            return None

        # Store the virtual key in Secrets Manager.
        secret_value = json.dumps({
            "key": virtual_key,
            "gateway_endpoint": gateway["endpoint"],
            "use_case": use_case_name,
            "framework": framework,
            "deployment_id": deployment_id,
        })

        try:
            create_resp = self._sm.create_secret(
                Name=secret_name, SecretString=secret_value,
                Tags=[{"Key": k, "Value": v} for k, v in tags.items()],
            )
            secret_arn = create_resp.get("ARN", "")
        except Exception as exc:
            # Includes "already exists": that secret is someone else's, so it is not
            # overwritten. The key just minted would be spendable by nobody we know of.
            logger.warning("llm_gateway_provisioning: secret create failed: %s", type(exc).__name__)
            if not self._delete_key(gateway, master_key, virtual_key):
                logger.error("llm_gateway_provisioning: the unstored key with alias %s is still active on the gateway",
                             payload["key_alias"])
            return None

        logger.info(
            "llm_gateway_provisioning: minted virtual key + stored secret",
            extra={"secret_name": secret_name, "use_case": use_case_name},
        )
        return {
            "gateway_endpoint": gateway["endpoint"],
            "virtual_key_secret_arn": secret_arn,
            "virtual_key_secret_name": secret_name,
        }

    def _own_key(self, secret_name: str, tags: Mapping[str, str]) -> Optional[str]:
        """ARN of the existing key secret when it is provably this deployment's; None when
        there is none. Unreadable or mismatching is neither, and raises."""
        try:
            found = self._sm.describe_secret(SecretId=secret_name)
        except self._sm.exceptions.ResourceNotFoundException:
            return None
        except Exception as exc:
            raise KeyOwnershipError(f"the key secret could not be checked ({type(exc).__name__})") from None
        if not self._proves(found, secret_name, tags) or not self._stored_key(found["ARN"], tags):
            raise KeyOwnershipError("the existing key secret does not belong to this deployment and gateway")
        return found["ARN"]

    @staticmethod
    def _proves(found: Mapping[str, Any], secret_name: str, tags: Mapping[str, str]) -> bool:
        actual = _tags_of(found)
        return (found.get("Name") == secret_name and not found.get("DeletedDate") and all(tags.values())
                and all(actual.get(k) == v for k, v in tags.items()))

    def _document_key(self, secret_arn: str, tags: Mapping[str, str]) -> str:
        """The key, or "" when the stored document names another owner or gateway than the tags.
        Raises when it cannot be read."""
        text = self._sm.get_secret_value(SecretId=secret_arn)["SecretString"]
        try:
            data = json.loads(text)
        except ValueError:
            return ""
        same = isinstance(data, dict) and all(
            data.get(k) == tags[k] for k in ("use_case", "framework", "deployment_id", "gateway_endpoint"))
        return str(data.get("key") or "") if same else ""

    def _stored_key(self, secret_arn: str, tags: Mapping[str, str]) -> str:
        """`_document_key`, with a failed read counted as "not proven"."""
        try:
            return self._document_key(secret_arn, tags)
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: key secret read failed: %s", type(exc).__name__)
            return ""

    def _master_key(self, gateway: Mapping[str, str]) -> str:
        """The gateway's admin key, or "" when it cannot be read."""
        try:
            master = self._sm.get_secret_value(SecretId=gateway["master_key_secret_arn"])
            master_key = json.loads(master["SecretString"]).get("master_key", "")
            if not master_key:
                logger.warning("llm_gateway_provisioning: master key empty")
            return master_key
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: master key fetch failed: %s", type(exc).__name__)
            return ""

    def _delete_key(self, gateway: Mapping[str, str], master_key: str, virtual_key: str) -> bool:
        """Revoke one key on `gateway`. True only when the gateway accepted it."""
        try:
            # Same reasoning as /key/generate above: a platform-configured endpoint whose
            # address class proves nothing, and a redirect that must not become a hop
            # carrying this Authorization header.
            resp = safe_fetch.fetch_internal(
                f"{gateway['endpoint'].rstrip('/')}/key/delete",
                method="POST",
                body=json.dumps({"keys": [virtual_key]}),
                headers={"Authorization": f"Bearer {master_key}", "Content-Type": "application/json"},
                timeout=10,
            )
        except SafeFetchError as exc:
            logger.warning("llm_gateway_provisioning: /key/delete failed: %s (%s)", exc.reason, exc.detail)
            return False
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: /key/delete failed: %s", type(exc).__name__)
            return False
        if not 200 <= resp.status < 300:
            logger.warning("llm_gateway_provisioning: /key/delete returned status %s", resp.status)
            return False
        return True

    def _admin_get(self, gateway: Mapping[str, str], master_key: str, path: str, params: Dict[str, str]) -> Any:
        """(status, JSON body) of one gateway admin read, or None when there is no readable answer."""
        try:
            resp = safe_fetch.fetch_internal(
                f"{gateway['endpoint'].rstrip('/')}{path}", params=params,
                headers={"Authorization": f"Bearer {master_key}"}, timeout=10)
            return None if resp.truncated else (resp.status, resp.json())
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: %s failed: %s", path, type(exc).__name__)
            return None

    def _key_is_gone(self, gateway: Mapping[str, str], master_key: str, key_hash: str) -> bool:
        """True only when LiteLLM itself says so (checked against the v1.106.6 source): the key is
        in its archive of deleted keys, or its own error says the key is not in the database. A
        bare 404 may come from a load balancer while the gateway restarts and proves nothing."""
        answer = self._admin_get(gateway, master_key, "/key/info", {"key": key_hash})
        if not answer or not isinstance(answer[1], dict):
            return False
        status, body = answer
        if status == 200:
            return isinstance(body.get("info"), dict) and body["info"].get("status") == "deleted"
        error = body.get("error")
        return status == 404 and isinstance(error, dict) and error.get("message") == "Key not found in database"

    def _delete_and_confirm(self, gateway: Mapping[str, str], master_key: str, virtual_key: str, key_hash: str) -> bool:
        """The key no longer works. A refused, lost or repeated delete is settled by asking."""
        return self._delete_key(gateway, master_key, virtual_key) or self._key_is_gone(gateway, master_key, key_hash)

    # ------------------------------------------------------------------
    # Offboarding cleanup
    # ------------------------------------------------------------------

    def revoke_virtual_key(self, *, secret_id: str, use_case_name: str, framework: str, deployment_id: str,
                           minted_on: Optional[Mapping[str, str]] = None) -> Revocation:
        """One attempt to revoke the key this deployment owns and then delete its secret.

        `secret_id` is a claim, not a proof: the secret's name, tags and content must name this
        deployment and the gateway that minted the key. The key is sent only to that gateway.
        `minted_on` ({deployment_id, endpoint}, from the key's ledger row) lets a key be found by
        its alias when its secret was never stored. Never raises, and safe to repeat: every step
        ends in the same state however often it runs. The secret goes last, because it is the
        only way to revoke the key later."""
        try:
            return self._revoke(secret_id, use_case_name, framework, deployment_id, minted_on)
        except Exception as exc:
            logger.warning("llm_gateway_provisioning: revoke failed: %s", type(exc).__name__)
            return Revocation(KEY_RETRY, "aws_unavailable")

    def _revoke(self, secret_id: str, use_case_name: str, framework: str, deployment_id: str,
                minted_on: Optional[Mapping[str, str]]) -> Revocation:
        try:
            found = self._sm.describe_secret(SecretId=secret_id)
        except self._sm.exceptions.ResourceNotFoundException:
            return self._revoke_by_alias(use_case_name, framework, deployment_id, minted_on)
        actual = _tags_of(found)
        gateway_id, endpoint = actual.get("gateway_deployment_id", ""), actual.get("gateway_endpoint", "")
        tags = _key_tags(use_case_name, framework, deployment_id, {"deployment_id": gateway_id, "endpoint": endpoint})
        name = virtual_key_secret_name(use_case_name, framework, deployment_id, gateway_id)
        if not self._proves(found, name, tags):
            logger.warning("llm_gateway_provisioning: key secret %s is not provably owned by deployment %s; left as is",
                           found.get("Name"), deployment_id)
            return Revocation(KEY_KEPT, "not_owned")
        virtual_key = self._document_key(found["ARN"], tags)
        if not virtual_key:
            return Revocation(KEY_KEPT, "not_owned")
        gateway = self._minting_gateway(gateway_id, endpoint)
        if gateway is None:
            logger.warning("llm_gateway_provisioning: gateway %s cannot revoke key %s now", gateway_id, name)
            return Revocation(KEY_RETRY, "gateway_not_ready")
        if gateway:
            master_key = self._master_key(gateway)
            if not master_key:
                return Revocation(KEY_RETRY, "gateway_credentials_unavailable")
            if not self._delete_and_confirm(gateway, master_key, virtual_key, hashlib.sha256(virtual_key.encode()).hexdigest()):
                return Revocation(KEY_RETRY, "gateway_did_not_confirm")
        self._sm.delete_secret(SecretId=found["ARN"], ForceDeleteWithoutRecovery=True)
        logger.info("llm_gateway_provisioning: revoked key and deleted secret %s", name)
        return Revocation(KEY_REVOKED, "gateway_confirmed" if gateway else "gateway_destroyed")

    def _revoke_by_alias(self, use_case_name: str, framework: str, deployment_id: str,
                         minted_on: Optional[Mapping[str, str]]) -> Revocation:
        """No secret: the key was never minted, never stored, or is already gone. Ask its gateway."""
        if not minted_on or not minted_on.get("deployment_id"):
            return Revocation(KEY_ABSENT, "no_secret")
        gateway = self._minting_gateway(minted_on["deployment_id"], minted_on["endpoint"])
        if gateway is None:
            return Revocation(KEY_RETRY, "gateway_not_ready")
        if not gateway:
            return Revocation(KEY_ABSENT, "gateway_destroyed")
        master_key = self._master_key(gateway)
        if not master_key:
            return Revocation(KEY_RETRY, "gateway_credentials_unavailable")
        alias = key_alias(virtual_key_secret_name(use_case_name, framework, deployment_id, minted_on["deployment_id"]))
        answer = self._admin_get(gateway, master_key, "/key/list",
                                 {"key_alias": alias, "return_full_object": "true", "page": "1", "size": "10"})
        rows = answer[1].get("keys") if answer and answer[0] == 200 and isinstance(answer[1], dict) else None
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            return Revocation(KEY_RETRY, "gateway_did_not_confirm")
        if not rows:
            return Revocation(KEY_ABSENT, "gateway_has_no_key")
        for row in rows:
            meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
            if (row.get("key_alias") != alias or meta.get("deployment_id") != deployment_id
                    or meta.get("provisioned_by") != _PROVISIONED_BY or not _KEY_HASH.match(str(row.get("token") or ""))):
                return Revocation(KEY_KEPT, "not_owned")
        if not all(self._delete_and_confirm(gateway, master_key, r["token"], r["token"]) for r in rows):
            return Revocation(KEY_RETRY, "gateway_did_not_confirm")
        return Revocation(KEY_REVOKED, "gateway_confirmed")
