# LLM Gateway — LiteLLM

**OpenAI-compatible gateway for every model call your agents make**

![Secure](https://img.shields.io/badge/Pillar-Secure-rose)
![LiteLLM](https://img.shields.io/badge/Built%20with-LiteLLM-7C3AED)
![Bedrock](https://img.shields.io/badge/Models-Amazon%20Bedrock-FF9900)

## Overview

LLM Gateway is a single chokepoint every agent passes through on the way to a foundation model. It runs [LiteLLM](https://github.com/BerriAI/litellm) on ECS Fargate, fronts Amazon Bedrock (and any future provider) behind an OpenAI-compatible interface, and consolidates the four enforcement concerns scattered across the platform:

- **Virtual keys** per agent or per team — rotate, revoke, scope
- **Budgets + rate limits** — daily / monthly spend caps and per-key TPM/RPM
- **Bedrock Guardrails attachment** — applied as a `during_call` callback so every prompt is checked, no per-agent SDK change required
- **Audit + observability** — every request lands in CloudWatch and (optionally) Langfuse, with full spend tracking in Postgres

This makes Govern (FinOps, Audit, Compliance) read live data instead of mocks, and it stops a wrongly-configured agent from blowing past a budget or escaping a guardrail.

## Architecture

```mermaid
graph TB
    A[Agent app] -->|OpenAI SDK / LITELLM_BASE_URL| B[ALB]
    B --> C[LiteLLM ECS Fargate — autoscale 2..10]
    C --> D[(Aurora PostgreSQL<br/>keys, budgets, spend)]
    C --> E[(ElastiCache Valkey<br/>rate limit + cache)]
    C --> F[Amazon Bedrock]
    F --> G[Bedrock Guardrail<br/>during_call]
    C --> H[Langfuse<br/>trace callback]
    C --> I[CloudWatch Logs<br/>audit + requests]
    J[SSM Parameter Store<br/>config.yaml] --> C
    K[Secrets Manager<br/>master key + db creds] --> C
```

**Why ECS Fargate (mirrors Foundation Stack):**
- Same operational pattern as Langfuse — VPC/subnet reuse, NAT, Secrets Manager, ECR mirror
- No EKS to operate
- Aurora PostgreSQL Serverless v2 + ElastiCache Valkey 7.2 — same engines the Langfuse stack runs

## Parameters

| Name | Required | Default | Description |
|------|----------|---------|-------------|
| `project_name` | yes | `llm-gateway` | Resource name prefix |
| `aws_region` | no | `us-east-1` | Deployment region |
| `environment` | no | `dev` | dev / staging / prod |
| `master_key` | no | — | Legacy write-only master key. Leave empty: the control plane generates one into a `ck-secure-input/` secret and passes `master_key_secret_arn` |
| `master_key_secret_arn` | no | — | Backend-created secret reference (`{"master_key": ...}`); ECS reads it at runtime. Set exactly one of the two |
| `enabled_models` | no | Claude Haiku 4.5 + Sonnet 5 + Nova | Bedrock model IDs to expose (Claude 3.5 and older excluded) |
| `attach_guardrail_id` | no | — | Bedrock Guardrail ID to apply on every call |
| `attach_guardrail_version` | no | `DRAFT` | Guardrail version |
| `langfuse_host` | no | — | Foundation Stack output — enables trace emission when set |
| `langfuse_public_key_secret_arn` | no | — | Secrets Manager ARN for Langfuse public key |
| `langfuse_secret_key_secret_arn` | no | — | Secrets Manager ARN for Langfuse secret key |
| `existing_vpc_id` | no | — | Reuse a VPC. Not this platform's, nor a Foundation Stack's: IAM closes both to the gateway build |
| `cognito_user_pool_id` | no | — | Optional admin-UI SSO |
| `litellm_version` | no | `v1.106.6` | LiteLLM release. Must equal the reviewed release in `runtime/litellm-upstream.json`; any other value fails the plan |

## Deployment

Deploy from the Control Plane:

1. Navigate to **Secure → LLM Gateway**
2. Click **Deploy Gateway**
3. Choose enabled models (the master key is generated server-side), optionally pick a Bedrock Guardrail
4. Click **Deploy**

The deployment provisions:

- ECS Fargate cluster + service (autoscale 2 → 10 on CPU)
- Aurora PostgreSQL Serverless v2 cluster (2 instances)
- ElastiCache Valkey 7.2 replication group
- ALB with HTTP→target group health check on `/health/liveliness`
- No gateway image: ECS runs the released image by digest (see "Releasing the gateway image"). The per-gateway ECR repository only keeps images of earlier versions
- Secrets Manager secret (master_key, db password, redis password, salt)
- SSM Parameter `/llm-gateway/<env>/litellm/config.yaml` — the live config
- CloudWatch log group `/aws/ecs/<name>/litellm` (30-day retention)
- IAM task role with `bedrock:InvokeModel`, `bedrock:Converse*`, `bedrock:ApplyGuardrail`

### Private bank pilot

Set `private_ingress` in the bank's Terraform inputs. Supply `existing_vpc_id` and
`private_ingress.subnet_ids` for the approved VPC and private subnets in at least
two Availability Zones. Supply `hostname`, `hosted_zone_id`, `hosted_zone_name`,
and `certificate_arn` for the private Route 53 zone and the bank's ACM certificate.
Leave `private_ingress` unset for the public CloudFront deployment.

Set `inference_cidrs` and `admin_cidrs` to disjoint IPv4 ranges as the ALB will see
them after VPN, proxy, or NAT routing. Both classes use the same internal HTTPS
origin. The inference allowlist is `GET /v1/models` and `POST` to
`/v1/chat/completions`, `/v1/messages`, or `/v1/responses`. The control plane
and ops use the same target group for authenticated management, including
protected readiness, key verification and revocation. Management paths from
inference-only ranges receive 403. Install the bank's CA trust chain in both
the backend and the approved clients.

Private gateway tasks run one proxy worker each. Increase the ECS task count
to scale the fleet. Protected admission checks the loaded configuration on
each serving task before issuing a key.

The private `models` map is keyed by approved LiteLLM alias. Each entry takes a
geographic system inference `profile_arn` in the deployment account and region,
and the full approved set of destination foundation `model_arns`. Planning reads
the live profile and requires an exact match. The task role grants access to the
source and destination model ARNs only via the approved profiles. Enable `require_mandatory_guardrail`
and supply an enforcing guardrail ID and published version. Terraform creates Bedrock
interface endpoints by default. Set `create_bedrock_endpoints = false` within
`private_ingress` when using bank-managed connectivity.

The deployment pipeline must persist the Terraform outputs and the approved
`private_ingress.admin_cidrs` input on the deployed `llm-gateway` row. Secure checks
the row's AWS account, ECS service, target group, VPC, ALB, HTTPS listener,
certificate selection, and private DNS alias against AWS inventory. It verifies
that the recorded operations sources and the allowed inference routes forward
only to the ECS target group, then checks TLS and readiness from the backend.
Pass the approved private zone ARNs in the backend stack's
`SecurePrivateGatewayZoneArns` parameter, and scope
the existing secret and configuration permissions to this gateway. Set
`CodingRequireProtectedGateway=true` to enable protected admission and the backend
stack's target health read permission in the governed regions. The bank deploy role needs
read access to the approved network, TLS and inference-profile inventory, and
permission to change the named record in the approved hosted zone.

Before an authorized SSA sandbox apply, confirm the released image digest,
provider account and role, destination regions, DNS and CA trust, and backend
network reachability. Capture the reviewed Git SHA, the approved configuration
digest and synthetic results without exposing Terraform state, credentials or
customer data. After apply, verify TLS from the managed client, admin denial
with a developer key, and access denial from outside the pilot networks. From
the control plane, verify and revoke a synthetic key. Preserve the binding and
the admin path during rollback until revocation is confirmed.

## Upgrading LiteLLM

`runtime/litellm-upstream.json` is the only place the upstream image is named: release, image digest, and the
SHA-256 of the SDK files the mandatory guardrail depends on. The image tag hashes it, so a new digest is a new tag
and needs a new release. To move it, change the pin, the `litellm_version` defaults and `PINNED_LITELLM` together, rerun
`runtime/test_secure_guardrail_enforcement.py`, commit, then run
`backend/scripts/verify-litellm-overlay-image.sh` (needs Docker) on that commit, and release the image.

## Releasing the gateway image

A gateway runs exactly one image: the digest in `litellm-overlay-release.json`. **While that digest is empty, or the
runtime files have changed since the release, every gateway deploy, redeploy and guardrail rollout is refused** (409 in
the API, a failed plan in Terraform). Running gateways keep running, and destroy still works. There is no fallback to a
tag or to a build inside the deploy job.

An administrator does this, not the platform:

1. Once per account and region that runs a gateway, deploy `infrastructure/litellm-overlay/repository.yaml` with the
   roles that may push (`ReleasePrincipalArns`) and the shared build roles (`SharedBuildRoleArns`).
2. From a trusted machine with Docker and the credentials of a release principal, run
   `REF=<commit> backend/scripts/release-litellm-overlay.sh <region> [<region> ...]`. It builds the image from the
   commit, runs every check inside it, pushes that same image and writes its digest to `litellm-overlay-release.json`.
3. Review and merge that file, then release the control plane, which carries the template. Approvals made before the
   change no longer apply.

The script covers several regions of one account. The record holds one digest, and a second build can come out with
another one, so a gateway in another account needs the released image copied into that account's repository by digest
(for example with `crane copy`), not a second release.

What this rests on:

- Whoever runs step 2, their machine, and the people who review the record are trusted. Nothing in AWS vouches for the
  digest: not the tag, not a label on the image, not a parameter or table, because the shared build role can write those.
- A template build that can push to ECR cannot change what a gateway runs: a digest names the bytes.
- The shared build role can still do harm another way. It has wide ECS, IAM and S3 rights and can, for example, register
  its own task definition. Readback then shows a digest mismatch, but only narrowing that role prevents it.
- The repository policy keeps the shared build role from pushing to or deleting from the release repository. It protects
  availability; the digest is what protects integrity.

## Outputs

| Output | Use it for |
|--------|------------|
| `gateway_endpoint` | Set as `LITELLM_BASE_URL` on every agent |
| `admin_ui_url` | LiteLLM admin UI (optionally Cognito-protected) |
| `master_key_secret_arn` | Bootstrap the platform's secrets so agents read from Secrets Manager |
| `config_parameter_name` | UI write-back path for live config edits |
| `model_list_endpoint` | OpenAI-compatible `/v1/models` discovery |
| `audit_log_group_name` | Wire into Govern → Audit & Incidents |

## Pointing an agent at the gateway

### LangGraph (ChatLiteLLM)

```python
from langchain_litellm import ChatLiteLLM

llm = ChatLiteLLM(
    model="litellm_proxy/us.anthropic.claude-haiku-4-5-20251001-v1:0",
    api_base="${gateway_endpoint}",
    api_key="<virtual-key-from-LLM-Gateway-UI>",
    temperature=0.1,
    max_tokens=4096,
)

response = llm.invoke([HumanMessage(content="Hello")])
```

### Strands (LiteLLMModel)

```python
from strands.models.litellm import LiteLLMModel
from strands import Agent

model = LiteLLMModel(
    model_id="litellm_proxy/us.anthropic.claude-haiku-4-5-20251001-v1:0",
    client_args={
        "base_url": "${gateway_endpoint}",
        "api_key": "<virtual-key-from-LLM-Gateway-UI>",
    },
    params={"temperature": 0.1, "max_tokens": 4096},
)

agent = Agent(model=model, system_prompt="You are a helpful assistant.")
result = agent("Hello")
```

### OpenAI SDK (low-level)

```python
from openai import OpenAI

client = OpenAI(
    base_url="${gateway_endpoint}/v1",
    api_key="<virtual-key-from-LLM-Gateway-UI>",
)

resp = client.chat.completions.create(
    model="us.anthropic.claude-haiku-4-5-20251001-v1:0",
    messages=[{"role": "user", "content": "Hi"}],
)
```

### AVA Foundations (automatic)

When using the AVA agent foundations (`LangGraphAgent`, `StrandsAgent`, etc.),
gateway routing is handled automatically by setting these environment variables:

```bash
LLM_GATEWAY_BASE_URL=http://gateway:4000
LLM_GATEWAY_API_KEY=sk-...  # or LLM_GATEWAY_API_KEY_SECRET_ARN
```

Setting `LLM_GATEWAY_BASE_URL` enables gateway mode (the `use_llm_gateway`
property derives from this). When unset, agents fall back to direct Bedrock.

The base classes use `ChatLiteLLM` (LangGraph) or `LiteLLMModel` (Strands)
with the `litellm_proxy/` model prefix. Both display aliases (e.g., "Claude Haiku 4.5")
and raw Bedrock model IDs (e.g., "us.anthropic.claude-haiku-4-5-20251001-v1:0")
are recognized by the gateway.

## Links

- [Template manifest](./template.json)
- [LiteLLM project](https://github.com/BerriAI/litellm)
- [Back to Templates Overview](../README.md)
