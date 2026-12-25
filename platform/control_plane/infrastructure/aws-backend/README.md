# AWS backend deployment

Endpoints, account IDs, administrator addresses and resource suffixes below are
examples. Actual operator receipts remain in ignored `deployment.json`. Generate
the templates with the real frontend origin before deploying; the checked-in JSON
uses `https://frontend.example.com` for invitation links and CORS.

This deployment extends the CloudFront site at https://frontend.example.com/
with the repository's real FastAPI backend. AWS profile: `default`; account:
`123456789012`; region: `us-east-1`.

## Managed stacks

- `ck-agentic-platform-backend-core`: VPC, two public and two isolated subnets,
  security groups, ECR, private PostgreSQL 16 on RDS, Secrets Manager credentials,
  encrypted artifact storage, 35 DynamoDB stores, and Cognito authentication.
- `ck-agentic-platform-backend-service`: one Fargate task (1 vCPU, 3 GiB), an
  internal ALB, API Gateway VPC Link, and a JWT-protected HTTP API.
- `ck-agentic-platform-web`: the existing private S3/CloudFront stack. Its
  `BackendApiDomain` parameter routes `/api/*` to API Gateway over HTTPS with
  caching disabled and authorization/query parameters forwarded.

The task has a public address for outbound AWS access but accepts inbound traffic
only from the private load balancer. PostgreSQL accepts connections only from the
task security group. No NAT gateway is required. The API Gateway authorizer and
backend both validate Cognito tokens. Development authentication and API docs are
disabled. `/api/v1/ping` is public. With the Agentic Coding pilot enabled, the
connector routes accept a one-time enrollment code or device token verified by
the backend. Human pilot routes use Cognito.

The initial administrator is `admin@example.com`. Cognito sends its
initial password invitation and requires a new password on first sign-in. Ordinary
corporate-email signups use the repository's domain check, become viewers, and
produce login audit events in DynamoDB.

The keys that sign for the Langfuse and LiteLLM consoles are two secrets of the core stack
(`LangfuseSigningSecretArn`, `LitellmSigningSecretArn`). An existing installation has to update the core
stack before the service stack and the pipeline, which take them as inputs.

## Rebuilding infrastructure and code

`generate.py` derives the standard table schemas from the existing DynamoDB
Terraform module, adds the runtime Settings stores, and embeds the existing Cognito
trigger implementations. The resulting JSON templates are checked in so deployment
does not depend on Python packages.

```sh
uv run --with python-hcl2 python platform/control_plane/infrastructure/aws-backend/generate.py \
  --site-url https://frontend.example.com
uvx cfn-lint -t platform/control_plane/infrastructure/aws-backend/core.json \
  platform/control_plane/infrastructure/aws-backend/service.json \
  platform/control_plane/infrastructure/frontend-preview/cloudformation.json
```

`core.json` is larger than CloudFormation's inline template limit when indented.
Minify it before passing `--template-body`, or upload it to a private deployment
bucket and use `--template-url`. Deploy with `CAPABILITY_IAM`. Runtime stack
parameters correspond to the core stack outputs of the same name, plus an immutable
ECR `ImageUri`; use the image digest returned by ECR for reproducibility.

Build from the repository root using
`platform/control_plane/backend/Dockerfile` with `--platform linux/amd64`. The image
requires `psycopg2-binary`; the task runs `src/deployment_start.py` to assemble its
PostgreSQL URL from ECS-injected Secrets Manager values without embedding database
credentials in an image or CloudFormation template. SQLAlchemy initializes the schema
and imports the existing reference catalog on first startup.

Build the frontend with `VITE_COGNITO_USER_POOL_ID`, `VITE_COGNITO_CLIENT_ID`, and
`VITE_COGNITO_REGION` from the core outputs, leaving `VITE_API_URL` empty for same-origin
routing. Upload hashed assets before `index.html`, keep previous assets, and invalidate
`/`, `/index.html`, and `/build-info.json`. The deployment stamp must describe the dirty
working tree and exact image digest rather than claim a clean Git commit.

## Agentic Coding pilot

Update the core stack first to provision the retained coding table. For the service
stack, set `CodingPilotEnabled` to `true` and supply `CodingPilotTenant` and
`CodingPilotSubjects`. Subjects are exact Cognito `sub` values, separated by
commas. The connector endpoints are created when those three settings are present.

For Claude Code and Codex, configure `CodingGatewayIntegrationId`,
`CodingClaudeModels`, `CodingCodexModels`, and `CodingKeyMaxBudgetUsd`. Use the
registered pilot gateway's integration ID and the model aliases verified for each
CLI. Set `CodingCodexGatewayIntegrationId` when Codex uses its own approved
Responses-capable binding. Each integration needs its own Secure gateway key
approval scope and secret grant. `CodingKeyTtl` accepts `1h` or `1d` and defaults
to `1h`. Set `CodingKeyRpm` and `CodingKeyTpm` based on the rehearsal workload.
The default quotas are 60 requests and 100,000 tokens per minute per key.
Run the smoke checks against the intended pilot tenant before a
customer demo. The defaults keep the pilot off.

Set `CodingMcpApiBaseUrl` to the verified backend API base ending in `/api/v1` to
enable the separate MCP route. It accepts only a grant from an active coding
session with MCP enabled in its assigned policy. The built-in pilot tools read
synthetic onboarding standards and produce an explicitly synthetic PR preview.

`CodingKiroRegion` and `CodingKiroProfileId` enable optional readback for the
configured Kiro Enterprise Management profile. They grant only the resource listing
operation in the configured Region. Readback identifies what the vendor reports
for the profile. The laptop's observed state is shown separately.

`CodingGitHubRepository` and `CodingGitHubSecretArn` opt in to the real draft PR
tool. Use a synthetic pilot repository and a token limited to that repository,
with permission to read branch references and create pull requests. Grant checks
read access to include CI status in the evidence export. Store the
token as the value of the referenced secret. The tool checks a pushed branch
under `pilot/` against the commit the approver saw, targets `main`, and reads
back the draft. The policy must include `create_draft_pr` to expose it.

When pausing the pilot, revoke active credentials before disabling the service
configuration. The gateway TTL bounds credentials from an interrupted session.

## Secure integration stores and grants

`core.json` adds `ck-agentic-platform-secure-integrations` (gateway bindings) and
`ck-agentic-platform-secure-operations` (jobs, revisions, alerts). Both are encrypted,
point-in-time-recoverable and retained on stack deletion; the task receives their names
as `SECURE_INTEGRATIONS_TABLE_NAME` and `SECURE_OPERATIONS_TABLE_NAME`.

`service.json` takes four optional `CommaDelimitedList` parameters. Each defaults to empty,
which grants nothing. Pass the full ARNs the integration registry reports for each managed
gateway:

| Parameter | Grants | Condition |
|---|---|---|
| `SecureGatewaySecretArns` | `secretsmanager:GetSecretValue`, `DescribeSecret` on exactly these secrets (gateway master key, Langfuse project key) | non-empty |
| `SecureConfigParameterArns` | `ssm:GetParameter` on exactly these parameters | non-empty |
| `SecureRolloutParameterArns` | `ssm:PutParameter` on exactly these parameters | non-empty, for the later rollout lane |
| `SecureRolloutServiceArns` | `ecs:UpdateService` on exactly these services | non-empty, for the later rollout lane |

Read and rollout permissions are separate policies. `SecureIntegrationDiscovery` adds
read-only `cloudfront:GetDistribution` and ELB `Describe*` (the latter has no
resource-level scoping) for endpoint confirmation. `SecureInputSecrets` serves the backend-created write-only inputs (lane B): `CreateSecret` and
`TagResource` on `secret:ck-secure-input/*` in the stack region and account, only when the request
carries `ck-secure:managed-by=control-plane` and only the keys `ck-secure:kind`, `ck-secure:owner`,
`ck-secure:managed-by`; `GetSecretValue` and `DescribeSecret` only on secrets that carry the managed-by tag (the backend
verifies a reference's ARN, tags, kind and owner with `DescribeSecret` before accepting it; AWS
documents `aws:ResourceTag` support for both actions). There is no
put/update/delete/rotate/list/batch-get. The `ck-secure-input/` prefix and tag keys must stay in
step with `secure/secrets.py`. Gateway ECS execution roles are not changed here: the llm-gateway
module grants them the exact `master_key_secret_arn` it is given.

Gateway runtime reads (lane E): the per-binding config read is `ssm:GetParameter` with the binding's
config parameter ARN as `Name` (plain String, no `WithDecryption`, so no `kms:Decrypt`), once per registered
binding, in that binding's region. Pass every registered binding's `config_parameter_arn` in
`SecureConfigParameterArns`; AWS supports resource-level scoping for this action (resource type `parameter`),
so there is no wildcard and no `GetParametersByPath`. A binding whose ARN is not in the list gets
`config_access_denied`, never a silent fallback. The model-availability probe calls
`bedrock:GetFoundationModelAvailability`, which has no resource type and no condition key in the AWS
Service Authorization Reference, so `SecureGatewayModelAvailability` grants exactly that one read-only action
on `*` (the older `bedrock:Get*` statement already covered it).

Governed regions: `SecureGovernedRegions` (CommaDelimitedList, default `us-east-1`, which must include the
configured `GOVERN_AWS_REGION`) is the allowlist for Bedrock guardrail and Automated Reasoning writes. It replaces
the stack region in `aws:RequestedRegion`, because the governed region may differ from the stack region. ARNs for
those writes pin partition and account and use a region wildcard bounded by this condition (a list parameter cannot
be expanded into ARNs). `BedrockGuardrailManagement` now uses it for create, update, version and delete.

Automated Reasoning authoring (guardrail tools lane), `BedrockAutomatedReasoningAuthoring`:
- `bedrock:CreateAutomatedReasoningPolicy` and its dependent `bedrock:TagResource` require the request tags
  `managed-by=control-plane`, `ck:owner=secure-guardrails`, `ck:purpose=automated-reasoning-authoring` and a present
  `ck:requested-by`, with `aws:TagKeys` exactly those four. Create has no resource type (`*`); TagResource is limited to
  automated-reasoning-policy ARNs.
- `StartAutomatedReasoningPolicyBuildWorkflow`, `StartAutomatedReasoningPolicyTestWorkflow` and its dependent read
  `InvokeAutomatedReasoningPolicy` apply only to automated-reasoning-policy ARNs whose resource tags carry the three
  constant ownership tags.
- Reads (`GetAutomatedReasoningPolicy`, `ListTagsForResource`, test results, `sts:GetCallerIdentity`) were already
  granted. No test-case, version, update, delete, cancel, export or bearer-token action is granted.

The older `fdn-*-langfuse*`,
`ck-gw-litellm-*-secrets-*` and `ecs:UpdateService` wildcard statements under
`InfrastructureDeploymentPipeline` are unchanged; narrowing them to the exact ARNs is a
follow-up once both gateways are bound.

### Secure validation jobs (T09)

`service.json` always creates the jobs queue `ck-agentic-platform-secure-jobs` and its dead-letter queue
(`...-secure-jobs-dlq`, retained, 14 days). Both use SSE and deny non-TLS. The queue carries a job id and nothing
else. Visibility is 1800 s (six times the worker timeout, so a redelivery cannot overlap a live lease), and
`maxReceiveCount` is 3. The API task may only `sqs:SendMessage` to the jobs queue.

Every run is a `guardrail:invoke` approval-gated command (`secure.commands`): a pending, denied, expired or unreadable approval
queues nothing, reserves nothing and sends nothing. The worker re-proves the approval before each attempt and every 10 cases, so it
needs read access to the approval tables (below).

The workers are Lambda **container functions** and do not exist until an image is supplied:

| Parameter | Effect |
|---|---|
| `SecureWorkerImageUri` | Empty (default): no function, schedule or mapping is created, and the API answers `503 worker_not_configured` to `POST /secure/validation-runs` instead of queueing into the void. Set to the ECR URI of `backend/Dockerfile.secure-worker` to create them. |
| `SecureWorkerLangfuseSecretArns` | Full ARNs of Langfuse **project** key secrets the worker may read (`secretsmanager:GetSecretValue`, nothing else). Never a gateway master key secret. Empty: the worker records no scores and says `not_configured`. |
| `SecureWorkerGatewayInference` | `false` (default). `true` opts in to `validation:gateway_inference` runs (real requests through a registered gateway with the requester's scoped key). It switches on the API admission flag and adds the key-reference grants below. |

One image, two functions, separate concurrency (a documented budget that the IaC tests pin):

| Function | Command | Event source | Reserved concurrency | Timeout |
|---|---|---|---|---|
| `ck-agentic-platform-secure-worker` | `secure.worker.handler` | the jobs queue, batch size 1, `ReportBatchItemFailures`, **maximum concurrency 2** | **2** (equal to the mapping's maximum) | 300 s |
| `ck-agentic-platform-secure-maintenance` | `secure.worker.maintenance_handler` | EventBridge `rate(5 minutes)` only | **1** | 240 s |

Total reserved: 3. The mapping's maximum concurrency equals the jobs function's reserved concurrency, so SQS never polls a job it cannot
run: a throttled invocation cannot inflate a receive count and dead-letter a healthy job. The DLQ is not an event source (the
maintenance function polls it), so it adds no demand, and the schedule can never take a slot from the jobs function. Keep the account's
unreserved concurrency at 100 or more. The maintenance function sends unsent job messages, settles abandoned jobs from the ledger,
marks dead-lettered jobs, deletes gateway key references nobody can use, and deletes expired temporary guardrail drafts
(`GuardrailToolsService.reconcile_temp_drafts`, built with `auto_sync=False`). No VPC.

IAM is one statement group per source, per role. **Jobs function:** the jobs queue (receive only), the operations table (item actions, no
Scan), the integrations table (read), the audit table (`PutItem`), the approval-requests table (`GetItem`) and approval-policies table
(`Scan`, read only), `s3:GetObject` on `secure-jobs/datasets/*` of the artifacts bucket only, `bedrock:ApplyGuardrail` in the governed
regions, and, when enabled, `GetSecretValue` on Langfuse project secrets by exact ARN and `GetSecretValue`/`DescribeSecret` on
`ck-secure-input/secure-gateway-inference-key/*` secrets carrying the managed-by and kind tags. **Maintenance function:** receive/delete on
the DLQ, send to the jobs queue, the operations table, the temp-draft cleanup (guardrails table Scan/Get/Put, `bedrock:ListGuardrails` on
`*` because AWS has no resource scoping for it, Get/Delete on guardrail ARNs in the governed regions; IAM cannot limit deletes to the
`ck-tmp-` name, so the code deletes only guardrails named by a ledger row) and, when enabled, `DeleteSecret` on the same key-reference
prefix with the same tags. The API task role gets `DeleteSecret` on that prefix only when enabled, to remove a reference it staged and
could not ledger. Neither function can read a gateway master key secret or call a gateway admin API.

Retention: the operations table has `TimeToLiveSpecification` on `ttl`. Jobs, cases, scores, listings and daily counters expire after 90
days; dataset rows and their listings after 180. The artifacts bucket gets a lifecycle rule for `secure-jobs/` only: objects expire after 181
days (a day after their row), noncurrent versions after 7 days, expired delete markers and incomplete uploads are cleaned. A key reference
no job claims is deleted after 24 hours, and one claimed by a job when the job is final.

Nothing in this section was applied or deployed, and no worker image was built or run on Lambda. `backend/scripts/verify-secure-worker-image.sh`
builds `Dockerfile.secure-worker` and runs the import-closure and cold-start probe inside the image (exit 3 = no Docker daemon: pending, not
verified); `backend/scripts/verify_secure_worker_package.py` runs the same probe on the copied source plus installed dependencies without Docker.

## Foundry gateway keys

`service.json` creates these without parameters: a Fargate task `ck-agentic-platform-key-cleanup`
(`python -m cli.gateway_key_cleanup`, the backend image, its own role and a security group with
HTTPS egress only), the schedule that runs it every 15 minutes with a role that may start only that
task in this cluster, its log group, two metric filters and two alarms without actions. A separate
managed policy on the backend's task role, created after them, lets it issue one key secret per deployment.
The contract, its limits and `--retry` are in `docs/llm-gateway-key-ownership.md`.

The task gets `ENVIRONMENT`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `DEPLOYMENTS_TABLE_NAME` and
`GOVERN_AUDIT_TABLE_NAME`, and no secret. It asks Step Functions about the execution named on a key's
row, so it needs no state machine setting; the backend writes that name from `DeploymentStateMachineArn`.

`ImageUri` must hold `cli/gateway_key_cleanup.py`, or the task fails and `-key-cleanup-stopped`
stays on. That alarm is also on from the stack update until the first sweep. Before it sets
`BuildPeerDeploymentIds`, an operator checks for a line with `"ok": true` in
`/ecs/ck-agentic-platform-key-cleanup` and adds actions to both alarms
(`docs/secure-teardown-runbook.md`, step 8). Nothing here was applied, and no live IAM was checked.

Image-only releases update the ECS service task definition; CloudFormation still owns the cleanup task
and schedule. After each image-only release, synchronize the service stack's `ImageUri` to the
verified live backend digest and check that the schedule targets the updated cleanup revision.
Do this before the next image release, since the repository lifecycle rule keeps the ten newest
images. Check for a successful sweep and verify the alarm destinations. Use the
[CloudFormation update procedure](../../../docs/architecture/github-actions-cicd.md#updating-the-backend-cloudformation-stack)
to obtain the live digest for any service-stack configuration change.

## Langfuse project keys

A deployment that traces to Langfuse uses the keys of its use case's own project. The backend
creates no project and no key, and never hands out the foundation stack's secret. Until the keys
are there, the request is refused with 503 `langfuse_project_not_ready` before an approval, a
record, a gateway key or a build exists. It is checked again when an approved request runs.

To make a use case ready:

1. A Langfuse administrator creates the project and its API keys in Langfuse.
2. An operator stores them in the deployment's region in the Secrets Manager secret
   `langfuse-<use_case>-keys`, a JSON object with `langfuse_public_key` and `langfuse_secret_key`,
   tagged `managed_by=fsi-agent-kit` and `use_case=<use_case>`. For a catalog template that depends
   on `foundation-stack`, `<use_case>` is the deployment name.
3. On this stack, the operator adds the secret's full ARN to `SecureGatewaySecretArns`. Pass the live backend
   digest explicitly as `ImageUri` when updating the service stack. The backend can read the
   new secret once the stack update completes.

Which requests need it, where the foundation stack reports a Langfuse: every Quick Deploy, a
Deploy from Git that sets `LANGFUSE_HOST` or `LANGFUSE_SECRET_NAME`, and a catalog template that
depends on the foundation. There is no per-request switch that turns Quick Deploy tracing off.
Without a foundation Langfuse nothing changes.

A foundation that is already deployed therefore stays blocked for traced Foundry deploys until
step 2 and 3 are done for the use case. Agents deployed earlier may still hold the foundation
secret's name; they keep it until they are deployed again. Nothing here was applied, and no live
secret or project was read or created.

## Verification and recovery

Verify public ping, rejection of anonymous protected requests, authenticated
`/api/v1/users/me`, database health, template listing, and catalog write/read/delete.
Verify sign-in and dark-mode persistence in the deployed frontend. Use a temporary,
suppressed-invitation Cognito account for smoke tests and delete it afterward.

RDS has seven-day automated backups, encrypted storage, and snapshot-on-stack-delete.
DynamoDB has point-in-time recovery. Tables, buckets, secrets, the user pool, and ECR
are retained on stack deletion. This is a single-task, single-AZ database deployment;
scale and enable Multi-AZ before relying on it for high availability. Ongoing AWS
charges continue until resources are removed.

To roll back, follow `docs/secure-teardown-runbook.md`, section 8, "Rolling back": empty
`BuildPeerDeploymentIds` first, then change `ImageUri` and republish the previous versioned S3
index. Do not roll this whole stack back: that removes the key cleanup while keys are still valid.

The backend role also needs guardrail management permissions for the operator UI.
`BedrockGuardrailManagement` permits `CreateGuardrail` only in the stack's region;
`UpdateGuardrail`, `CreateGuardrailVersion`, and `DeleteGuardrail` are scoped to
guardrail ARNs in the stack's account and region. Read and ApplyGuardrail permissions
alone cannot create a guardrail: the measured failure was HTTP 502 wrapping Bedrock
`AccessDeniedException` for `CreateGuardrail`. Keep this policy in `generate.py` and
the generated service template so the fix survives stack updates.

A failed update retains a real Bedrock guardrail. Saving that template again now
retries Bedrock and records the new result, allowing recovery after IAM or configuration
is corrected. Regression coverage uses botocore Stubber to require the AWS update call
for both active and failed templates; a leftover queued response fails the test if
the service silently skips the retry.

Verified on 2026-12-22: all 31 guardrail contract/regression tests passed in the
release image. The production browser form returned HTTP 201 and displayed the
created guardrail. A failed template recovered to active through the update API,
published version 1, and deleted successfully. ApplyGuardrail blocked the test
marker and passed benign text. Both temporary guardrails, their store rows, and
the suppressed-invitation Cognito test account were removed afterward.

Provisioning the application backend does not create a customer's agent fleet,
third-party connectors, or third-party agent integrations. Those features report
missing integrations until configured. The LiteLLM gateway pilot below is a
separate deployment.

## Infrastructure deployment pipeline

The `pipeline/` Terraform root now provisions the existing CodeBuild, Step Functions,
EventBridge, and Terraform state-backend modules. Its own Terraform state is stored
under `infrastructure/deployment-pipeline.tfstate` in the core stack's artifact bucket.
It manages only pipeline resources; the core and service CloudFormation stacks remain
managed by CloudFormation. Use the default profile and region `us-east-1`.

Pass the actual frontend origin as `-var="frontend_url=https://your-site.example.com"`
when planning/applying `pipeline/`. Pass its `state_machine_arn` output as the service stack's
`DeploymentStateMachineArn` parameter, and its `build_peer_deployment_ids` output as
`BuildPeerDeploymentIds`: until every deployed gateway and foundation is listed there, the API
starts no build of a catalog or customer template (docs/secure-build-boundary.md, section 6). The API task has archive access limited to
`fsi-*` deployment buckets and invocation access to this pipeline. The CodeBuild role
owns IaC provisioning permissions separately. Runtime signing material is injected
from Secrets Manager rather than copied into a plaintext build environment variable.

`CONTROL_PLANE_REGION` keeps Terraform state/locking and result writes in `us-east-1`
when a workload targets another region. Foundation deployments create their own VPC:
the control plane's isolated private subnets do not provide the outbound connectivity
Langfuse requires. `CONTROL_PLANE_VPC_ID` is intentionally empty on the API task.

Verification completed on 2026-12-22: 11 targeted backend regression tests, Langfuse
Terraform validation and plan, an authenticated archive-submission API test, and a
successful end-to-end Step Functions/CodeBuild Terraform job targeting
`ap-southeast-1` with its results persisted in the control-plane region. That job used
no workload resources. It verifies the runner; it does not assert that a user's
Langfuse instance has already been provisioned.

## Bedrock gateway pilot

Deployed on 2026-12-22 using the existing Step Functions/CodeBuild pipeline and
the repository's `templates/llm-gateway/iac/terraform` template:

- Dashboard: https://frontend.example.com/secure/llm-gateway
- OpenAI-compatible base URL: https://pilot-gateway.example.com/v1
- Model: `amazon.nova-micro-v1:0`, invoked through the ECS task role in `us-east-1`.
- Deployment ID: `PILOT_DEPLOYMENT_ID`.
- ECS cluster/service: `ck-gw-litellm-SUFFIX` / `ck-gw-litellm-SUFFIX-litellm`.
- CloudFront distribution: `GATEWAY_DISTRIBUTION_ID`.
- State: `s3://ck-agentic-platform-tf-state-123456789012/deployments/PILOT_DEPLOYMENT_ID/terraform.tfstate`.
- Source archive: core artifact bucket, key
  `gateway-pilot/PILOT_DEPLOYMENT_ID.zip`.

The pilot sets `litellm_desired_count=1` and `postgres_instance_count=1`.
Production template defaults remain two tasks and two Aurora instances. This pilot
has one Aurora Serverless v2 instance, Valkey, ALB, NAT, and Bedrock VPC endpoints
in its own VPC. Infrastructure incurs ongoing charges independently of model use;
the virtual-key budget does not cap those charges. No automatic teardown is set.

The client virtual key allows only Nova Micro, expires on 2026-12-29 at 12:18 UTC,
and has a USD 1 / 7-day budget, 10 requests/minute, and 20,000 tokens/minute.
It is stored in Secrets Manager at `ck-agentic-platform/bedrock-pilot/client` and
in the owner's local `~/.config/ck-agentic-platform/bedrock-pilot.env` (mode 0600).
The client file contains no AWS credentials or gateway master key. Never commit it.

Run from the repository root to verify model discovery, chat, and streaming:

```sh
source ~/.config/ck-agentic-platform/bedrock-pilot.env
python platform/control_plane/infrastructure/aws-backend/bedrock-gateway-smoke.py
```

Verified: direct Bedrock invocation, HTTPS gateway chat and streaming with a scoped
virtual key, HTTP 401 for anonymous requests, rejection of an unapproved model,
authenticated platform instance/model/config endpoints, and dashboard SSO handoff
to the LiteLLM admin HTML. This does not assert Claude Code, Codex, or Kiro protocol
compatibility. Langfuse and Bedrock Guardrails are not attached to this pilot.

The API task role can read this pilot's gateway secret and config, update its
config parameter, and redeploy its ECS service. These permissions are scoped to
the `ck-gw` resource names; other gateway deployments need their own scoped grants.
To tear down, submit a destroy action through the existing pipeline for this same
deployment and archive, retaining the same state key. Disabling the virtual key
alone does not remove infrastructure or stop infrastructure charges.
