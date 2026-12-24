# Secure teardown runbook

What to do when the platform refuses a destroy, and how to clean up deployments made before
bundles were bound to their approval. Every command here that changes an account is for an
operator to run deliberately; the platform and its pipeline run none of them.

## What a destroy does now

| Deployment | What the build runs |
| --- | --- |
| Any of eight reference implementations (agent-safety, agentcore-in-a-box, ai-eval-platform, case-management, kyc-governance-insights, merchant-onboarding, secure-agentcore-app, shopping-concierge-agent) and any CDK, CloudFormation or SAM template | nothing: refused before approval (section 3; secure-build-boundary.md, section 3) |
| Other template with a `destroy.sh` (sales-recommend) | that script, from a freshly packaged bundle |
| Single-directory Terraform template | `terraform destroy` |
| FSI Foundry (`ui_iac`, `runtime`, `infra`) | `terraform destroy` in reverse order: UI, runtime, infrastructure |
| App Factory | nothing: the API answers 404 `Template not found` (section 3) |
| Anything else (`deploy.sh` only, no pipeline jobs) | nothing: refused before approval |

A destroy never runs deploy code. The pipeline writes `destroyed`, with `destroy_confirmed_at`,
only after the teardown build succeeds. That means the build exited successfully, not that the
account was inspected; section 9 lists what a successful build can leave behind.

Only one pipeline run at a time works on a state (section 4). After a confirmed destroy, a
scheduled task revokes the LLM Gateway virtual key of a Foundry deployment, normally within 15
minutes, and only if the key is provably that deployment's own. The record's history says how it
ended (llm-gateway-key-ownership.md). Nobody has to open the record, and opening it changes
nothing.

The approver of a destroy sees the deployment's name, template, region, account and status, and
that its data is lost: S3 buckets are deleted with every version of every object. These facts are
part of the approval; if one changes, a new approval is needed.

## 1. Inventory

Read-only. Run from `backend/src` with the backend's environment (`DEPLOYMENTS_TABLE_NAME`,
`AWS_REGION`, `FSI_FOUNDRY_PATH` and the other catalog paths) and read access to the
deployments table:

```bash
python -m cli.teardown_inventory > inventory.jsonl
```

One line per record. `bundle_bound: false` marks a record whose archive was written before
bundles carried a digest. `legacy_secret_fields` names parameters that hold raw secrets.
No values are printed.

A row with `destroy: destroyed_unverified` says `destroyed` without `destroy_confirmed_at`.
Every record destroyed before this release is one. The earlier release could write `destroyed`
while Foundry, case-management or market-surveillance resources kept running, and could run a
deploy script for a destroy. Before rollout, reconcile each of them:

1. Take the account, region and names from the record (`aws_region`, `outputs`, `parameters`)
   and the template's state or stack names (section 3).
2. Look for them in that region **and in the control plane's region**: earlier builds of some
   templates ignored the record's region. List CloudFormation stacks, the Terraform state
   object and what it holds (`terraform state pull`), AgentCore runtimes, and buckets.
3. If something is still there, remove it by hand (section 3), after checking that no other
   record owns it (section 4).
4. Note the result in the ticket. The record is not edited; it stays `destroyed_unverified`.

## 2. Refusal codes

| `destroy` | Meaning | Action |
| --- | --- | --- |
| `supported` | the platform can tear it down | use the normal destroy, with its approval |
| `destroyed` | a teardown build completed | nothing, apart from section 9 |
| `destroyed_unverified` | marked destroyed, never confirmed | section 1, reconcile |
| `state_busy` (destroy, redeploy or deploy request) | another run on the same resources has not ended, or its outcome is unknown | section 4 |
| `state_in_use` | another record owns the same resources | section 4 |
| `destroy_unsupported` | the template has no teardown (market-surveillance, case-management) | section 3 |
| `destroy_manual_teardown_required` with `fields` | the record holds raw legacy secrets | section 6, then the normal destroy; or section 3 |
| `destroy_manual_teardown_required` | no recorded bundle, a Git-built Foundry app, no state owner, or a teardown script the platform must not run | section 3 |
| `destroy_shared_state` | other live records use the same Terraform state | section 4 |
| `destroy_identifiers_invalid` | a stored region, IaC type or build value is one the build refuses | section 5 |
| `build_not_supported` | the build pipeline may not run this template: it creates roles through CDK, CloudFormation or its own scripts | section 3 |
| `state_migration_required` | a gateway or foundation whose Terraform state is still at the old location | secure-build-boundary.md, section 5, then the normal destroy |
| `control_user_pool_not_allowed` | the gateway or foundation has a client in this platform's own user pool | secure-build-boundary.md, section 3 |
| `no_destroy_path` | the template runs no pipeline job | remove whatever the delivered bundle was used to create |
| `template_not_found` | the record's template is not in the catalog (App Factory records, removed templates) | section 3 |

## 3. Manual teardown

1. Record the deployment id, account, region and stack or state names from the record's outputs.
2. Work from a **reviewed checkout of this repository**, not from the stored archive.
3. Use the template's own tooling:
   - market-surveillance: `scripts/deploy-backend.sh --destroy` (Terraform state
     `market-surveillance-tf-state-new-<account>`, shared by every region of the account);
     remove the web application that `scripts/deploy-webapp-ec2.sh` created as well.
   - case-management: `cleanup.sh`, then check for the AgentCore SAR stack.
   - kyc-governance-insights: `destroy.sh --region <region it was applied in>` with
     `STATE_BUCKET`, `LOCK_TABLE` and `CONTROL_PLANE_REGION` set. Earlier releases built in the
     control plane's region whatever the record says. The script ignores a failed stack
     deletion: afterwards list `aws cloudformation describe-stacks` yourself and delete every
     remaining `kyc-gov-*` and `kyc-origin-verify-authorizer` stack.
   - agent-safety: `destroy-all.sh --profile <profile> --region <region> [--agent-name <name>]`.
   - agentcore-in-a-box: do **not** rely on `destroy.sh` or `--force`. It reads an outputs file
     that only the deploy build had, finds none, deletes nothing and succeeds. Delete the CDK
     stack `AgentCoreDemoStack-u<first 6 characters of the deployment id, dashes removed>` and
     the AgentCore runtime, gateway, memory, policy engine, credential providers and other
     resources carrying that suffix, then list them again.
   - ai-eval-platform: `scripts/destroy.sh` from the template, with `PROJECT` and `REGION` set
     as the deployment used them; it asks for a typed confirmation.
   - App Factory: the Terraform state is `foundry/<use case>/<framework>/{ui,runtime,infra}`.
   - case-management, merchant-onboarding, secure-agentcore-app and shopping-concierge-agent are
     not destroyed by the platform either: run their own `destroy.sh`, `cleanup.sh` or README
     steps with your own administrator session, then check the account.
   - Terraform templates: `terraform init` against the deployment's backend key
     (`deployments/<deployment_id>/terraform.tfstate`, `gateway/<deployment_id>/terraform.tfstate`,
     `foundation/<deployment_id>/terraform.tfstate`, or
     `foundry/<use case>/<framework>/{ui,runtime,infra}/terraform.tfstate`), then
     `terraform plan -destroy`, read the plan, then `terraform destroy` in the order UI,
     runtime, infrastructure.
4. Revoke the deployment's LLM Gateway key if it had one (`LLM_GATEWAY_API_KEY_SECRET_ARN`), as
   described in llm-gateway-key-ownership.md. The platform revokes keys only after a teardown it
   ran itself.
5. Verify in the account that the resources are gone. The platform has no "mark destroyed"
   action; keep the record and note the ticket. A market-surveillance record therefore still
   holds the account's one slot: redeploy that record instead of creating another.

If an archive must be read to learn what was created, download it into a new empty
directory, list it (`unzip -l`) and read the files. **Do not execute anything from it**:
archives written before this change could be replaced after their approval.

## 4. Shared state and the state lease

### What shares what

| Template | Runs and ownership are keyed by |
| --- | --- |
| Foundry, App Factory | use case and framework (`foundry/<use case>/<framework>`) |
| kyc-governance-insights, agent-safety, case-management, market-surveillance | the template: one per account |
| merchant-onboarding, ai-eval-platform, shopping-concierge-agent | the project name the scripts derive |
| agentcore-in-a-box, sales-recommend, foundation-stack, llm-gateway | the deployment id |
| secure-agentcore-app | the region, to keep runs apart only (stacks are per deployment) |

### Two records on one state

A second deployment on a state that another live record owns is now refused (`state_in_use`).
A record that ever started a build owns its state until it is destroyed, also when that run
failed. Records made by earlier releases can still share one, and then none of them can be
destroyed while another is live:

- if the others are stale, confirm in the account, then tear down manually (section 3) once;
- if several are in use, do not destroy; deploy under a different use case, framework or
  project name. There is no action that takes over or merges ownership.

### The lease

Before an execution starts, the platform claims a lease on the state with one conditional
write. The state machine releases it when the build is over. It has **no expiry**. It stays held
when the outcome cannot be known: a start call that timed out, a build that was stopped or
timed out, a build whose status could not be read, or an execution that was stopped by hand.
Every request on that state then answers `state_busy`.

From `backend/src`, with the backend's environment:

```bash
python -m cli.state_locks                          # what is held, and a verdict for each
python -m cli.state_locks release <state>          # only when the run is provably over
```

| `verdict` | Meaning | `release` |
| --- | --- | --- |
| `running` | the execution or the build is still running | refused |
| `over` | the build ended `SUCCEEDED` or `FAILED`, or no execution was ever created | releases |
| `unknown` | the outcome cannot be established | refused without `--checked-nothing-running` |
| `offline` | held by a procedure outside the pipeline, such as a state migration | never; that procedure releases it |

Use `--checked-nothing-running` only after looking in CodeBuild and in the resources' own
services that no build **and no cloud operation it began** (a CloudFormation update, an ECS
deployment) is still in progress. Releasing changes no record and no resource; look at the
record's status and the account, then redeploy or destroy. Never redrive or restart an old
execution: without its lease it stops and builds nothing.

An offline procedure that writes a Terraform state (moving it, importing resources) must hold
the lease for it: `services.state_lock.claim(table, key, deployment_id=..., action="migration")`,
then `release(table, key, token)` after the result is verified. `foundation-stack` and
`llm-gateway` use `deployment/<deployment id>`.

## 5. Stored values the build refuses

A region such as `"us-east-1 "` or an identifier with a space or slash never reaches the
build. Check which resources exist first: the value may also be wrong in the state key. Then
either tear down manually, or correct that one attribute of the record with a conditional
write and request the destroy again (a new approval):

```bash
aws dynamodb update-item --table-name "$DEPLOYMENTS_TABLE_NAME" \
  --key '{"pk":{"S":"DEPLOY#<id>"},"sk":{"S":"META"}}' \
  --update-expression 'SET aws_region = :new' --condition-expression 'aws_region = :old' \
  --expression-attribute-values '{":new":{"S":"us-east-1"},":old":{"S":"us-east-1 "}}'
```

The same applies to a market-surveillance record whose stored `project_name` is not
`market-surveillance` (`fixed_project_name_mismatch: true`). Redeploy is refused until the
value is corrected. It was never applied to any resource (`deploy.sh` discarded it), so set
`parameters.project_name` to `market-surveillance`.

## 6. Secrets in legacy records and archives

A record with `legacy_secret_fields` has the raw value in DynamoDB and inside its archive.
Treat every such value as disclosed:

1. **Rotate** it at its issuer (LiteLLM master key, Langfuse password, vendor API key). For
   a gateway master key, update the gateway's secret and re-issue virtual keys.
2. Store the new value in Secrets Manager under `ck-secure-input/` and move the record to
   the reference. `secure.secrets.plan_legacy_secret_migration` lists the fields, writes
   nothing unless asked to apply, and marks those that need manual reconciliation.
3. Clean up the archive (section 7).
4. Table backups and point-in-time recovery keep the old value until they expire; rotation
   is what protects you.

## 7. Archive cleanup

Each deployment has its own unversioned bucket. After a teardown is verified, or after a new
approved redeploy has written a bound archive:

```bash
aws s3 ls "s3://<s3_bucket>/" --recursive      # look before deleting
aws s3 rm "s3://<s3_bucket>/<s3_key>"
aws s3api delete-bucket --bucket "<s3_bucket>"  # only when the listing is empty
```

Check for other objects first: uploaded test data can go to the same bucket. Also review and
expire CodeBuild logs of builds that predate the input contract.

## 8. Rolling this out

Nothing here has been applied to a live account, and this document does not approve a release.
This is the whole order, for the teardown, state lease, key cleanup and build boundary changes together.
The build boundary steps are detailed in [secure-build-boundary.md](secure-build-boundary.md), sections 5 and 6.

1. Before the release, let in-flight executions finish and run the inventory (step 1).
2. Release these **together**, as one change:

   | Part | Source |
   |---|---|
   | Backend, with its frontend | `backend/`, `frontend/` |
   | Deployment build commands | `infrastructure/modules/codebuild/buildspec.yml` |
   | Deployment state machine (passes `ARCHIVE_SHA256`, holds and releases the state lease) | `infrastructure/modules/step_functions/main.tf` |
   | Frontier build commands and state machine | `infrastructure/modules/frontier_agents_pipeline/` |
   | Build roles and boundaries, all callers of the modules above | `infrastructure/modules/build_authority/`, `infrastructure/main.tf`, `infrastructure/aws-backend/pipeline/main.tf` |
   | Gateway key cleanup: schedule, task and its role | `infrastructure/modules/ecs/key_cleanup.tf` |

   The build refuses an S3 archive without a matching `ARCHIVE_SHA256`, so an old backend with
   the new build, or the new backend with an old state machine, fails every archive build
   before anything runs. Roll back all of them together too. The new state machine refuses an
   execution without a state lease, so an old backend with it starts nothing.

   An execution started before the rollout holds no lease, and nothing stops a new run on the
   same state while it is still going. **Wait until no old execution or build is running** before
   the new backend takes requests.
3. IAM. In `infrastructure/modules/ecs` the backend task role already has the Secrets Manager
   actions that per-deployment keys use (`CreateSecret`, `TagResource`, `DescribeSecret`,
   `GetSecretValue`, `DeleteSecret`). The build roles changed completely; their own rollout is
   secure-build-boundary.md, section 6, and has to be done with this one.
   `infrastructure/aws-backend/service.json` and `infrastructure/environments/dev` grant none of
   those actions for `llm-gateway-foundry-*` secrets (they did not before this change either), so
   no key is issued from there, and they have no cleanup. Whoever adds the grants must add the
   cleanup schedule and its role too, or keys of destroyed deployments stay valid.
   The identity that applies `infrastructure/` needs to create IAM roles, an EventBridge Scheduler
   schedule, an ECS task definition, a security group, a log group and CloudWatch alarms.
4. To deploy or redeploy a gateway, an administrator also has to release its image first:
   the release repository stack, the release script, then the reviewed
   `litellm-overlay-release.json` (see "Releasing the gateway image" in
   `templates/llm-gateway/README.md`). Until then those requests return 409. Running
   gateways and destroy are not affected.
5. Reconcile every `destroyed_unverified` row (section 1), and check kyc-governance-insights
   records whose `aws_region` differs from the control plane's region: their resources are
   probably in the control plane's region. A kyc deploy now stops when the existing state was
   applied in another region than requested.
6. Approvals still pending from before the rollout were requested without these checks; read
   the inventory before approving them, or reject them and request again.
7. Check the cleanup task. Without the state machine from step 2 nothing writes
   `destroy_confirmed_at`, and no key of a destroyed deployment is ever revoked. After the first
   scheduled run, `/ecs/<name prefix>-key-cleanup` must hold a line with `"ok": true`. An
   `AccessDenied` there means the role's conditions, which were tested only against a model of
   IAM, need a correction: do not widen the role to get past it. The `-key-cleanup-stopped` alarm is on until the
   first sweep. Add an action to both alarms. Then destroy a throwaway Foundry deployment and check that its
   history says the key was revoked.
8. Build roles. List the other privileged names in the account in `build_extra_protected_name_prefixes`,
   fill `protected_identifiers` for the CloudFormation-based stack, and put the exact ARNs of the roles of
   existing deployments into `build_legacy_iam_arns` (secure-build-boundary.md, section 6, steps 2, 3, 5).
   The plan must show the shared project and role as moved, not destroyed and created.
9. State. Only after step 2, with nothing running: move the state of each existing gateway and foundation
   with `python -m cli.migrate_state` (secure-build-boundary.md, section 5). Until then redeploy and destroy
   of that record answer `state_migration_required`. The tool holds the deployment's state lease while it
   works; a move that stops halfway keeps it, and `cli.state_locks` will not release it. Do not remove that
   row before the state is verified by hand.
10. After each gateway deployment, add its distribution to `build_gateway_distribution_arns`.

Leases that stay held after a lost, stopped or timed-out run are reconciled by a person (section 4).
Records of templates the platform no longer builds are removed by hand (section 3).

### Before a live canary

None of these has been done:

- An independent review of the exact commit, and an image built from that commit.
- The checks with the build role in secure-build-boundary.md, section 7, in a real account. The policies were
  only simulated; no AWS call has validated the state machine or any IAM condition.
- A released gateway image (step 4), if the canary includes a gateway.
- A throwaway account or name prefix with nothing else in it. Then deploy, redeploy and destroy each
  supported template once, and do the key revocation check of step 7.

## 9. Known limits

A successful teardown is not a complete one:

- Foundry teardown leaves the AgentCore traces log delivery source and destination, the
  account-wide X-Ray resource policy and the shared dashboard.
- sales-recommend reports `destroyed` without a sweep when its state holds no project name (a
  deploy that failed before recording one, or state that was never written). Check the account.
- shopping-concierge-agent, secure-agentcore-app, merchant-onboarding, kyc-governance-insights,
  agent-safety, agentcore-in-a-box, ai-eval-platform, case-management, any CDK, CloudFormation or
  SAM template, market-surveillance, App Factory and Git-built Foundry apps have no platform
  teardown (section 3). The first eight and the CDK, CloudFormation and SAM templates have no
  platform deploy or redeploy either.
- When those are removed by hand: secure-agentcore-app's own script deletes its template and code
  staging buckets best-effort, and they are shared per account and region; shopping-concierge-agent
  takes its region from `parameters.aws_region` (default `us-east-1`), not from the record's region.

Access and ownership:

- The build roles can no longer write rows of the deployments table, the deployment buckets or the
  buildspec, or start executions, so a build cannot change an approval, a record, a state lease or
  the digest check. That is checked against a policy simulator only; there is no live IAM proof.
  secure-build-boundary.md has what the roles can still do.
- The state lease covers runs the platform starts. A `terraform` or script run by hand, or a
  build started directly in CodeBuild, takes none.
- A deployment whose pipeline ran and failed keeps its gateway key until it is destroyed.
- The gateway key of a record marked `destroyed` by an earlier release is not revoked
  automatically: that status did not prove a teardown (llm-gateway-key-ownership.md).
- Market surveillance now has one fixed project name. A record made under another name
  refuses redeploy and needs a manual move.
