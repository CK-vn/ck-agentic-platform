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
4. Note the result in the ticket, then confirm the record (section 3, "Confirming that the
   resources are gone"). Until then it stays `destroyed_unverified`; do not edit it by hand.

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
| `peer_networks_not_listed` | the network of a gateway or foundation (`deployment_ids`) is not yet closed to catalog and customer templates; their teardown waits too | secure-build-boundary.md, section 6, "The network of one gateway or foundation", then the normal destroy |
| `gateway_needs_its_own_vpc` | the gateway's `existing_vpc_id` is the control plane's VPC or a foundation's | section 3, "A gateway in a VPC that is not its own" |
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
   - A gateway or foundation: **never run Terraform against its state at the old location**
     (`deployments/<deployment_id>/`). Every shared build could write it, and Terraform installs
     the providers a state names and acts on the objects its ids point at. Move the state first
     (secure-build-boundary.md, section 5), then work from `gateway/` or `foundation/`.
4. Revoke the deployment's LLM Gateway key if it had one (`LLM_GATEWAY_API_KEY_SECRET_ARN`), as
   described in llm-gateway-key-ownership.md. The platform revokes keys only after a teardown it
   ran itself.
5. Verify in the account that the resources are gone, then confirm the record (below).

### A gateway in a VPC that is not its own

The platform neither redeploys nor destroys a gateway whose `existing_vpc_id` is the control
plane's VPC or a foundation's (`gateway_needs_its_own_vpc`). It keeps running.

**Order matters when a foundation is in the same VPC.** Listing such a gateway in
`build_peer_networks` closes the shared VPC and subnets to the foundation's build too: it is then
denied changes to its own security groups, service, load balancer and file system mount. So redeploy
that foundation **before** the gateway is listed. Until the gateway is listed or confirmed destroyed,
catalog and customer templates are refused; that is the safe state to do this in.

1. Redeploy the foundation in that VPC, if there is one (section 8, steps 9 and 11).
2. Deploy a replacement gateway with a VPC of its own, and move its clients and their keys.
3. If the old gateway's state is still at the old location, move it (section 8, step 9). That runs
   no build.
4. Destroy it by hand from the new location (step 3 above). The shared VPC is not part of its
   state and stays.
5. Run `migrate_state purge` if the state was moved, then confirm the record (below). It never has
   to be listed then.

To build catalog templates before the old gateway is gone, list it after step 1 (the VPC, the subnets
it uses, and only its own security groups). The foundation in that VPC cannot be redeployed again
until the gateway is removed and its entry deleted.

### Confirming that the resources are gone

A record that is not confirmed destroyed keeps blocking its resources (`state_in_use`), and its
gateway key stays valid. This is the way out after a manual teardown, after a first build that
failed without creating anything, and after a run whose final write failed. Never change a
record's status by hand.

From `backend/src`, with the backend's environment and an operator's own AWS session:

```bash
python -m cli.confirm_destroyed <deployment_id> --lock-table <name prefix>-tf-lock      # report only
python -m cli.confirm_destroyed <deployment_id> --lock-table <name prefix>-tf-lock \
  --reason "<ticket and what was checked>" --checked-no-resources                     # confirm
```

It takes the state lease, so no run can start meanwhile, and reads every place the build could
have kept Terraform state. Only when each is empty or was never written does it mark the record
`destroyed` with `destroy_confirmed_at`, in one conditional write, between two audit events. The
gateway key cleanup then revokes the key. It cannot see resources made outside Terraform: that is
what `--checked-no-resources` states, in your name.

A confirmed gateway or foundation no longer has to be in `build_peer_networks`. This is the way out
for one that failed before it had a network to list, when no build can destroy it.

**Read `last_nonempty` in the report-only run first.** For each empty or deleted state it shows the
newest earlier version that held resources: its version id, time and resource types. After a real
destroy that is expected. A build can also write an empty state over one that still describes live
resources, so check in the account that those types are gone before you confirm.

For a gateway or foundation whose state was moved (section 8, step 9): the old location then holds
only a delete marker, which this command refuses. Run `migrate_state purge` for that record first.
Purge only after the state at the new location has been checked, because it is permanent.

After removing resources by hand, let Terraform record it (`terraform destroy`, or
`terraform state rm` for what is gone). Never delete a state object: a deleted or missing state
of something that was deployed is refused.

| It refuses when | Then |
| --- | --- |
| a state still holds resources | remove them (step 3), so that the state is empty |
| an execution or a build is running, or a lease is held | wait, or reconcile it (section 4) |
| Terraform's lock is held, or a checksum row does not match the state | find out which run left it; repair the state by hand |
| anything else is under a state prefix, or a state object was deleted | look at it and its versions first |
| a state, the source bundle, the commit or the execution history cannot be read | restore access; a Git-built app older than the execution history (90 days) cannot be confirmed |
| the build ran its own `deploy.sh`, or the template is App Factory, a frontier agent, another template it does not know, or in another account | the platform does not know where its state is; keep the record and the ticket |

Templates it can check: FSI Foundry (also Git-built) without its own scripts, `llm-gateway`,
`foundation-stack`, `sales-recommend` and `market-surveillance`.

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

A lease with `holder_action = recovery` belongs to `cli.confirm_destroyed` and is left over only
when that command was killed. It is `unknown`: release it once you know it is not running.

Use `--checked-nothing-running` only after looking in CodeBuild and in the resources' own
services that no build **and no cloud operation it began** (a CloudFormation update, an ECS
deployment) is still in progress. Releasing changes no record and no resource; look at the
record's status and the account, then redeploy or destroy.

**Never redrive an old execution; start a new request.** The state machine checks the lease when
a run begins and again right before the build, so a stale run without its lease builds nothing.
A redrive of an execution that stopped inside the build step itself resumes after both checks and
would build with no lease.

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

1. Before the release, let in-flight executions finish and run the inventory (step 1). Run
   `python -m cli.migrate_state list` (reads only) and put the printed ids into
   `build_isolated_deployment_ids` (the same name in `infrastructure/` and in `aws-backend/pipeline/`),
   to be applied **with** step 3: from then on no build can read or write the old state of those
   deployments. The policy holds at most 15; with more, do them in groups and purge each group first.
   Note the time at which every build had it and none was running. Step 9 needs it as `--protected-since`.

   Also write the `build_peer_networks` entry of every existing gateway and foundation
   (secure-build-boundary.md, section 6, "The network of one gateway or foundation"), and apply it
   **with** step 3: without it the new backend refuses every catalog and customer template
   (`peer_networks_not_listed`). About three gateways and foundations fit into the policy size IAM
   allows; with more, Terraform stops at its size check and more accounts are needed.

   **Leave out, for now, any gateway whose `existing_vpc_id` is the control plane's VPC or a
   foundation's**: listing it locks that foundation's own build out, and the new release can neither
   redeploy nor destroy it. Follow section 3, "A gateway in a VPC that is not its own".

   Prepare each existing cache now, before the first redeploy from this release (step 9): decide
   whether it is replaced or gets a password by hand, and whether it has TLS
   (`aws elasticache describe-replication-groups`: `TransitEncryptionEnabled`,
   `TransitEncryptionMode`, `AuthTokenEnabled`).
2. Protect what the new build roles must not reach, **before the roles exist** (secure-build-boundary.md,
   section 6, steps 2, 3 and 5). List the other privileged names in the account in
   `build_extra_protected_name_prefixes`, fill `protected_identifiers` for the CloudFormation-based stack,
   and put the exact ARNs of the roles of existing deployments into `build_legacy_iam_arns`. Run
   `terraform plan` with these values and read it: the shared project and role must show as moved, not as
   destroyed and created, and the protected names must be in the boundary. Do not apply a plan without them.
3. Release these **together**, as one change. With the CloudFormation-based stack the order is: the
   **core stack** (the others need its two new signing secrets), then `aws-backend/pipeline/`, then
   the service stack, with the pipeline's outputs `state_machine_arn` as `DeploymentStateMachineArn`
   and `build_peer_deployment_ids` as `BuildPeerDeploymentIds`. For a coordinated release, pass
   the new verified backend digest as `ImageUri`. For a configuration-only service update, pass
   the current ECS backend digest as described in the
   [CloudFormation update procedure](../../docs/architecture/github-actions-cicd.md#updating-the-backend-cloudformation-stack).

   | Part | Source |
   |---|---|
   | Backend, with its frontend | `backend/`, `frontend/` |
   | Deployment build commands | `infrastructure/modules/codebuild/buildspec.yml` |
   | Deployment state machine (passes `ARCHIVE_SHA256`, holds and releases the state lease) | `infrastructure/modules/step_functions/main.tf` |
   | Frontier build commands and state machine | `infrastructure/modules/frontier_agents_pipeline/` |
   | Build roles and boundaries, all callers of the modules above | `infrastructure/modules/build_authority/`, `infrastructure/main.tf`, `infrastructure/aws-backend/pipeline/main.tf` |
   | Gateway key cleanup: schedule, task and its role | `infrastructure/modules/ecs/key_cleanup.tf`, or the service stack of `infrastructure/aws-backend/` |
   | Success hook (checks runtime ownership, and needs `dynamodb:Scan` for it) | `infrastructure/modules/deployment_success_hook/` |

   The build refuses an S3 archive without a matching `ARCHIVE_SHA256`, so an old backend with
   the new build, or the new backend with an old state machine, fails every archive build
   before anything runs. Roll these two back together too, in the order of "Rolling back" below.
   The new state machine refuses an
   execution without a state lease, so an old backend with it starts nothing.

   An execution started before the rollout holds no lease, and nothing stops a new run on the
   same state while it is still going. **Wait until no old execution or build is running** before
   the new backend takes requests.
4. IAM. In `infrastructure/modules/ecs` the backend task role already has the Secrets Manager
   actions that per-deployment keys use (`CreateSecret`, `TagResource`, `DescribeSecret`,
   `GetSecretValue`, `DeleteSecret`). The build roles changed completely; their own rollout is
   secure-build-boundary.md, section 6, and has to be done with this one.
   The service stack of `infrastructure/aws-backend/` grants them narrowly
   (llm-gateway-key-ownership.md) and ships the cleanup in the same update.
   `infrastructure/environments/dev` grants none of them and has no cleanup, so no key is issued
   from there. Whoever adds the grants there must add the cleanup schedule and its role too, or keys
   of destroyed deployments stay valid.
   The identity that applies `infrastructure/`, or updates the service stack, needs to create IAM
   roles and policies, an EventBridge Scheduler schedule, an ECS task definition, a security group,
   a log group, metric filters and CloudWatch alarms. Do not undo a problem by rolling the whole
   service stack back: see "Rolling back" below.
5. To deploy or redeploy a gateway, an administrator also has to release its image first:
   the release repository stack, the release script, then the reviewed
   `litellm-overlay-release.json` (see "Releasing the gateway image" in
   `templates/llm-gateway/README.md`). Until then those requests return 409. Running
   gateways and destroy are not affected.
6. Reconcile every `destroyed_unverified` row (section 1), and check kyc-governance-insights
   records whose `aws_region` differs from the control plane's region: their resources are
   probably in the control plane's region. A kyc deploy now stops when the existing state was
   applied in another region than requested.
7. Approvals still pending from before the rollout were requested without these checks; read
   the inventory before approving them, or reject them and request again.
8. Check the cleanup task. In the CloudFormation installation leave `BuildPeerDeploymentIds` empty,
   so that no Foundry deploy starts, until this step has passed. Without the state machine from step 3 nothing writes
   `destroy_confirmed_at`, and no key of a destroyed deployment is ever revoked. After the first
   scheduled run, `/ecs/<name prefix>-key-cleanup` must hold a line with `"ok": true`. An
   `AccessDenied` there means the role's conditions, which were tested only against a model of
   IAM, need a correction: do not widen the role to get past it. The `-key-cleanup-stopped` alarm is on until the
   first sweep. Add an action to both alarms. Then destroy a throwaway Foundry deployment and check that its
   history says the key was revoked.
9. State. Only after step 3, with nothing running: move the state of each existing gateway and foundation
   (secure-build-boundary.md, section 5). Until then redeploy and destroy of that record answer
   `state_migration_required`. Do not trust the old state: every shared build could write it.
   From `backend/src`, with `W="--state-bucket <prefix>-tf-state --lock-table <prefix>-tf-lock"`:

   ```bash
   umask 077; mkdir -p ../move                                # plans and evidence are kept
   python -m cli.migrate_state inspect <deployment_id> $W     # every version, newest first; reads only
   python -m cli.migrate_state plan <deployment_id> $W --plan ../move/<deployment_id>.json \
     --protected-since <time> --version-id <version>          # reads only; prints a digest
   python -m cli.migrate_state apply ../move/<deployment_id>.json --reviewed <digest>
   ```

   There is no default version: a person picks the one that fits the deployment's own history. An
   accepted plan is **not** proof of ownership, so a second person checks every listed claim in the
   account before `apply`. The tool holds the deployment's state lease while it works; a move that stops
   halfway keeps it, and `cli.state_locks` will not release it. Do not remove that row before the state is
   verified by hand.

   A gateway or foundation made before this release has a cache without a password. Before its first
   redeploy, replace the cache or add the password by hand (secure-build-boundary.md, section 6,
   "Caches that had no password"). A cache without TLS is first brought to
   `transit_encryption_mode = preferred`. Each way interrupts it, and neither was tried.

   Then redeploy, as soon as possible: until a foundation or gateway is redeployed its console sign-in
   from the platform does not work. Read the plan in the build log. After the redeploy has **succeeded**,
   delete the old copies with `python -m cli.migrate_state purge ../move/<deployment_id>.json --reviewed <digest>`.
   They hold the gateway's secrets; if untrusted templates ran before step 3, rotate those secrets. The
   rollout is not finished while an old copy is left.
10. After each gateway or foundation deployment, list it and apply: its network in
    `build_peer_networks` under its deployment id, and its distribution in
    `build_gateway_distribution_arns` or `build_foundation_distribution_arns`. With the
    CloudFormation-based stack apply `aws-backend/pipeline/` first, then update the service stack's
    `BuildPeerDeploymentIds` and explicitly pass the current ECS backend digest as `ImageUri`.
    **Until then every catalog and customer template is refused**, and while
    no gateway or foundation is listed at all, none is built either. Let shared executions finish
    before you request a gateway or foundation: a build already running is not kept out of the new
    network. Before a market-surveillance deployment is redeployed or destroyed, add its guardrail to
    `build_shared_guardrail_arns`, or the build stops there.

    If an apply that adds an id fails, do not approve shared templates until it has succeeded. The
    Terraform installation passes the list to the backend without waiting for the policies, so the
    backend can accept an id that IAM does not protect yet.
11. **Before any shared (untrusted) template is built again**, for every gateway and foundation that
    existed before the rollout. Until this is done, do not approve shared template deploys.
    - Redeploy it, so that its networks carry the tag the build boundary protects. An older
      deployment's network is untagged.
    - Rotate every password and key that its moved state holds, the database passwords included. An
      accepted state can carry a value somebody else chose, and Terraform keeps it.
    - Rotate every secret that an old task definition revision holds. Those revisions stay readable
      after the redeploy.

    secure-build-boundary.md, section 6, "Rotating what was readable", names each secret, the Langfuse
    `ENCRYPTION_KEY` that cannot be replaced without losing data, and the check that the old password
    is dead. Nothing rotates anything on its own.

Leases that stay held after a lost, stopped or timed-out run are reconciled by a person (section 4).
Records of templates the platform no longer builds are removed by hand (section 3).

### Before a live canary

None of these has been done:

- An independent review of the exact commit, and an image built from that commit.
- The checks with the build role in secure-build-boundary.md, section 7, in a real account. The policies were
  only simulated; no AWS call has validated the state machine or any IAM condition.
- A released gateway image (step 5), if the canary includes a gateway.
- Adding a password to an existing cache, and retiring a gateway from a shared VPC (section 3).
- A throwaway account or name prefix with nothing else in it. Then deploy, redeploy and destroy each
  supported template once, and do the key revocation check of step 8.

### Traced Foundry deploys stay blocked until the use case has its own Langfuse keys

With this release a deploy that traces to Langfuse no longer falls back to the foundation stack's
secret. A Langfuse administrator creates the project and keys, and an operator stores them, as in
`infrastructure/aws-backend/README.md`, "Langfuse project keys". Until then such a deploy is
refused with 503 `langfuse_project_not_ready` and nothing is written.

### Rolling back

Two shortcuts are unsafe. Rolling the whole service stack back removes the issuing grants **and the
cleanup**: keys already issued stay valid and nothing revokes them. A backend from before the
Langfuse change gives traced deployments the foundation's shared secret again. So, in this order:

1. **Stop new keys and new builds.** In the CloudFormation installation, set only the service stack's
   `BuildPeerDeploymentIds` to empty and set `ImageUri` to the current ECS backend digest.
   Reuse the other service parameters. Leave the list in
   `aws-backend/pipeline/` as it is: it keeps other builds out of the gateway and foundation networks.
   The API then refuses every Foundry, catalog and customer build (`peer_networks_not_listed`), also
   one that is already approved, before it issues a key. This also refuses their **redeploys, and their
   destroys while a gateway or foundation is live**.
   The Terraform installation has no such switch: its list also builds the IAM policies, so never empty
   it. Reject the open requests there and approve none.
2. Wait until the ECS service runs only tasks with that setting and no execution or build is running.
3. **Keep the cleanup**: its schedule, task, role and both alarms. Look for `"ok": true` in its log.
4. **Replace the backend image, if that is what has to go.** When rolling back both tasks, explicitly set the service stack's `ImageUri` to the verified rollback
   digest. The earlier image must hold `cli/gateway_key_cleanup.py`; `e4860da` is the oldest release on
   `main` that does and that also knows the check of step 1. While that image runs, keep step 1 in force: it is all that
   stops a traced deploy from getting the shared Langfuse secret. Do not run `--retry` with it: that
   version can lose a missing audit entry.
5. To revert source, keep the Langfuse refusal (`45f02a3`) and the key commits (`a76c319`, `8bc12a8`)
   and revert the others. If the Langfuse commit has to go, step 1 stays in force until it is back.
6. **Remove the cleanup last, and only when no key is left.** This lists every key that is not
   proven gone; it reads only, and the answer must be empty:

   ```bash
   aws dynamodb scan --table-name <deployments table> --consistent-read \
     --filter-expression 'sk = :k AND NOT (key_state = :c AND key_outcome IN (:r, :a))' \
     --expression-attribute-values '{":k":{"S":"GWKEY"},":c":{"S":"closed"},":r":{"S":"revoked"},":a":{"S":"absent"}}' \
     --projection-expression 'pk, key_state, key_outcome'
   ```

   `in_use` belongs to a deployment that still runs: destroy it through the platform (set the ids of
   step 1 again for that, and approve nothing else), then let the sweep revoke the key. `kept` and
   `unresolved` need an operator (llm-gateway-key-ownership.md). Keys from earlier releases have no
   row: go through "Keys from earlier releases" there too. Only then deploy the older service template.

What a rollback does not undo: a key works until it is revoked. Agents that are already deployed keep
the Langfuse secret name they were built with. A published guardrail version stays in AWS.
None of this was tried in an account.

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
- Outputs are written by the build. The backend reads logs, invokes, tags, repoints and uploads only
  where the value belongs to that deployment (`services/output_ownership.py`): the runtime is in the
  record's account and region, the log group is that runtime's, a data bucket is a Foundry one, a source
  archive is under `deployments/<id>/`, and no other deployment names the same resource. Anything else
  answers `output_not_owned`. When two records name one resource, **both** are refused until one is
  confirmed destroyed: correct the record that should not name it. The check knows only what records
  name; it cannot tell that a resource no record names belongs to someone else.
- The networks of gateways and foundations are closed by lists that people keep. The backend compares
  deployment ids only: it cannot tell that a subnet or security group is missing, or that the policies
  were not applied (secure-build-boundary.md, section 8).
- With the CloudFormation-based stack the API task has no `CONTROL_PLANE_VPC_ID`, so there the API does
  not refuse a gateway in the control plane's VPC; IAM stops its build partway. Do not ask for one.
- Market surveillance now has one fixed project name. A record made under another name
  refuses redeploy and needs a manual move.

Guardrail versions of deployed apps:

- Guardrail checks, gateway bindings and the version selector of the app deploy form use published version numbers
  only. **That does not hold for every deployed app.** The application API still accepts a guardrail without a version:
  with `guardrail_id` the build then gets `DRAFT`, and with `parameters.GUARDRAIL_ID` it gets an empty version, which the
  agent code reads as `DRAFT`. This holds for the catalog and the Git route. An explicit `DRAFT` is accepted too, and the
  harness form fills it in by default. A DRAFT can change at any time, without a deployment.
- **The approver is not told.** When the version is missing, the approval shows the guardrail ID and nothing about
  `DRAFT`. Until the API refuses it, approve no app deploy that names a guardrail without a version number.
