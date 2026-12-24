# Secure teardown runbook

What to do when the platform refuses a destroy, and how to clean up deployments made before
bundles were bound to their approval. Every command here that changes an account is for an
operator to run deliberately; the platform and its pipeline run none of them.

## What a destroy does now

| Deployment | What the build runs |
| --- | --- |
| Template with a `destroy.sh` | that script, from a freshly packaged bundle |
| Single-directory Terraform template | `terraform destroy` |
| FSI Foundry and App Factory (`ui_iac`, `runtime`, `infra`) | `terraform destroy` in reverse order: UI, runtime, infrastructure |
| Anything else (`deploy.sh` only, CDK or CloudFormation without `destroy.sh`, no pipeline jobs) | nothing: refused before approval |

A destroy never runs deploy code. The record becomes `destroyed` only after the teardown
build succeeds. After that, a scheduled task revokes the LLM Gateway virtual key of a Foundry
deployment, normally within 15 minutes, and only if the key is provably that deployment's own.
The record's history says how it ended (llm-gateway-key-ownership.md). Nobody has to open the
record, and opening it changes nothing.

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

## 2. Refusal codes

| `destroy` | Meaning | Action |
| --- | --- | --- |
| `supported` | the platform can tear it down | use the normal destroy, with its approval |
| `destroy_unsupported` | the template has no teardown (market-surveillance, case-management) | section 3 |
| `destroy_manual_teardown_required` with `fields` | the record holds raw legacy secrets | section 6, then the normal destroy; or section 3 |
| `destroy_manual_teardown_required` | no recorded bundle, a Git-built Foundry app, or no state owner | section 3 |
| `destroy_shared_state` | other live records use the same Terraform state | section 4 |
| `destroy_identifiers_invalid` | a stored region, IaC type or build value is one the build refuses | section 5 |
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
   - Terraform templates: `terraform init` against the deployment's backend key
     (`deployments/<deployment_id>/terraform.tfstate`, or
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

## 4. Shared Terraform state

Foundry and App Factory deployments of the same use case and framework write one state.
Destroying one removes what the others run. Decide which record owns the resources:

- if the others are stale, confirm in the account, then tear down manually (section 3) once;
- if several are in use, do not destroy; deploy under a different use case or framework.

A record that `failed` does not block a live sibling, and cannot itself be destroyed while
that sibling is live.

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

Nothing here has been applied to a live account. In order:

1. Before the release, let in-flight executions finish and run the inventory (step 1).
2. Release these **together**, as one change:

   | Part | Source |
   |---|---|
   | Backend, with its frontend | `backend/`, `frontend/` |
   | Deployment build commands | `infrastructure/modules/codebuild/buildspec.yml` |
   | Deployment state machine (passes `ARCHIVE_SHA256`) | `infrastructure/modules/step_functions/main.tf` |
   | Frontier build commands and state machine | `infrastructure/modules/frontier_agents_pipeline/` |
   | Gateway key cleanup: schedule, task and its role | `infrastructure/modules/ecs/key_cleanup.tf` |

   The build refuses an S3 archive without a matching `ARCHIVE_SHA256`, so an old backend with
   the new build, or the new backend with an old state machine, fails every archive build
   before anything runs. Roll back all of them together too.
3. IAM. In `infrastructure/modules/ecs` the backend task role already has the Secrets Manager
   actions that per-deployment keys use (`CreateSecret`, `TagResource`, `DescribeSecret`,
   `GetSecretValue`, `DeleteSecret`), and the CodeBuild role already has `ecr:*`.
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
5. Approvals still pending from before the rollout were requested without these checks; read
   the inventory before approving them, or reject them and request again.

6. Check the cleanup task. Without the state machine from step 2 nothing writes
   `destroy_confirmed_at`, and no key of a destroyed deployment is ever revoked. After the first
   scheduled run, `/ecs/<name prefix>-key-cleanup` must hold a line with `"ok": true`. An
   `AccessDenied` there means the role's conditions, which were tested only against a model of
   IAM, need a correction: do not widen the role to get past it. The `-key-cleanup-stopped` alarm is on until the
   first sweep. Add an action to both alarms. Then destroy a throwaway Foundry deployment and check that its
   history says the key was revoked.

## 9. Known limits

- Some shipped `destroy.sh` scripts cannot run unattended and fail the build (the record
  stays `failed`, not `destroyed`): agent-safety (needs `--profile` and a confirmation),
  agentcore-in-a-box and ai-eval-platform (confirmation prompt). Tear those down manually.
- Foundry teardown leaves the AgentCore traces log delivery source and destination, the
  account-wide X-Ray resource policy and the shared dashboard.
- A new deployment of the same use case and framework started while a destroy is running is
  stopped only by the Terraform state lock.
- The CodeBuild role can still write to the deployment buckets; the digest in the execution
  input is what stops a changed archive from being run.
- A deployment whose pipeline ran and failed keeps its gateway key until it is destroyed.
- The gateway key of a record marked `destroyed` by an earlier release is not revoked
  automatically: that status did not prove a teardown (llm-gateway-key-ownership.md).
- Market surveillance now has one fixed project name. A record made under another name
  refuses redeploy and needs a manual move.
