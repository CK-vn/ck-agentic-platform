# What a template build may do

A template's code runs inside CodeBuild with that project's IAM role: Terraform modules, provisioners,
`deploy.sh`. Whatever the role may do, the template may do. The build roles are therefore treated as
untrusted. Nothing that decides what is approved, built or run may be changed by one of them, and none
of them can give itself, or a role it creates, more rights.

Nothing here has been applied to an AWS account. The policies were checked offline (see "What was
checked, and how"); the checks in section 7 have to be made on the real account.

## 1. Four builds, four roles

| Build | CodeBuild project | Builds | Terraform state and outputs |
| --- | --- | --- | --- |
| shared | `<prefix>-deployment` | templates that people choose: `foundry-*`, `market-surveillance`, `sales-recommend` | `deployments/`, `foundry/`, `sales-recommend/`; outputs `<id>/` |
| gateway | `<prefix>-gateway-deployment` | `llm-gateway` only | `gateway/<id>/` |
| foundation | `<prefix>-foundation-deployment` | `foundation-stack` only | `foundation/<id>/` |
| frontier | `<prefix>-frontier-agents-deploy` | Frontier Agents, Terraform only | `frontier-agents/<agent>/<id>/` |

The gateway enforces the guardrails and the foundation holds the shared Langfuse store, so no other
build may touch either of them. In return those two builds run only the platform's own template, from
the bundle the server packaged. That is checked three times: by the API before approval and again
before the execution starts (`secure/build_boundary.py`), by the state machine when it picks the project,
and by the build before its first tool runs. A Git repository is refused for both.

**The gateway and foundation builds are a trusted provisioning path.** Their input is the reviewed
template in this repository plus approved parameters. A change to either template is a change to code
that runs with that role: review it as such. Parameters reach Terraform as JSON values, never as code.

A role that a build creates must be on the path `/ck-build/<build>/` and carry the permissions boundary
`<prefix>-build-<build>-boundary`. IAM refuses anything else.

### How a template gets the path and the boundary

After the archive hash or the Git commit is verified, the build adds one Terraform override file,
`zz_ck_build_identity_override.tf.json`, next to the `.tf` files that declare a role, policy or
instance profile. The source is not edited. The same source always gives the same file. The build log
has the hash of the verified source (`verified source:`) and of each added file (`build identity:`), so
the approved source and what was added to it stay separate evidence. Roles declared in `.tf.json` stop
the build. The step cannot reach a public module that Terraform downloads (market-surveillance uses one, with
its role switched off). If a role is missed for that or any other reason, IAM refuses to create it.

## 2. What is protected

| Asset | What a build may still do |
| --- | --- |
| Buildspecs, project archives, deployment bundles (`fsi-*`), frontend | read the ones it needs, never write |
| Every table named `<prefix>-*`: deployments, approvals, audit, leases | nothing |
| Terraform lock table | rows of its own state, nothing else (by the row's key) |
| Terraform state bucket | read and write objects; not the other builds' prefixes, not versions, not the bucket's settings |
| State machines, EventBridge | nothing: `states:*` and `events:*` are denied, so no execution can be started with a chosen hash |
| CodeBuild projects, functions, clusters, services, images, load balancers, secrets, parameters, queues, databases, stacks named `<prefix>-*` | nothing |
| Released and cached images | pull |
| Log groups `/ecs/<prefix>*` of the control services, metric namespaces `<prefix>*` | nothing is written. The alarm "gateway key cleanup stopped" counts sweeps from that log. A workload of a build may not report to any namespace ending `-key-cleanup` either |
| User pool, API, CloudFront distributions, AgentCore resources, DNS names of the control plane | nothing |
| Its own role, policies and boundary, and every IAM object outside `/ck-build/<build>/` | nothing |

Protection is by name and ARN. **A new control-plane resource must be named with `name_prefix`.** A
resource whose ARN holds only an identifier has to be added to `control` in
`infrastructure/main.tf` (`local.build_protected`), or to `protected_identifiers` for the
CloudFormation-based stack in `infrastructure/aws-backend/pipeline`.

Closed ways around it: creating or updating a role without the boundary, removing or replacing a
boundary, new or default policy versions outside the path, passing a role to a service that is not on
the build's list (CloudFormation, Step Functions and EventBridge never are), stacks with a service role,
assuming roles, `ssm:SendCommand`, `ecs:ExecuteCommand`, event sources feeding a control function,
access points as another name for a bucket, registry and account settings.

## 3. What the platform builds

| Template | Result |
| --- | --- |
| `foundation-stack` (ECS variant), `llm-gateway`, `foundry-*`, `market-surveillance`, `sales-recommend` | built, Terraform |
| Frontier Agents with Terraform | built |
| `agent-safety`, `agentcore-in-a-box`, `ai-eval-platform`, `case-management`, `kyc-governance-insights`, `merchant-onboarding`, `secure-agentcore-app`, `shopping-concierge-agent` | refused: `build_not_supported` |
| Any template with CDK, CloudFormation or SAM, Frontier Agents with CDK or CloudFormation | refused: `build_not_supported` |
| EKS variants of the foundation | not offered |
| Templates without a pipeline job | unchanged: only packaged, nothing is built |

Why: those templates create roles through CloudFormation or their own scripts. CDK deploys through
bootstrap roles that have administrator rights, and CloudFormation creates roles without our boundary.
Allowing either would let a template leave the boundary, so they are refused, not weakened. This costs
eight reference implementations their one-click deploy and destroy. A template that is not on the list
in `secure/build_boundary.py` is refused too.

The refusal comes before approval, for create, redeploy and destroy, and again when an approved request
is run. The catalog and the deploy forms show it. Reading and listing records is not affected.

### Deploying or removing a refused template by hand

1. Use a reviewed checkout of this repository and your own administrator session, not the pipeline's role.
2. Prefer a separate account for these templates: nothing limits what they create.
3. Follow the template's README. For removal see section 3 of secure-teardown-runbook.md; the record
   in the platform stays as it is.

### The platform's own user pool

`cognito_user_pool_id` of the gateway and the foundation may not be the pool people sign in to this
platform with (`control_user_pool_not_allowed`). A client in that pool can be used to obtain this
platform's tokens. Use another pool, or leave it empty. For an existing deployment that has a client
there: delete the client in Cognito yourself, remove it from that deployment's Terraform state
(`terraform state rm`, with the lease of section 5 held), clear the parameter in the record, and
request the redeploy.

## 4. Refusal codes

| Code (HTTP 409) | Meaning | Action |
| --- | --- | --- |
| `build_not_supported` | the template or IaC type is not built here | section 3 |
| `control_user_pool_not_allowed` | the deployment would change this platform's user pool | section 3 |
| `state_migration_required` | gateway or foundation made before it had its own build | section 5 |

`python -m cli.teardown_inventory` shows the code for every record before a rollout.

## 5. Moving the state of an existing gateway or foundation

Until its state is moved, such a deployment keeps running and can be read, but not redeployed or
destroyed. Building it at the new location without its state would create everything a second time, or
destroy nothing and report success. Four checks prevent that: the API refuses the record, the server
refuses to start the execution, the build stops if a state is still at the old location, and a destroy or
an update of something that was deployed stops when the state holds no resource.

The tool is for an administrator with rights on the state bucket, the lock table and the deployments
table. The backend and the builds never run it, and no build has these rights. From `backend/src`, with
the backend's environment (`DEPLOYMENTS_TABLE_NAME`, `STATE_MACHINE_ARN`, `AWS_REGION`):

```bash
umask 077; mkdir move && cd move            # plan and evidence are kept; they hold no state content
python -m cli.migrate_state plan <deployment_id> --state-bucket <prefix>-tf-state \
  --lock-table <prefix>-tf-lock --plan <deployment_id>.json     # reads only
```

Have a second person read the plan: template, both keys, state serial and lineage, number of managed
resources, and every version at the old location. Then:

```bash
python -m cli.migrate_state apply <deployment_id>.json
```

1. It takes the state lease of the deployment, the row `STATE#deployment/<id>` / `LOCK` that the pipeline
   takes before a build, with `holder_action = migration`. If a build or another run holds it, it stops. It
   never takes over a lease, whatever its age.
2. It makes the plan again and stops if anything differs: also when an execution is running, when
   Terraform's lock is held, or when there is or was anything at the new location.
3. It copies the state, reads the copy back and compares it, writes Terraform's checksum row, hides the old
   state behind a delete marker, and sets `state_root` on the record last.
4. It releases its own lease, and only its own.

Request a redeploy and check in the build log that the Terraform plan shows only the changes you expect.
The first one replaces the deployment's IAM roles, because their path changes (see section 6, step 5).
When it has succeeded, delete the old copies. They contain the gateway's secrets, and the shared build can
read that prefix:

```bash
python -m cli.migrate_state purge <deployment_id>.json          # permanent
```

It deletes exactly the versions named in the plan, and only while the new location holds the same state or a
later version of it.

### When a move stops halfway

`REFUSED` (exit code 2) means nothing was changed. `STOPPED` (exit code 3) means something was, or may have
been. The lease is then kept on purpose, no build can start, and nothing will expire it. The file
`<plan>.evidence.json` has the last step, the versions, the checksums and the lease token.

1. List the versions at both locations and compare them with the evidence.
2. If the old state is still current and the record has no `state_root`: delete the copy at the new location
   and its `-md5` row in the lock table. You are back at the start.
3. If the copy was verified (`copy_verified`): finish the remaining steps by hand, in the order above.
4. Then release the lease, on the condition that it is still the one in the evidence:

   ```bash
   aws dynamodb update-item --table-name "$DEPLOYMENTS_TABLE_NAME" \
     --key '{"pk":{"S":"STATE#deployment/<id>"},"sk":{"S":"LOCK"}}' \
     --update-expression 'REMOVE holder_token, holder_deployment_id, holder_action, acquired_at' \
     --condition-expression 'holder_token = :t' \
     --expression-attribute-values '{":t":{"S":"<lease_token from the evidence>"}}'
   ```

5. Start again with a new plan file, or move the finished evidence away.

Never delete the lease first, and never on a guess. If the claim itself had no answer, a row with
`holder_action = migration` and the token in the evidence is this run's.

The pipeline only honours the lease once the state lock of the deployment pipeline (finding N1/N2) is
released too. Without it, `state_migration_required` is what keeps builds away during a move; do not start an
execution by hand.

## 6. Rolling this out

In this order. Each step is for an operator; nothing here has been run.

1. Run `python -m cli.teardown_inventory` and decide what happens to every record that is not `supported`.
   Let running executions finish.
2. List what else lives in the account: another control plane, a privileged workload. Add its name prefix to
   `build_extra_protected_name_prefixes` (two at most), or better, keep it in another account.
3. For the CloudFormation-based stack, fill in `protected_identifiers`. It has no default on purpose.
4. Release the backend, the frontend, `modules/codebuild`, `modules/step_functions`,
   `modules/frontier_agents_pipeline` and `modules/build_authority` **together**. An old state machine does
   not set the project, and the new build refuses to run without it. The `terraform plan` must show the shared
   project and role as moved, not as destroyed and created.
5. Existing deployments have roles outside the new path. Put their exact ARNs into `build_legacy_iam_arns`:
   builds may then delete them, and nothing more. Empty the list when they are gone.
6. Move the state of each gateway and foundation (section 5).
7. After each gateway deployment, add its CloudFront distribution to `build_gateway_distribution_arns`. The ARN
   has no name in it, so until then the other builds are not kept away from it.
8. Make the checks in section 7.

To go back, release all of the parts in step 4 in their old version together. A gateway or foundation whose
state was moved has to be moved back by hand first; the old build does not look at the new location.

## 7. What was checked, and how

Offline, in `infrastructure/tests/build_authority`:

- The policies are rendered by a real `terraform plan`, not copied into the test.
- They are evaluated by `@cloud-copilot/iam-simulate`, an open-source simulator with AWS's published service
  reference. It is a development tool only (AGPL-3.0) and is not shipped.
- For each supported template, the actions its resources need (`required_actions.json`) are allowed. The list
  was made from the resource types in the templates and the providers' documentation. **It is hand-made, not
  recorded from a deployment.** A missing action shows up as a failed deployment, not as extra access.
- About 85 ways to change a protected asset, 38 ways to gain rights and the access of each build to the
  others are refused, also with `AdministratorAccess` attached to the build role, and also for a role that a
  build creates.
- The state machine definitions are checked by a local validator and followed state by state.
- Terraform validates every supported template with the added file, and its resource graph is compared with it.

What this does not show: the simulator covers identity policies, boundaries, resource policies and
conditions. It does not cover service control policies, session policies, or what AWS services really send as
condition keys. In particular these need a check on a real account before anybody relies on them:

| Check with the build role | Expected |
| --- | --- |
| Write the buildspec object, an approval row, a deployment row, `states:StartExecution` | denied |
| Create a role without the boundary, or outside the path; remove a boundary | denied |
| Read or write another build's state key and lock row (`dynamodb:LeadingKeys`) | denied |
| Use a control key (`kms:ResourceAliases`), run a task in the control cluster (`ecs:cluster`) | denied |
| Change a control security group (`aws:ResourceTag/Name`) | denied |
| Deploy, redeploy and destroy each supported template once | works |

## 8. Known limits

- Deployments of the shared build are not isolated from each other. A template run by it can change
  another shared deployment, and its state. Separate accounts are the real answer.
- Other privileged workloads in the same account are not known to these policies unless named (section 6).
- `AVA_FSI_APP_SIGNING_SECRET` is in the environment of the shared and the foundation build, because
  templates need it to accept the platform's sign-in. A template can read it and sign such a token.
- Control resources that have neither the prefix nor an entry in `control` are open. Bedrock guardrails have no
  name in their ARN and are only covered by the account-level denials.
- A build can create load on `*`-only calls and put its own instances into a shared subnet.
- Between a gateway's first deployment and step 7 of section 6, the shared build could change its distribution.
- Until `purge`, the shared build can read the old copy of a moved state.
- `STATE_EXPECTED` is not enforced for templates with their own `deploy.sh` or several stages. Their state
  keys did not change.
- Whoever may call `codebuild:StartBuild` on these projects can override their environment. Only the state
  machine and administrators can; no build can.
- Frontier Agents get a reviewed list of read permissions instead of AWS's managed policies. They may see less
  than AWS documents.
