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
build, and no role made by one, may change either of them, read their data or enter their network.
Their networks have to be listed for that (section 6, step 7), and section 8 has what IAM cannot enforce. In return those two builds run only the platform's own template, from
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
| The gateway's and the foundation's databases and caches, also through a snapshot, automated ones (`rds:<cluster>-...`) included | nothing. No build at all may restore, copy, share or export an RDS snapshot: retained backups have no name in their ARN |
| Their networks, and the control plane's: the listed VPCs, subnets and security groups, and what is tagged `Module = llm-gateway` or `foundation-stack` | nothing by another build: not changed, and not used for an instance, a network interface, an ECS service, a load balancer, an Auto Scaling group, a function, or an AgentCore runtime or code interpreter. The foundation may use the control plane's subnets, because it is placed there by default, but not its security groups |
| Ways into a network that no supported template uses: `ecs:RunTask`, `StartTask`, task sets, Express services, capacity providers, Spot requests, fleets, launch configurations, peering, transit gateways, VPNs, VPC links, RDS proxies, browsers, function network connectors | nothing by any build |
| Their log groups (`/aws/ecs/<name>/...` too), functions, buckets, secrets, private DNS names, file systems, and CloudFront distributions that are listed or carry the `Module` tag | nothing by another build |
| State, checksum rows and outputs of listed deployments at the old location | nothing, by any build (section 5) |
| Edge signing keys | each build reads the key of the gate its own template deploys, a role it creates none (section 9) |
| Account-wide log policies, traffic mirroring | nothing; `logs:PutResourcePolicy` only for the shared build |
| Bedrock guardrails | the shared build may create them, and change or delete only those listed in `build_shared_guardrail_arns` |
| Released and cached images | pull |
| Log groups `/ecs/<prefix>*` of the control services, metric namespaces `<prefix>*` | nothing is written. The alarm "gateway key cleanup stopped" counts sweeps from that log. A workload of a build may not report to any namespace ending `-key-cleanup` either |
| User pool, API, CloudFront distributions and origin access control, AgentCore resources, DNS names of the control plane | nothing |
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

### Until the networks are listed

IAM can keep the shared build out of a gateway's or foundation's network only when its ids are in the policies.
Terraform's `build_peer_networks` puts them there, and `BUILD_PEER_DEPLOYMENT_IDS` tells the backend which
deployments are in it. The backend refuses every shared build with `peer_networks_not_listed`

- while one gateway or foundation that is not `destroyed` is missing from the list. One that is still being
  created, or that failed, counts too, because nobody knows what it left behind.
- while the list is empty, also when there is no gateway or foundation yet. A teardown is then still possible.

It is checked before approval, when the approved request runs, and at every start of the pipeline (`state_lock.start`),
for catalog and Foundry builds alike. IAM holds the
second case on its own: with an empty list the shared build can place nothing in any network. It cannot see the first
case. The backend compares ids only: it does not know whether the listed subnets are complete, or whether the policies
were really applied.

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
| `peer_networks_not_listed` | a gateway's or foundation's network is still open to catalog templates (`deployment_ids`) | section 6, step 7 |
| `gateway_needs_its_own_vpc` | `existing_vpc_id` of a gateway is the control plane's VPC or a foundation's | section 6, "The network of one gateway or foundation" |

`python -m cli.teardown_inventory` shows the code for every record before a rollout.

## 5. Moving the state of an existing gateway or foundation

Until its state is moved, such a deployment keeps running and can be read, but not redeployed or
destroyed. Building it at the new location without its state would create everything a second time, or
destroy nothing and report success. Four checks prevent that: the API refuses the record, the server
refuses to start the execution, the build stops if a state is still at the old location, and a destroy or
an update of something that was deployed stops when the state holds no resource.

**Do not trust the state at the old location.** Every template of the shared build could write there, and
the checksum row too. Terraform installs the providers a state names, and changes or deletes the objects
its ids point at, with the rights of the build that loads it. So the old location is closed first, and a
person chooses the version and checks what it claims.

### Close the old location first

```bash
python -m cli.migrate_state list          # reads only; from backend/src, before the release
```

Put the printed ids into `build_isolated_deployment_ids` (the same name in `infrastructure/` and in
`aws-backend/pipeline/`) **with the release of section 6, step 4**. From then on every build is denied the
state, the checksum rows and the outputs of these deployments at the old location, whatever it may do
elsewhere. At most 15 ids fit into the policy; with more, do them in groups and purge each group first. Note
the time at which the change was applied to all builds, and that no build was running: it is
`--protected-since` below. The tool does not check that statement, so keep the evidence with each move:

```bash
# For each of the four build roles: the policy must be attached and name the id under deployments/<id>.
aws iam list-attached-role-policies --role-name <build role>        # find ...guard-old-state
aws iam get-policy --policy-arn <arn>                               # DefaultVersionId, UpdateDate
aws iam get-policy-version --policy-arn <arn> --version-id <DefaultVersionId>   # Document, CreateDate
aws codebuild list-builds-for-project --project-name <project>      # none of them running at that time
```

`--protected-since` may not be earlier than the latest `CreateDate`, nor earlier than the time at which the policy was
attached, which only CloudTrail (`AttachRolePolicy`) shows. IAM changes take a few seconds to reach every region. An id
may leave the list once its old copies are purged.

### Choose the version, and plan

The tool is for an administrator with rights on the state bucket, the lock table and the deployments
table. The backend and the builds never run it, and no build has these rights. From `backend/src`, with
the backend's environment (`DEPLOYMENTS_TABLE_NAME`, `STATE_MACHINE_ARN`, `AWS_REGION`):

```bash
umask 077; mkdir -p ../move                 # plan and evidence are kept; they hold no state content
W="--state-bucket <prefix>-tf-state --lock-table <prefix>-tf-lock"
python -m cli.migrate_state inspect <deployment_id> $W         # every version, newest first; reads only
python -m cli.migrate_state plan <deployment_id> $W --plan ../move/<deployment_id>.json \
  --protected-since <time> --version-id <version>              # reads only
```

`inspect` shows for each version its time, serial, lineage, checksum, providers, modules and resource types, and
why it would be refused, next to the times of the deployment's own status changes. A version is the
deployment's own when its time fits one of its own deployments. A version written at another time was written
by somebody else. There is no default choice; an older version than the newest one can be chosen, also when
the newest is a delete marker. Resources created after that version are then not in the state: look for them.

`plan` refuses, and says what it found, when:

- something at the old location is as new as `--protected-since`, or there is any object that is not the state
- the state holds a module, a resource type, a name or an instance that the template does not declare, a deposed
  object, or a provider that is not exactly the one the template uses for it: another source, another
  registry, an alias or a provider of a module
- an id or ARN is of another account or names a resource of the control plane
- the newest state does not match its checksum row, or Terraform's lock row exists. Either may have been
  planted: look at the row, and remove it by hand if no Terraform run explains it

The comparison is with `templates/<template>/iac/terraform` of the running release. If the deployment was made
by an older release and the difference is refused, check out that reviewed release and give its directory with
`--template-dir`. The plan holds a digest of the `.tf` files it used.

**An accepted plan is not proof that the objects belong to the deployment.** A state can name somebody else's
database under the right address, and Terraform would then change or destroy it. Nothing in a state can show
that. The plan therefore lists every AWS object it names (`claims`), those that do not name the deployment
first, each with `first_seen`: the time of the first version that named the same object. Have a second
person check:

1. the chosen version against the deployment's own history
2. each claim in the account: that it exists, its creation time, and that it belongs to this deployment.
   `names_this_deployment` is only a sorting aid. It is true for a name the template gives (`<project>-litellm-<suffix>`,
   `<project>-langfuse`), and whoever writes a state can write such a name too
3. template, digest, both keys, serial and lineage

**The secrets in the state are not reviewed.** A forged state can hold a database password or an encryption key that its
author knows, under the right address, and Terraform would then apply it. The plan does not show them, because it must not
print secrets. So treat every generated secret of a moved deployment as known to others: after the first deployment from
the new location, replace all of them (section 6, "Rotating what was readable"), and only then open the deployment to users.

The first Terraform plan after the move is the last look: it must not replace or destroy anything unexpected.
Then, with the digest that `plan` printed. It is the digest of the whole plan, so that what is applied is what was
reviewed:

```bash
python -m cli.migrate_state apply ../move/<deployment_id>.json --reviewed <digest>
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
When it has succeeded, rotate the generated secrets, then delete the old copies. They contain the secrets too.

```bash
python -m cli.migrate_state purge ../move/<deployment_id>.json --reviewed <digest>     # permanent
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
   Let running executions finish. Run `python -m cli.migrate_state list` and fill in
   `build_isolated_deployment_ids` for step 4 (section 5).
2. List what else lives in the account: another control plane, a privileged workload. Add its name prefix to
   `build_extra_protected_name_prefixes` (two at most), or better, keep it in another account.
3. For the CloudFormation-based stack, fill in `protected_identifiers`. It has no default on purpose.
4. Release the backend, the frontend, `modules/codebuild`, `modules/step_functions`,
   `modules/frontier_agents_pipeline` and `modules/build_authority` **together**. An old state machine does
   not set the project, and the new build refuses to run without it. The `terraform plan` must show the shared
   project and role as moved, not as destroyed and created. With the CloudFormation-based stack, update the
   core stack first: the service stack and the pipeline need its two new signing secrets.
   Then **redeploy each foundation and gateway** as soon as step 6 allows: until that, sign-in to
   their consoles from this platform does not work (section 9), and what those templates close themselves is
   still open: tags on their networks, the file system, secrets in task definitions.
5. Existing deployments have roles outside the new path. Put their exact ARNs into `build_legacy_iam_arns`:
   builds may then delete them, and nothing more. Empty the list when they are gone.
6. Move the state of each gateway and foundation (section 5).
7. After each gateway or foundation deployment, list it, and apply. **Until then no catalog or customer template is
   built** (section 3):
   - its network in `build_peer_networks`, under its deployment id (below)
   - its CloudFront distribution in `build_gateway_distribution_arns` or `build_foundation_distribution_arns`. The ARN
     has no name in it. The `Module` tag also closes it, but only from its next deployment on. Terraform warns when
     there are fewer distributions than deployments
   With the CloudFormation-based stack, apply `pipeline/` first, then give its output `build_peer_deployment_ids` to
   the service stack as `BuildPeerDeploymentIds`: the policies before the backend's permission to build.
8. Before a market-surveillance deployment is redeployed or destroyed, add its guardrail to
   `build_shared_guardrail_arns`; without that the build stops at the guardrail.
9. Rotate what was readable (below), before the first shared template runs.
10. Make the checks in section 7.

A gateway that was requested while a shared build was already running is not protected from that build. Let shared
executions finish before you deploy a gateway or foundation. A role that a shared build made earlier stays: its boundary
closes the new network when the list is applied, not before.

### The network of one gateway or foundation

```hcl
build_peer_networks = {
  "<deployment id>" = {
    authority          = "gateway"                 # or "foundation"
    vpc_id             = "vpc-..."
    subnet_ids         = ["subnet-...", "subnet-..."]
    security_group_ids = ["sg-...", "sg-..."]
  }
}
```

For one with a VPC of its own, take everything in that VPC:

```bash
aws ec2 describe-subnets         --filters Name=vpc-id,Values=<vpc> --query 'Subnets[].SubnetId'
aws ec2 describe-security-groups --filters Name=vpc-id,Values=<vpc> --query 'SecurityGroups[].GroupId'
```

- A foundation in the control plane's VPC (the default of the Terraform installation): that VPC, the subnets the
  foundation uses, and **only its own** security groups (add `Name=tag:Module,Values=foundation-stack`).
- **A gateway needs a VPC of its own.** The backend refuses `existing_vpc_id` with the control plane's VPC or a
  foundation's (`gateway_needs_its_own_vpc`), and IAM would stop that build halfway. Earlier versions recommended a
  foundation's VPC. Such a gateway keeps running, but cannot be redeployed or destroyed here: deploy a new one, move its
  clients, and remove the old one by hand. While a foundation in that VPC still has to be redeployed, do not list the
  old gateway: it would close the VPC to the foundation's build (secure-teardown-runbook.md, section 3).
- When you add a subnet or security group by hand later, add it here too.
- A deployment that failed before it had a network cannot be listed. Destroy it from the platform; its record then no
  longer counts.
- An entry may go when the record says `destroyed`.
- About three gateways and foundations with a usual number of subnets and groups fit into the policy size IAM allows.
  With more, Terraform fails at the size check and nothing is applied. Then more accounts are needed.

The control plane's own network comes from `infrastructure/main.tf` or, with the CloudFormation-based stack, from a lookup
by VPC. Terraform refuses to render the policies without it. In a VPC you brought yourself, all subnets are closed, but the
security groups of other workloads there are not known to these policies.

### Rotating what was readable

Every build may read every task definition, and its old revisions stay readable. Until its first deployment from this
release, a gateway has its database URL with the password there, and a foundation its passwords and keys. Terraform
states at the old location hold them too. **Deregistering a revision does not remove its content.** Nothing here rotates
anything on its own. For each gateway and foundation, after its deployment from this release:

1. Check that the running task definition has only references: `aws ecs describe-task-definition` shows passwords, keys and
   `DATABASE_URL` under `secrets`, none under `environment`.
2. Replace every generated secret: database password, cache password, for Langfuse also the ClickHouse password, `SALT`,
   `NEXTAUTH_SECRET`, project keys. An administrator does it with the deployment's own state and lease
   (`terraform apply -replace=<random_password address>`). Expect an interruption while the tasks change over.
3. Langfuse's `ENCRYPTION_KEY` protects data already stored. Replacing it makes that data unreadable: plan it separately.
4. Replace the LiteLLM master key and the keys issued with it if a shared template ran before.
5. Check that the old password no longer opens the database, and record who did it and when.

### Caches that had no password

A new gateway or foundation gets a cache that requires TLS and a password. For an existing one, ElastiCache changes the
live group, and **AWS adds a password in two steps**: `ROTATE` adds it while clients without one still work, then `SET`
makes it required. The templates ask for `SET`. So before the first deployment from this release choose one:

- **Replace the cache.** LiteLLM's holds only counters and cached answers: they are lost. Langfuse's holds its queue: stop
  ingestion and wait until the worker has emptied it, or events are lost.
- **Change it by hand first**, with the password from the Terraform state, given from a file and never on the command line:
  `aws elasticache modify-replication-group --replication-group-id <id> --auth-token-update-strategy ROTATE
  --apply-immediately --cli-input-json file://<file with AuthToken>`, wait until it is `available`, then the same with `SET`.

A group without TLS must first be brought to `transit_encryption_mode = preferred`. Clients without the password lose
the connection at `SET` until the new tasks run. Afterwards `aws elasticache describe-replication-groups` must show
`AuthTokenEnabled: true` and `TransitEncryptionMode: required`. How AWS treats an existing group was read in its
documentation, not tried.

### Going back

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
- For each build, 119 ways to read or change a protected asset, 38 ways to gain rights, 21 to 89 ways to reach the other
  builds' things and 69 to 132 ways into a network are refused, also with `AdministratorAccess` attached to the build role,
  and also for a role that a build creates.
- The state machine definitions are checked by a local validator and followed state by state.
- Terraform validates every supported template with the added file, and its resource graph is compared with it.
- Plans of the Langfuse and LiteLLM modules with mock providers (`test_template_isolation.py`). Every generated secret is
  followed through the whole plan: it may be only in the resources that need it, never in a task definition. The caches
  require TLS and the password that the tasks are given. Databases and caches admit the tasks' security group only.
- Plans of the supported templates (`test_template_networks.py`): the network requests they would make, for sales-recommend,
  market-surveillance, the gateway, and the foundation in its own and in the control plane's network, are allowed with
  the condition keys that request sends. This list comes from the templates, not from a person.
- The migration tool runs against a local model of S3 and DynamoDB, with the real templates and forged states.

**None of the positive checks proves that a template can be deployed.** A plan with mock providers has no AWS behind it, and
the simulator is not IAM. What this does not show: the simulator covers identity policies, boundaries, resource policies and
conditions. It does not cover service control policies, session policies, or what AWS services really send as
condition keys. In particular these need a check on a real account before anybody relies on them:

| Check with the build role | Expected |
| --- | --- |
| Write the buildspec object, an approval row, a deployment row, `states:StartExecution` | denied |
| Create a role without the boundary, or outside the path; remove a boundary | denied |
| Read or write another build's state key and lock row (`dynamodb:LeadingKeys`) | denied |
| Use a control key (`kms:ResourceAliases`), run a task in the control cluster (`ecs:cluster`) | denied |
| Change a control security group (`aws:ResourceTag/Name`) | denied |
| As the shared build: restore an automated snapshot of the foundation's cluster, open one of its security groups, start an instance in its subnet (`aws:ResourceTag/Module`, `ec2:Vpc`), read its logs | denied |
| As the shared build, in a listed subnet, and again in one of the control plane's: an ECS service (`ecs:subnet`), a load balancer (`elasticloadbalancing:Subnet`, also with subnet mappings), an Auto Scaling group (`autoscaling:VPCZoneIdentifiers`), a function (`lambda:VpcIds`), an AgentCore runtime and code interpreter (`bedrock-agentcore:subnets`) | denied |
| The same with an own subnet and a listed security group: a load balancer (`elasticloadbalancing:SecurityGroup`), an AgentCore runtime (`bedrock-agentcore:securityGroups`) | denied |
| The same calls without naming a subnet; `ecs:RunTask`, `ecs:CreateTaskSet` | denied |
| As a role made by the shared build: `ec2:CreateNetworkInterface` in a listed subnet | denied |
| From a shared deployment's own network: open a connection to the gateway's cache and database | no connection |
| As the shared build: read or write `deployments/<listed id>/`, and its lock rows | denied |
| Deploy market-surveillance and a Foundry template with vended log delivery | works |
| Deploy, redeploy and destroy each supported template once | works |

## 8. Known limits

- Deployments of the shared build are not isolated from each other. A template run by it can change
  another shared deployment, and its state. Separate accounts are the real answer.
- Other privileged workloads in the same account are not known to these policies unless named (section 6).
- A shared template can read the key of the FSI apps (`AVA_FSI_APP_SIGNING_SECRET`) and sign itself into every
  app that accepts it. It does not open the consoles of Langfuse or LiteLLM (section 9).
- Control resources that have neither the prefix nor an entry in `control` are open.
- **The networks are closed by lists that people keep.** A subnet or security group that is missing there is open to the
  build; the backend checks only that the deployment is named. The rule depends on AWS sending the condition keys as
  documented, which only the live checks of section 7 can show. A separate account would not depend on either.
- **RDS and ElastiCache have no condition key for a subnet group or its security groups.** The shared build could put a
  database or cache of its own into a listed subnet, and give a database a listed security group. Do not count on that
  being harmless: RDS can run scheduled SQL inside an instance, and AWS documents moving an instance to another VPC; the
  policies allow these calls, and the move was not tried. Such a database could open connections from a security group
  that is trusted by the gateway's or foundation's stores. **Their passwords are then the only barrier**, so rotate them
  (section 6) and keep their rules to the tasks' groups.
- `cloudfront:CreateVpcOrigin` is allowed. It is another way into a private network and IAM has no condition for the
  network there. No supported template uses it.
- Listing a gateway that shares a VPC with a foundation, or with the control plane's subnets the foundation uses, also
  closes those to the foundation's own build. Redeploy the foundation first and remove the old gateway
  (secure-teardown-runbook.md, section 3).
- For an AgentCore gateway target with a private endpoint, IAM has no condition for the network either.
- The foundation's build may put its services into the control plane's subnets. For ECS, IAM knows the subnet of a service but not its
  security groups, so that build could give its service a control group. It may also tie a private DNS zone to that network.
  It runs only the reviewed template. A foundation with a VPC of its own avoids both.
- The value with which CloudFront identifies itself to the load balancer (`x-origin-verify`) is in the listener rule and in
  the distribution, and listener rules can be read by every build. The load balancer admits only CloudFront, but a shared
  template can make a distribution of its own, send the value and so go around the gate of section 9. The console and the API
  behind it still ask for a login or a key.
- **Task definitions can be read by every build** (`ecs:DescribeTaskDefinition` has no resource). No secret value may be in
  one. The platform's own templates now use references, for the gateway's database URL too. An older deployment has them there
  until it is redeployed, and its old revisions keep the values: section 6, "Rotating what was readable".
- The gateway and foundation builds may deregister any task definition: their templates retire their own, and IAM cannot
  tell whose one is. Both run reviewed templates only. The shared and frontier builds may not. For that reason
  sales-recommend keeps its old revisions (`skip_destroy`). A deployment of it from before this change stops
  once, at `DeregisterTaskDefinition`: an administrator deregisters that revision by hand, then it is run again.
- The shared build may call `logs:PutResourcePolicy`: AWS adds a policy for the caller when a Foundry or
  market-surveillance template sets up log delivery. It could let an AWS service write to log groups. It cannot remove a policy.
- Networks of a gateway or foundation from before this change have no `Module` tag. Listed ids close their VPC, subnets,
  groups, routes and network ACLs without it. Other things of theirs that have neither a known name nor the tag stay open until
  their next deployment, so redeploy them before shared templates run.
- The ID-only ARNs of distributions, guardrails and other people's user pools: protected once listed, or not at all for
  user pools that belong to nobody named here.
- A build can create load on `*`-only calls and put its own instances into an untagged shared subnet.
- A new gateway or foundation refuses its first build if somebody planted a state at the old location under its new id.
  Remove the object by hand. Once it has state of its own, nothing at the old location matters.
- The secrets in a Terraform state of the old location were readable by every shared template until it was closed.
- Moving the file system behind its own role restarts ClickHouse once, at the foundation's next deployment.
- Frontier Agents can no longer read the logs and functions of the gateway and foundation.
- `STATE_EXPECTED` is not enforced for templates with their own `deploy.sh` or several stages. Their state
  keys did not change.
- Whoever may call `codebuild:StartBuild` on these projects can override their environment. Only the state
  machine and administrators can; no build can.
- Frontier Agents get a reviewed list of read permissions instead of AWS's managed policies. They may see less
  than AWS documents.

## 9. Edge sign-in: one key per gate

The backend signs short-lived tokens for the edge functions in front of three kinds of pages. A template needs the key
of the gate it deploys, so whoever controls the template can sign for that gate. Therefore each has its own:

| Audience | Gate | Backend setting | Build that gets it, as |
| --- | --- | --- | --- |
| `fsi-app` | every FSI app | `FSI_APP_SIGNING_SECRET` | shared, `AVA_FSI_APP_SIGNING_SECRET` |
| `langfuse-admin` | Langfuse console, and the backend's calls to it | `LANGFUSE_EDGE_SIGNING_SECRET` | foundation, `AVA_EDGE_SIGNING_SECRET` |
| `litellm-admin` | LiteLLM console | `LITELLM_EDGE_SIGNING_SECRET` | gateway, `AVA_EDGE_SIGNING_SECRET` |

The keys are in Secrets Manager as `ck-edge-signing/<prefix>/<audience>`. The CloudFormation-based stack keeps its
older name for the first one. CodeBuild and ECS get references, never values.

What fails closed: Terraform refuses two builds with the same key. The backend answers 503 for a console whose key is
missing or equal to another. The gateway and foundation builds refuse to deploy without a key, because their
templates would leave the gate out; destroy still works.

**What changes at the rollout.** The key of the FSI apps stays the same, so the apps are not affected. Until now the
gateway build got no key at all, so an existing LiteLLM console has **no gate** in front of its own login. An existing
Langfuse gate still has the apps' key: it refuses the backend's new tokens and calls, and still accepts a token any
shared template signs. Both end with the next deployment of that gateway or foundation. Do it in the same
maintenance window, and check that each console opens from the platform and refuses a direct visit.

**How to see which console is ready.** For an administrator, the LLM Gateway and Observability pages list the console of
every deployment, also of a gateway that is not in the integration registry. The backend sends each gate a one-minute
token and reads only its first answer (`GET /api/v1/fsi/vendor-consoles`). A button works only when the gate accepts the
token. An old gate would send the person back to the platform's home page, so its button is off and the row says to
redeploy. This is about the login page only: the person signs in there with their own vendor account, and nothing here
shows that the gateway can serve requests, that tracing works, or that a use case has its own Langfuse project.

To rotate a key: replace it, release the backend, redeploy what uses it.
