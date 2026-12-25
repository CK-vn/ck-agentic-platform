# LLM gateway: routing and virtual keys of Foundry deployments

## Routing

A Foundry deploy uses the LLM gateway, or calls Bedrock directly only when there is no gateway.

| Gateway records (`llm-gateway` deployments) | Foundry deploy |
|---|---|
| none, or all `destroyed` | direct Bedrock, stated in the request as `model_access: direct-bedrock` |
| exactly one, `deployed`, with endpoint and master key reference | that gateway, `model_access: llm-gateway` |
| pending, failed, destroying or any other state | refused: `llm_gateway_not_ready` (HTTP 503, `retryable`) |
| deployed without its outputs | refused, same error |
| more than one that is not `destroyed` | refused, same error |

The check runs at the request, before the claim and again after it. Before the claim, a gateway that
is not ready does not use up the approval: run it again when the same gateway is ready. After the
claim it does, and a new request is needed. A gateway that appears, changes or disappears after the
request always needs a new approval.

A request cannot set `LLM_GATEWAY_BASE_URL` or `LLM_GATEWAY_API_KEY_SECRET_ARN`.

A gateway stuck in a state that can be neither redeployed nor destroyed blocks Foundry deploys until
an operator repairs its record. That is intended: the platform cannot tell whether it is running.

A gateway without a deployment record (one wired only through environment variables) is not seen by
this check.

## One key, one deployment

Each deployment gets its own key. The secret is named
`llm-gateway-foundry-<use case>-<framework>-<hash>`. The hash covers the use case, framework, full
deployment id and gateway deployment id. These tags must all match before the platform reuses,
revokes or deletes a key:

`managed_by`, `purpose` (`foundry-virtual-key`), `use_case`, `framework`, `deployment_id`,
`gateway_deployment_id`, `gateway_endpoint`

The key is sent only to the gateway that issued it. The secret is deleted only after that gateway
confirms the key is gone, or when that gateway is `destroyed`.

## When a key is revoked

Never by reading a deployment: no `GET` changes anything. A key is revoked in three cases only.

| Case | Who revokes |
|---|---|
| The teardown build succeeded: the record is `destroyed` and has `destroy_confirmed_at`, which only the deployment state machine writes | the scheduled cleanup |
| The deploy failed before its pipeline started (packaging failed, or Step Functions refused the start) | the backend at once; the cleanup if that fails |
| The deploy left it open whether the pipeline started (a timeout, a crash), and Step Functions says, one hour to 30 days later, that the execution does not exist | the scheduled cleanup |

Everything else keeps the key: a deploy whose pipeline ran and failed, a failed or unfinished
teardown, and a record that is `destroyed` without `destroy_confirmed_at` (earlier releases could
write that while resources kept running).

### The key's row

Each key has a row in the deployments table next to the deployment record: same `pk`
(`DEPLOY#<id>`), `sk = GWKEY`. It is written before the key is minted, so an interrupted deploy
cannot leave a key that nothing knows about. It holds names, times and result codes, never a key.

| `key_state` | Meaning |
|---|---|
| `held` | a key may exist; not yet certain that a pipeline runs with it |
| `in_use` | the deployment's pipeline started |
| `due` | to be revoked; `key_next_attempt_at` says when the next attempt is |
| `closed` | finished; see `key_outcome` |

`key_events` lists every step. Two workers never act on one key together: an attempt first claims
the row for ten minutes, and a claim whose worker died becomes free again. Each step is safe to repeat.

| `key_outcome` | Meaning |
|---|---|
| `revoked` | the gateway confirmed it, or the gateway itself is destroyed; the secret is deleted |
| `absent` | there was no key |
| `kept` | the key is shared or not provably this deployment's. Final. An operator decides |
| `unresolved` | 12 attempts over about two days failed. An operator settles it |

The deployment's history gets one line when attempts start to fail and one when the cleanup ends. The
governance audit log gets one event at the end (`secure.gateway_key.cleanup.succeeded` or
`.failed`). If that log cannot be written, it is retried for seven days; the row keeps the full
record either way.

### The scheduled cleanup

`infrastructure/modules/ecs/key_cleanup.tf`, or the service stack of `infrastructure/aws-backend` in
the CloudFormation installation, runs this every 15 minutes as its own Fargate task, with the
backend's image:

```bash
python -m cli.gateway_key_cleanup                          # one sweep
python -m cli.gateway_key_cleanup --retry <deployment id>  # new attempts for an `unresolved` key
```

It prints one JSON line with counts, for example
`{"attention": 0, "event": "gateway_key_cleanup", "keys": {"in_use": 4, "revoked": 1}, "ok": true}`, and
exits 0, or 1 when the table could not be read, a row failed, or `--retry` found no `unresolved` key.
`--retry` first writes the ending it replaces to the governance audit log, if no sweep has: a new
set of attempts forgets that it was missing. When the log cannot be written it changes nothing and
prints `"error": "audit_unavailable"`; run it again. `--retry` also runs a sweep. Run it as that same task with the command overridden, so that it uses the
same role. It needs `DEPLOYMENTS_TABLE_NAME`, `AWS_REGION` and `GOVERN_AUDIT_TABLE_NAME`, and
`ENVIRONMENT` set as for the backend. It opens no port, and no HTTP route starts it.

Its role, `<name prefix>-key-cleanup-role` (in the CloudFormation installation a generated name that
starts with the stack's), may:

- read the deployments table (`Scan`, `GetItem`). IAM cannot limit a scan to some rows, so it can read
  every deployment record, including parameters. Those hold secret references, not values;
- `UpdateItem` on rows whose key starts with `DEPLOY#`, and only the `key_*` attributes and
  `status_history`. It has no `PutItem` or `DeleteItem` there, and cannot change a deployment's status;
- describe secrets named `llm-gateway-foundry-*`, and read and delete those tagged
  `managed_by = ava-llm-gateway-provisioning`;
- read gateway master keys, which is the only way to revoke a key;
- `DescribeExecution` on the deployment state machine, and add to the governance audit table.

The CloudFormation role has the same statements; a test holds the two together. Both reach secrets in
the installation's own region only.

In the CloudFormation installation the backend is granted the keys by a separate policy of the same
stack, which exists only after the cleanup does: `CreateSecret` and `TagResource` on
`llm-gateway-foundry-*` with exactly the seven tags above, `GetSecretValue` and `DeleteSecret` where
the secret carries this platform's `managed_by` and `purpose`, and `DescribeSecret` (metadata) on the
name alone, so that a missing secret answers "not found". A Foundry deploy to another region cannot
issue a key there and is refused. A gateway made before master keys were references, under a
`project_name` other than `ck-gw`, keeps its master key where the backend cannot read it: list that
secret's ARN in the stack parameter `SecureGatewaySecretArns`, or redeploy the gateway.

The `key_*` list in `key_cleanup.tf` must equal `ATTRIBUTES` in `services/gateway_key_ledger.py`, and none
of those names may become a field of a deployment record. A test checks both.

Two alarms, without an action until an operator adds one:

- `<name prefix>-key-cleanup-stopped`: no sweep finished without errors for an hour. It covers a
  disabled schedule, a task that does not start, a crash and a denied call.
- `<name prefix>-key-cleanup-attention`: a key ended `kept` in a sweep, is `unresolved`, or has been
  `held` for more than 30 days without evidence. `unresolved` keeps it on until `--retry` settles it.

Never remove the cleanup while a key may still be valid, not in a rollback either: stop new keys first.
The order is in secure-teardown-runbook.md, section 8, "Rolling back".

### When an operator is needed

- `unresolved`: fix the cause named in `key_code` (often a gateway that is not ready), then `--retry`.
  If the key was removed by hand, `--retry` records it as `absent` or `revoked`.
- `kept`: see "Keys from earlier releases".
- `held` for more than 30 days: Step Functions no longer proves anything. Check whether the deployment
  exists. If not, revoke the key in the gateway's admin UI and delete the secret.
- A record the platform will not destroy (secure-teardown-runbook.md) never gets `destroy_confirmed_at`:
  revoke its key by hand after the manual teardown. The same goes for a deployment record that was
  deleted by hand.

## Keys from earlier releases

Earlier names used only the first 8 characters of an id that starts with the use case, so all
deployments of a use case and framework shared one key. The platform cannot tell who still uses such
a key. It therefore never reuses, overwrites, revokes or deletes one.

- Running deployments keep working on the shared key.
- A new deployment gets its own key.
- After a confirmed destroy of an old deployment, the cleanup adds a key row for it, finds that the key
  is not provably its own, leaves it, and writes one note in its history (`kept`).
- Records that an earlier release marked `destroyed` have no `destroy_confirmed_at`. The cleanup
  ignores them; their keys are part of the steps below.

To retire a shared key, an operator:

1. Lists secrets named `llm-gateway-foundry-*` that have no `purpose` tag.
2. Finds every deployment that is not `destroyed` and has that secret in
   `LLM_GATEWAY_API_KEY_SECRET_ARN`.
3. Moves each of those deployments off the key. A second deployment of the same use case and
   framework writes the same Terraform state, so it is refused while the first is live
   (`state_in_use`), and destroying "the old one" would remove the new resources. Either:
   - destroy the deployment through the platform, then deploy it again (new key). Its data goes
     with it: copy out what must be kept first, and expect an outage; or
   - deploy the replacement under a different use case or framework, move the callers, then
     destroy the old deployment, which has a state of its own.

   When several live records already share one state, the platform destroys none of them; see
   secure-teardown-runbook.md, section 4.
4. When none is left, revokes the key in the gateway's admin UI and deletes the secret.

No migration script is shipped and none has been run.
