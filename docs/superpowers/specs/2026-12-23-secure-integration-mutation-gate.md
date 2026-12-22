# Secure integration registry: gated mutation contract

**Status:** implemented on `feat/secure-registry-approval-gate`: the registry primitives (section 5), the approval gate wiring and strict durable audit (sections 1 and 7).
**Lane:** D (PR 5). Written so lane C's `secure.commands` can wrap the three registry writers without a stale-snapshot overwrite.

## 1. Where the routes stand

**Mutations are approval-gated and implemented** (`feat/secure-registry-approval-gate`, based on `integration/secure-p0p2` b6129fd). `POST /discover` with `apply=true`, `/{id}/verify` and `/{id}/reconcile` never write on the request path. Each one:

1. computes the read-only target (plan digest, or the binding the requester named by `expected_version`; a stale `expected_version` is 409 `requires_new_approval` before any intent exists, except that a retry of a finished request replays its stored result);
2. `commands.prepare_command(actor, "integration:<verb>", target, revision, key, payload=ids+digest+version)`; policy deny is 403, unreadable or raising policy and an unconfigured approval store are 503, all with no intent and no write. No matching policy is fail-closed `require_approval` (ADMIN);
3. strict durable audit `requested`; if it cannot be made durable the intent is cancelled and the route answers 503 `audit_unavailable`;
4. pending: 202. Auto-approved: `commands.dispatch` immediately. After quorum the approval routes dispatch the same executors.

Executors (`secure.registry_gate`, registered for `integration:discover|verify|reconcile`) write strict `started` before the first registry write (audit unavailable is a definite 503 failure with no write; the lease is spent, so a new approval is needed), call `apply_discovery(expected_digest)` / `verify` / `reconcile(expected_version)`, then record `succeeded|stale|failed|unknown`.

| Executor outcome | Command state | HTTP on the request path |
|---|---|---|
| `requires_new_approval` before any write (preflight stale) | `failed` (definite, zero writes) | 409 |
| definite store refusal of the first write, plan-phase error, audit unavailable before write | `failed` (definite, zero writes) | 503 / 404 / 422 |
| partial batch, conflict after earlier writes, unsettled timeout (`PartialApply`, `StaleTarget(written)`, `WriteOutcomeUnknown`) | `unknown`, reconcile only | 502 `command_outcome_unknown` |
| all entries written | `succeeded` (`audit=incomplete` if the final event was not durable) | 200 |

Drift detected by `dispatch`'s revision recomputation (before the claim) is 409 `revision_mismatch` with the intent unclaimed and zero writes.

Read paths are already safe and stay that way:

- `GET /secure/integrations` and `GET /{id}` use Query/GetItem only (pinned by `test_dynamo_store_reads_only_with_query_and_surfaces_missing_table_as_store_error`).
- `POST /discover` with `apply=false` is a read-only dry run and works today. It may read the deployments table, tag inventory, ELB/CloudFront and Secrets Manager `DescribeSecret`; it writes nothing.

## 2. Protected actions

| Action id | Target | Effect on the registry |
|---|---|---|
| `secure.integration.discover.apply` | `integration:*` (set of candidates) | create or update bindings found by discovery |
| `secure.integration.verify` | `integration:<id>` | probe both vendors, persist `capabilities`, `verified_at`, `binding_version + 1` |
| `secure.integration.reconcile` | `integration:<id>` | persist `desired_revision`/`observed_revision`, `binding_version + 1` |

None of them touches the gateway runtime, keys, guardrails or secrets. They change registry metadata only.

## 3. Revision inputs the approval must pin

The approval is for a specific target state, not for "whatever the registry holds when the executor runs".

### verify and reconcile

- `target_revision = expected_binding_version`: the `binding_version` of the stored binding when the intent was prepared.
- Executor loads the binding. If `binding_version != expected_binding_version`, it writes nothing and returns 409 `requires_new_approval`.
- The write is also guarded in the store: `DynamoIntegrationStore.put` uses `ConditionExpression: binding_version = :prev` (`prev = new_version - 1`), so a concurrent writer between load and put yields `store_conflict` rather than an overwrite. This guard exists today.
- Approval authorizes "probe and persist at version N". It does not pre-approve probe results, which are observed at execution time.

### discover apply

Discovery output depends on live inventory, so the approval pins a **plan digest**:

```
plan_entries = sorted by integration_id of, for each candidate with action in {create, update}:
    [integration_id, action, existing_binding_version (0 for create), sha256(canonical_json(identity_fields))]
plan_digest = sha256(canonical_json(plan_entries))
```

`identity_fields` are the eight fields discovery owns: `gateway_endpoint`, `cluster_arn`, `service_arn`, `config_parameter_arn`, `master_secret_arn`, `langfuse_endpoint`, `langfuse_project_id`, `langfuse_secret_arn`. Canonical JSON is sorted keys, no whitespace. `unchanged` and `unresolved` candidates write nothing and are excluded from the digest.

- The approval payload carries `plan_digest`, the ordered `integration_id` list and the sanitized candidate summary (status/action/reason/warnings). It carries **no ARNs, endpoints or account ids**; the digest binds them.
- Executor re-runs discovery (read-only), recomputes the digest and compares it with the approved one. Any difference writes nothing and returns 409 `requires_new_approval`.
- Each write uses the same conditional `put` (`attribute_not_exists(pk)` for create, `binding_version = :prev` for update). A binding changed after the plan was computed fails with `store_conflict` for that entry only; entries already written are reported, not rolled back (writes are independent bindings).

## 4. Idempotency

- `idempotency_key = sha256(action | target | target_revision)`, where `target_revision` is `expected_binding_version` or `plan_digest`. The same key reaches C's single-use `ExecutionLease`.
- discover apply is idempotent by construction: a repeat finds `unchanged` and writes nothing. A repeat after a partial failure completes only the missing entries, but only if the recomputed digest still matches. If it no longer does, a new approval is required.
- verify and reconcile are not idempotent (`binding_version` advances). A retry after success sees version `N + 1` and must not run blindly. Resolution on retry: if the lease is marked executed, return its stored result; if the lease is still `claimed` and the stored binding is at `N + 1` with `verified_at` (or the revisions) at or after the claim time, mark it applied by reconciliation; otherwise 409.
- Failure after the external probe but before the write: nothing was persisted, the lease stays reclaimable by C's rules, and the probe is read-only so re-running it is safe.

## 5. Registry primitives (implemented, not yet reachable from any route)

```python
IntegrationRegistry.discover() -> DiscoveryReport                  # read-only preview, no apply switch
IntegrationRegistry.plan_discovery() -> DiscoveryPlan              # read-only; entries + plan_digest + candidates
IntegrationRegistry.apply_discovery(*, expected_digest) -> DiscoveryReport
IntegrationRegistry.verify(integration_id, *, expected_version) -> IntegrationBinding
IntegrationRegistry.reconcile(integration_id, *, expected_version) -> IntegrationBinding
StaleTarget(RegistryError)   # code "requires_new_approval" (map to HTTP 409); .written lists entries already persisted
PlanEntry(integration_id, action, expected_version, identity_sha256)
```

- `apply_discovery` re-plans from live inventory and store state, compares `plan_digest`, and raises `StaleTarget` before any write on mismatch or on a malformed digest. Each write is a conditional put; a conflict inside the batch stops it and raises `StaleTarget(written=[...])`. After a successful apply the re-planned digest no longer matches, so an approval cannot be replayed.
- `verify`/`reconcile` load the binding, refuse with `StaleTarget` if `binding_version != expected_version` (nothing probed, nothing written), and write exactly `expected_version + 1` through a conditional put; a concurrent writer yields `StaleTarget`, never an overwrite. `expected_version` is a required keyword.
- `reconcile` that finds nothing to change writes nothing and keeps the version.
- `discover(apply=True)` no longer exists.

### Failure outcomes: preflight stale vs mid-batch partial

| Situation | Exception | Writes | Executor must record |
|---|---|---|---|
| Digest or `expected_version` no longer matches (preflight) | `StaleTarget` (`written == []`) | none | 409 `requires_new_approval`; lease not succeeded |
| Conflict on a conditional put after writes began | `StaleTarget(written, not_attempted)` | `written` only | partial, 409; do not replay |
| Definite store failure (throttled, access denied, missing table, unreachable) on entry N | `PartialApply(written, failed=[N, code, ambiguous=False], not_attempted)` | `written` only | failed/partial with the lists; batch stopped, later entries untried |
| Timeout or unclassified error on entry N, read-back shows exactly the intended binding (version and identity) | none: entry counts as written, listed in `DiscoveryReport.confirmed_after_error` | all | succeeded |
| Timeout on entry N, read-back shows another writer holds this version or a newer one | `StaleTarget(written, not_attempted)` | `written` only | partial, 409: our conditional put can no longer succeed |
| Timeout on entry N, read-back shows the old row, no row, an unparseable row, or fails | `PartialApply` with `ambiguous=True` (single write: `WriteOutcomeUnknown`) | unknown for N | ambiguous: reconcile N from the store; never failed, never succeeded, no retry |

An absent or old row after a timed-out write is never evidence that the write failed: the request may still complete after the read, even a strongly consistent one. Only an exact match (written) or a row at the same or a newer version that is not ours (superseded, because the put requires `binding_version == ours - 1`) is definite. A late commit is safe against replay: the conditional put cannot apply twice, and a re-plan after it lands sees the entry as unchanged, so the approved digest no longer matches.

`apply_discovery` returns only when every planned entry was written; it never reports `applied=True` with a failed entry. Failure details carry reason codes and integration ids only (`PartialApply.detail()`). There is no retry inside the registry. After any partial outcome the re-planned digest no longer matches the approved one (written entries become unchanged), so replaying the same approval is a zero-write `StaleTarget`; a new approval must be requested for the remainder. `verify`/`reconcile` single writes follow the same read-back rule.

Route shape after wiring C: the three POSTs replace the 503 with `prepare_command` and return 202 with the pending intent (or 403/503 per C). `register_executor(action, execute, current_revision)` binds the actions above; `current_revision(target)` returns `binding_version` or a freshly computed `plan_digest`; `execute` calls the methods above. Dry run (`apply=false`) bypasses the gate and calls `plan_discovery()` only.

## 6. Required no-write behaviour

For every protected action, a pending, denied, expired, unreadable-policy or unavailable-gate outcome must leave the store untouched: no `put_item`, no `ConditionExpression` attempt, no change to `binding_version`. Tests to add with the wiring (spy store as in `test_secure_registry.py`):

- pending/deny/expired/policy-unreadable (503) per action: `store.puts == []`.
- stale `expected_version` and stale `plan_digest`: 409, `store.puts == []`.
- concurrent change between recompute and put: `store_conflict`, existing binding intact.
- audit unavailable: 503, `store.puts == []`.
- GET and `apply=false`: spy shows only `query`/`get_item`/read APIs.

## 7. CK audit hook

Use the existing `GovernAuditService.append(AuditEventCreate, created_by=...)`. Two properties matter:

1. `append` never raises: on a storage failure it buffers in memory and returns. A protected command must not proceed on a buffered audit event. Call `append`, then require `not service.was_buffered(event.id)`; otherwise stop with 503 `audit_unavailable` before the write. (A strict-append helper in the audit service would be cleaner; that file is not in lane D.)
2. `created_by` and the event actor come from the verified JWT (`authenticated_principal`), never a header or body field.

Events, in order, for one command:

| When | `event_type` | Fields (no ARNs, endpoints, account ids, secret material) |
|---|---|---|
| after `prepare_command` | `secure.integration.command.requested` | action, target, `target_revision`, `idempotency_key`, intent id, actor |
| on lease claim, before the first write | `secure.integration.command.started` | intent id, lease id, revalidated revision/digest |
| after the write attempt | `secure.integration.command.succeeded` or `.failed` or `.stale` | intent id, `integration_id`s written, new `binding_version`s, failure code (reason codes only) |

Each event also carries `is_test=false` and `source=ck-integration-registry`. The `requested` event is written before any registry write and may exist while the command is pending; that is the only metadata a pending command produces.

## 7a. Policy vocabulary and audit limits

**Authoring.** `integration` is a resource kind and `discover`, `verify`, `reconcile` are action verbs in `approval_policies.py` (`RESOURCE_KINDS`, `ACTION_VERBS`, published at `GET /reference`, mirrored in the frontend fallback and the policy form with labels and a scope hint). A policy for each registry action can be created, updated, matched and previewed through the API with no direct table edit. Action values are validated the same way everywhere: `action_pattern` on create and update must be a listed verb, `*`, or a glob that matches a listed verb (an explicit empty string is refused); `match` and `preview` take one concrete listed verb and one concrete kind (neither `*`).

**Fail closed, nothing seeded.** The bootstrap seeds no `integration` policy and the authoring API cannot set a mode, so the vocabulary cannot auto-allow anything. An unmatched integration action is `require_approval` (ADMIN, `governed=false`); an unreadable policy store is 503 on preview and `policy_unavailable` on the gate.

**Audit limits.**
- The durable `started` event is written before the first registry write. If the executor then dies, the intent is `unknown` and `started` is the only audit evidence; reconcile from the store, never retry (`commands.reconcile_execution`; `dispatch` refuses with `reconcile_required`).
- A terminal audit event (`succeeded`, `stale`, `failed`, `unknown`) is written after the outcome is known. If it cannot be made durable after a successful write, the side effect stands and the result carries `audit=incomplete`. This is a documented limitation: the approval row's `execution_result` is then the durable record, and the missing terminal event is an audit gap to repair, not a reason to retry or roll back.

## 8. Decisions and remaining work

- Decided: lane D owns the gate wiring and `register_executor` for these actions; nothing from lane C is imported beyond the merged `secure.commands` API.
- Done: `plan_discovery`, `apply_discovery(expected_digest)`, required `expected_version` on verify/reconcile, partial/ambiguous write semantics (PR 5) and the gate wiring, executors, strict durable audit and the no-write matrix (`test_secure_registry_gate.py`).
- Done: `integration` kind and the three verbs are in the approval-policy vocabulary (section 7a).
- Open: the verified-principal helper is `commands.actor_from_request`; B's canonical helper replaces it when it reaches the base.
- Open: the Approval Queue "execute"/"reconcile" UI paths work unchanged for these intents (generic `dispatch` result handling); UI copy for them belongs to lane C.
