# Secure integration registry: gated mutation contract

**Status:** design note for the approval-gated registry mutation work. The registry primitives in section 5 are implemented; the gate is not; the three mutations are blocked (HTTP 503 `approval_gate_not_configured`) until it is. Lane D owns the integration after the reviewed lane C handoff.
**Lane:** D (PR 5). Written so lane C's `secure.commands` can wrap the three registry writers without a stale-snapshot overwrite.

## 1. Where PR 5 stands

**Mutation operations are unavailable.** `POST /secure/integrations/discover` with `apply=true`, `/{id}/verify` and `/{id}/reconcile` answer HTTP 503 with `detail = {"code": "approval_gate_not_configured", "action": "<action id>", "message": ...}`. The refusal happens right after the ADMIN role check and before any dependency is built: the discovery registry (and with it every AWS client) is resolved through a factory dependency that blocked paths never call, verify/reconcile take no registry dependency, and no vendor client is constructed. There is no request flag, header, query parameter or environment variable that opens them; unknown body fields are rejected with 422.

Route tests pin this with tripwires on the dependency builder, `aws_clients.client/resource` and both vendor `capabilities()`, plus a spy store showing zero reads and writes.

ADMIN is authorization, not approval, so the writers stay closed until the gate below is wired. The registry methods (`discover(apply=True)`, `verify`, `reconcile`) still exist and are unit-tested; no route reaches them.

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

## 8. Decisions and next task

- Decided: lane D wires `register_executor` for these actions after the lane C handoff is reviewed. Nothing from C is imported or cherry-picked before then.
- Decided: until then the three routes fail closed with 503 `approval_gate_not_configured` (done in PR 5).
- Open: strict durable audit. Either a strict-append helper in `govern_audit_service.py` (another lane's file) or the gate checks `was_buffered`.
- Done in PR 5: `plan_discovery`, `apply_discovery(expected_digest)`, required `expected_version` on verify/reconcile, with deterministic stale/race/digest tests (`test_secure_registry_gated_primitives.py`). Still to do, after the reviewed C handoff: route wiring, strict durable audit, and gate tests: pending, deny, expired, policy unreadable and audit unavailable each leave zero registry writes, and a stale target or digest returns 409.
