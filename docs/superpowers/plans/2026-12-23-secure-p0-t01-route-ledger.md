# Secure P0/T01 route → panel → source ledger

Scope: routes in `platform/control_plane/frontend/src/App.tsx` that mount `Guardrails` or `Policy`. Other `/secure/*` routes belong to other lanes (`/secure/llm-gateway*`, `/secure/identity`, `/secure/approval-policies`, `/observability/langfuse`) and are not changed here.

State column: **real** = existing backend read/write, unchanged. **not_configured** = no source; panel renders `SourceState` with no KPI and no action. **static** = authoring template or local tool, labeled, no measured outcome.

## /secure/guardrails*

| Route | Tab | Panel | Source / state | Remaining dependency |
|---|---|---|---|---|
| `/secure/guardrails` | My Guardrails | `GuardrailTemplateList` | real: `guardrailsApi` list/CRUD + store-status | none for T01 |
| `/secure/guardrails/create` | Create | `GuardrailBuilder` (+ `DataFlowVisualizer`) | real create via `guardrailsApi`; flow diagram is now a static "configured stages (illustration)" with the timer and green "Output" check removed | none |
| `/secure/guardrails/observability` | Metrics | `GuardrailMetricsDashboard` | not_configured | T10 (a per-guardrail CloudWatch endpoint `GET /guardrails/{id}/metrics` already exists in the backend but is not mounted; T10 decides the source) |
| | Event Feed | `GuardrailRealtimeFeed` | not_configured | T10 |
| | Alerting | `GuardrailAlerting` | not_configured | T13 |
| | Coverage | `GuardrailCoverageDashboard` | real: `GET /govern/fleet/summary`; already shows unmeasured as unmeasured | none |
| | Validation | `GuardrailTestSuite` | not_configured | T09 |
| | Reports | `GuardrailComplianceReports` | not_configured | T14 |
| | Audit Trail | `GuardrailAuditTrail` | not_configured | T10 |
| `/secure/guardrails/fsi-library` | Template Library | `FSIGuardrailTemplates` | static, labeled "not measured, tested or certified" | none |
| `/secure/guardrails/playground` | Playground | `GuardrailPlayground` | not_configured (browser keyword matcher and random latency removed) | T07 |
| `/secure/guardrails/tools` | Version History | `GuardrailVersionHistory` | T08: real. `GET /guardrails/{id}/versions` (ListGuardrails by id) + `/versions/{v}` (GetGuardrail); no authors (AWS records none); unavailable is not empty | none |
| | Compare | `GuardrailComparison` | T08: real. `GET /guardrails/{id}/compare`, two GetGuardrail snapshots, semantic diff | none |
| | Import/Export | `GuardrailImportExport` | T08: real. Export = GetGuardrail of the selected id/version (OPERATOR); import = dry-run validate, then approval-gated apply (202 is pending, never success); creates/overwrites a DRAFT | none |
| | Reasoning Panel | `AutomatedReasoningPanel` | T08: capability probe (ListAutomatedReasoningPolicies; SDK without the test operations is a blocked capability), gated create + INGEST_CONTENT build + test workflow start (`guardrail:invoke`, test traffic), build status and per-test-case results read back from AWS (nothing infers completion). No policy rule table | live canary |
| | Regex Builder | `RegexPatternBuilder` | static local tool, regex runs in the browser on user text; built-in sample text labeled | none |
| | Topics Builder | `DeniedTopicsBuilder` | drafting is local; T08: tests run through Bedrock ApplyGuardrail on a saved version (OPERATOR, strict audit, is_test) or a temporary guardrail whose creation is gated (`guardrail:invoke`, cases and draft write-only, ledgered, deleted and read back); rates only for a labeled dataset with DECLARED provenance (not verified by CK) | durable jobs/datasets (T09) |
| | Grounding Tuner | `GroundingThresholdTuner` | sliders are settings; T08: cases (source/query/response) run through ApplyGuardrail with grounding qualifiers; precision/recall only for a fully labeled dataset with provenance, never from a model judge; no recommendation | durable evaluation jobs (T09) |
| `/secure/guardrails/assignments` | n/a | redirect to observability | n/a | n/a |

## /secure/policy*

`/secure/policy`, `/create`, `/engines`, `/templates` all mount `Policy initialTab="engines"`.

| Route | Tab | Panel | Source / state | Remaining dependency |
|---|---|---|---|---|
| `/secure/policy*` (engines) | Policy Engines | `PolicyEngineList`, `PolicyListForEngine`, `PolicyCreateFlow`, `CreateEngineModal` | real: `policiesApi` | none |
| `/secure/policy/observability` | Observability | `PolicyObservability` | not_configured (fixture totals, random series, sample feed and alerts removed) | T11, T13 |
| `/secure/policy/playground` | Playground | `PolicyPlayground` | not_configured (simulated Cedar evaluator and random suite failures removed) | T11 |
| `/secure/policy/tools` | Version History / Compare / Import-Export | `PolicyTools` | not_configured, one per sub-tab (invented authors, hard-coded Cedar, "coming soon" alerts removed) | T11 |
| `/secure/policy/audit` | Audit Trail | `PolicyAuditLog` | real: `policiesApi` observability events | none |

## Removed from the tree (unreachable, fixture-only)

- `components/guardrails/GuardrailAssignmentView.tsx` (invented guardrails, resources and assignments; imported nowhere)
- `components/policies/PolicySelector.tsx` (hard-coded "demo" policies; imported nowhere)

## Not changed on purpose

`GuardrailLivePreview`, `GuardrailUseCaseMapping`, `GuardrailObservability`, `PolicyBuilder`, `PolicyTemplateList` are not imported by any route (static or API-backed). `GuardrailSelector` is used by `AppDeployCreate` (outside this lane).

## Temporary P0 assertions

The closure guard in `src/tests/secure-production-sources.test.ts` forbids identifiers such as `groundingScore`, `relevanceScore`, `isHallucination`, `falsePositives`, `truePositives`, `falseNegatives`, `precision` and `f1` in mounted Secure files. This is a P0-only stopgap that keeps invented assessment output out while no source exists. It must not block real metrics permanently. When F/H implement actual evaluation, they replace it with behavioral checks that such figures render only from a `SourceResult` with provenance (`isMeasured`, source, window) and real ground truth, and that unavailable/not_configured states show none.
