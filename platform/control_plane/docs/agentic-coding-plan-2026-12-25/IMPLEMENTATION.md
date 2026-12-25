# Agentic Coding implementation plan

[Product proposal and 12-minute demo](PLAN.md)

Start with one working path on a macOS laptop. A developer connects the laptop, launches Claude Code with a scoped LiteLLM credential, and sees the gateway decision in Agentic Coding. An operator revokes that credential and verifies that the next request is denied. This exercises enrollment, policy, credential handling, and audit before adding the adapters for Codex and Kiro.

The plan assumes a staging gateway available for test traffic, one pilot tenant, a synthetic repository, and CLI clients. Kiro IDE follows CLI verification as a separate pilot. The six-week estimate in the product plan remains provisional until the compatibility spike. File paths below are relative to `platform/control_plane`.

## Spike · 2–3 days

1. Record the deployed LiteLLM build, the reachable staging endpoint, the effective gateway policy, and the actual pilot client versions. Run Claude Code against the Anthropic-compatible route and Codex against the Responses-compatible route. Save sanitized evidence of authentication, one streamed reply, a tool round trip, a policy denial, and the gateway request ID. Start with one approved model per client.
2. Check the Kiro tenant, profile, supported clients, and permission to read enterprise controls. Prove one approved MCP call and one denial using a synthetic tools server. Record which findings are based on vendor policy, effective client settings, or a real tool decision.
3. Produce a capability matrix that records each measured route, protocol, client version, and enforcement point. A failed or untested control stays unverified. Confirm Kiro inference routing separately if a pilot requires every tool to use the same model gateway.

If a model route fails, capture the request shape and fix compatibility in the existing gateway configuration or adapter before enabling the corresponding client. Kiro MCP verification can proceed independently of the Claude and Codex route checks.

## PR sequence

| PR | Work and code entry points | Acceptance |
|---|---|---|
| 1 · Enrollment and policy records | Add `backend/src/api/routes/govern_coding.py`, wire it through `backend/src/main.py`, and add tenant-scoped storage for devices, policy versions, and assignments in the deployed Terraform environment. Reuse the existing policy vocabulary and evaluator in `backend/src/services/govern_harness_policy_service.py`. Seed a pilot policy and give it explicit ownership. | Enrollment is single-use and expires. Restart and concurrent requests preserve the published version. Device credentials are accepted only for their own device. Device and policy records cannot be read across tenants. |
| 2 · Claude Code end to end | Add a macOS CLI under proposed `scripts/coding-connector/`. Use a managed launch profile, preserve the developer's default configuration, and store device credentials in the OS credential store. Bind the Claude session to the correct gateway integration and reuse the approved gateway key execution path behind `backend/src/secure/gateway.py`. Add the first device and session views at `/govern/dev-tools` through `frontend/src/components/govern/DevToolsGovernance.tsx` and `frontend/src/api/client.ts`. | Enroll and launch from a clean pilot setup. A real streamed reply appears in the session timeline as a gateway event. A request outside policy is denied. After revoke, a fresh request using the same key is denied and the UI records the confirmed outcome. |
| 3 · Codex CLI | Reuse the connector and session services. Add a Codex profile pointed at the proven Responses endpoint and map its events into the same timeline. Keep protocol configuration in the Codex adapter. | Verify streaming, tool result continuation, interruption, and request denial on the pinned CLI and gateway versions. The same credential scoping and audit assertions pass for Codex. |
| 4 · Kiro and MCP | Check `backend/src/api/routes/mcp.py` for the existing registry contract. Reuse registered tools where appropriate, and implement request-time policy and approvals at the MCP execution boundary. Add Kiro enterprise policy readback and a connector adapter for the pilot profile. | A Kiro session shows native inference and a verified MCP control. Denying a synthetic tool prevents handler execution. Approvals are bound to the session, tool and exact arguments. Duplicate or changed requests cannot consume the same approval twice. |
| 5 · Evidence and demo | Expand the session view into a timeline, add source and freshness to controls, and export sanitized evidence linked to a commit, CI result, and draft PR. Keep the demo fixture as a distinct mode. Exercise the 12-minute runbook from a clean pilot state. | The presenter can show one allowed action, one denial, one approved action, and one confirmed revoke with attributable evidence. Run the demo twice on the pinned versions and record actual timing and remaining simulated steps. |

PR 2 depends on PR 1 and the Claude smoke test. PR 3 reuses the launcher and session interfaces from PR 2. PR 4 can start once PR 1 defines session identity and the spike confirms the Kiro profile. PR 5 needs one working path to build the UI and all three paths to qualify the full demo. Target weeks 1–2 for PR 1 and the start of PR 2, weeks 3–4 for PRs 2–4, and weeks 5–6 for PR 5 and rehearsals.

## API and data contract for PRs 1–2

Human-facing routes use the existing login and RBAC. Resolve tenant scope from trusted server-side identity context. The laptop exchanges an enrollment code for a device credential, then uses that credential for device endpoints. Keep model credentials separate from device credentials.

| Proposed operation | Caller | Behavior |
|---|---|---|
| `POST /govern/coding/enrollments` | Authenticated pilot developer | Create a short-lived, one-time code bound to the developer and tenant. Store only its hash and expiry. |
| `POST /govern/coding/enrollments/exchange` | Connector during setup | Atomically mark a valid code consumed and enroll the device. Return a device credential once. Check expiry in the exchange itself. |
| `POST /govern/coding/devices/{id}/heartbeat` | Enrolled device | Update last seen and report harness version and applied policy revision. Classify this data as reported by the device. |
| `POST /govern/coding/policies/{id}/publish` | Policy operator | Publish an immutable revision and condition the write on the previously read revision. Store the actor and effective assignment. |
| `POST /govern/coding/sessions` | Enrolled device | Resolve effective policy, bind the session to the device and harness, and request a scoped gateway key where applicable. |
| `POST /govern/coding/sessions/{id}/revoke` | Authorized operator | Mark revoke pending, retry recoverable executor failures, and confirm against the bound gateway. Return current state for duplicate requests. |
| `GET /govern/coding/sessions/{id}/events` | Authorized session viewer | Return paginated evidence with source, observed time, request ID and policy revision. Resolve joins within the same tenant. |

Persist `Device`, `PolicyRevision`, `PolicyAssignment`, `Session`, and `EvidenceEvent` records. Bind session identity server-side and record the gateway binding and key ID with the session. Treat key IDs as restricted metadata and keep plaintext keys out of request logs, event payloads, and the session store. Preserve the gateway's existing ownership checks and approval execution. For the first slice, issue keys within a preapproved pilot policy and verify that the repository's existing execution path supports it. If the executor needs a new action, run it through the same approval and audit machinery.

A lost response after key issuance must not create a second active key. Reserve an issuance record before the gateway call, reconcile ambiguous outcomes against that binding, and revoke an orphan before issuing a replacement. Check the gateway's revocation response and run a fresh request with the retired key during acceptance. Use `Pending`, `Confirmed` and `Failed` in the audit UI to reflect what the gateway reported. An in-flight stream is outside this initial acceptance criterion.

## Merge and pilot gates

- Run focused backend tests for tenant scope, one-time enrollment, policy revision conflicts, credential ownership, and revoke retry. Use the existing secure gateway ownership and routing tests as regression checks. Run frontend `npm run typecheck` and `npm test` for the changed surface.
- On a clean pilot laptop, capture the browser enrollment, actual terminal request, matching gateway evidence, and a confirmed deny after revoke. Trigger a real gateway outage in staging and verify the governed profile reports the failure without switching provider.
- Enable by pilot tenant. If the pilot is paused, disable new enrollment and session issuance, revoke active pilot model and MCP credentials, then restore local configuration using the connector. Retain policy revisions and evidence for the agreed retention period.

A customer-ready demo begins when the six core events can be traced in order on the same screen: enrollment, allowed model request, denied tool call, approval, draft PR and credential revoke. Identify each event by its source and label any recorded or simulated step on the screen.
