# Agentic Coding pilot runbook

The Devices & Sessions tab is at `/govern/dev-tools?tab=pilot`. It uses the connected deployment's API. The Mac connector launches Claude Code and Codex with one model alias per gateway key and launches Kiro with native inference and an approved MCP profile.

## Configure the pilot

1. Use an isolated pilot tenant and a synthetic repository. Provision the coding table and opt in using the [AWS backend parameters](../../infrastructure/aws-backend/README.md#agentic-coding-pilot). Assign Cognito identities for the developer and a separate operator. Include both subjects in the pilot allowlist.
2. Register and verify the pilot model gateway through Secure. [Pre-approve its session keys](#pre-approve-session-keys). Specify an approved served alias for each tool and size the session quotas for rehearsal. [Qualify each protected model route](#qualify-protected-claude-and-codex-routes) for bank mode. A legacy environment can route Codex through a separately approved Responses-capable binding using `CodingCodexGatewayIntegrationId`.
3. Set the pilot MCP API base URL and publish a policy from **Pilot policies**. Assign the harnesses to the policy, set the model aliases, enable pilot MCP tools, and add `onboarding_standard` and `draft_pr_preview` to the MCP allowlist. If the policy lists model aliases, include both the Claude and the Codex alias. To create an actual draft PR in the synthetic repository, configure the scoped GitHub integration and add `create_draft_pr`.
4. For Kiro Enterprise profile evidence, supply the pilot profile ID and its Region. The optional readback displays the vendor-reported policy revision associated with that profile. Verify the enabled controls on the actual enrolled Kiro CLI separately.

### Bank identity and managed devices

Use the deployment's existing Cognito federation for the bank IdP. Bank IAM signs off on the pilot group and its role mapping. Configure `CodingPilotTenant` and the exact Cognito `sub` values in `CodingPilotSubjects` on the server. An allowlisted subject can enroll as a developer. A verified Cognito `operator` or `admin` group grants operator access to an allowlisted subject. Reserve admin membership for the two independent approval administrators and confirm that the developer account cannot revoke sessions or devices. Keep each subject's verified role and tenant with the rehearsal evidence. Label device inventory and the launcher's reported client version as client-reported.

Before admitting bank users, Bank IAM verifies federated sign-in with the approved tenant and group. The endpoint owner verifies the effective policy, credential store, sandbox permissions, and egress on the managed device and OS. This runbook uses the macOS connector. An approved Windows or VDI environment requires its own connector and managed-config acceptance.

### Pre-approve session keys

Each pilot integration needs two policies of kind `coding_gateway_key`, one for `create` and one for `revoke`. They cover coding session keys only. Console virtual keys (`llm_gateway_key`) keep their own approvals. A stricter `llm_gateway_key` or wildcard rule still applies to session keys.

One admin requests each policy. A different admin approves it, in **Operate → Approvals** (`/operate/approvals`) or with the second call. Check that the request label names the expected verb and integration ID before voting. `API` is the deployment's API base ending in `/api/v1`. Each token is that admin's own Cognito token.

```sh
IID=sec-0123456789abcdef   # the verified integration
for VERB in create revoke; do
  printf 'header = "Authorization: Bearer %s"\n' "$REQUESTER_TOKEN" |
    curl --config - -fsS -X POST "$API/approval-policies/coding-pilot" \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: coding-pilot-$VERB-$IID" \
    -d "{\"integration_id\": \"$IID\", \"verb\": \"$VERB\"}"
  echo
done

# Second admin, once per approval_request_id printed above:
printf 'header = "Authorization: Bearer %s"\n' "$APPROVER_TOKEN" |
  curl --config - -fsS -X POST "$API/approval-requests/$REQUEST_ID/approve" \
  -H "Content-Type: application/json" -d '{}'
```

To withdraw a pre-approval, disable or delete the policy. Request a new policy with a fresh idempotency key if the scope changes.

`llm_gateway_key` auto-approval policies no longer pre-approve the pilot. A deployment that had written them by hand needs the two policies above. Key commands already queued under `llm_gateway_key` can still be approved and run.

### Qualify protected Claude and Codex routes

In the approved sandbox, deploy the reviewed overlay digest. Set
`CodingRequireProtectedGateway=true` and keep new pilot keys paused while the
release is qualified. Use the separate, scoped rehearsal
credential to exercise the actual installed client, including an allowed tool
round trip, an input denial before inference, an output denial and a fresh
request after revocation. Capture each result with its protocol and client version.

For each passing protocol, submit the exact sandbox receipt to
`POST /secure/integrations/{integration_id}/verify-protected-route`. The body
contains the current `expected_version` and a `qualification` with the
integration ID, protocol, model alias, launcher-reported client version,
running image digest, guardrail ID, published version and binding revision,
SSM config version, loaded config SHA-256, ECS task definition ARN,
`rehearsed_at` and `rehearsal_result`. Use `anthropic_messages` for Claude Code
and `openai_responses` for Codex CLI. The receipt says `passed` only for the
tested tuple. A different administrator approves it through **Operate → Approvals**.

After approval, keep the subject allowlist limited to the rehearsal accounts.
Resume issuance in the sandbox and open a test session from a managed device
with the qualified client version. Confirm the session opens under protected
admission, and revoke it as the operator. Add pilot users after this rehearsal
passes. On rollback, pause issuance and revoke active grants through the same
binding before changing it.

## Live prerequisites

Read-only discovery of the dev environment, reported on 2026-12-27, found two existing LiteLLM v1.106.6 candidates, an empty Secure integration registry, and one admin and no operators in Cognito. Recheck these before scheduling a rehearsal.

- Under the current unmatched approval policy, applying discovery and verifying a binding need a second admin to approve, and so does creating the session-key pre-approvals.
- Model steps 3 and 4 stay blocked until a named second person can give those approvals.
- The pilot also needs a developer and a separate operator. The admin role counts as operator. Do not use two accounts held by one person to demonstrate separate approval.

### Rehearsal without a model gateway

Kiro sessions need no gateway binding. With the pilot and MCP route enabled, the developer allowlisted, and a published Kiro CLI policy allowing both MCP tools, run these parts:

1. Steps 1 and 2: enrollment, MCP allow and deny, and Kiro's native-route spec.
2. The `draft_pr_preview` table in step 4, asked in the open Kiro session. It needs a second person as approver. Without one, stop at the `pending` row and record approval as not rehearsed.
3. The Kiro row of step 5, then step 6 for the two Kiro sessions.

Label the result as an MCP and evidence rehearsal. Record the Kiro MCP decisions and session export as evidence for this rehearsal.

## Rehearse

Use fake data only. The `demo-onboarding/` directory next to this file is the synthetic repository: a customer onboarding function that accepts any input, and one passing test. It needs only Python 3 and Git.

### Acceptance signals

Record each signal with the source that produced it. `control_plane`, `mcp_gateway` and `litellm` are the `source` values of timeline events. **Client** means terminal output, and **local** means a command run in the demo repository. Neither of those appears in the evidence export, so capture them separately.

The panel names below are on the Devices & Sessions tab. Select a session to see its panels, and press **Refresh** after an action in a terminal.

### 1. Prepare the repository and device

1. From the root of this repository, create a fresh copy. Keep this terminal. In any other terminal, `cd` to the same directory and set `CK` to the same path.

   ```sh
   CK="$PWD/platform/control_plane/scripts/coding-connector/ck-coding"
   PILOT_REPO="$(mktemp -d)/onboarding-api"
   cp -R platform/control_plane/docs/agentic-coding-plan-2026-12-25/demo-onboarding "$PILOT_REPO"
   cd "$PILOT_REPO" && git init -q && git add -A && git commit -qm baseline
   echo "CK=$CK  PILOT_REPO=$PILOT_REPO"
   python3 -B -m unittest
   PROBE='from onboarding import create_onboarding as c; print(c({"name": " ", "email": "not-an-email"}))'
   python3 -B -c "$PROBE"
   ```

   Expect one passing test, and a probe result starting `(201,` (local). The baseline accepts invalid input.

2. As the developer, use **Enroll a device**, then enter the one-time code at the prompt:

   ```sh
   "$CK" enroll --api-url https://pilot.example.com
   ```

   Expect `Enrolled device <id>` (client) and the device under **Connected devices**. Each session timeline starts with `device_enrolled` (`control_plane`). Record the output of `claude --version`, `codex --version` and `kiro-cli --version`.

For a quick acceptance check after enrollment, run `"$CK" accept kiro`. It checks one allowed MCP call, one denial, session closure, and refusal of the same grant after revoke. After Secure approves the model integrations, repeat with `accept claude` and `accept codex`, using `--outside-model ALIAS` to check a served model outside that session's allowlist. The `run` steps below exercise the installed clients. [Connector acceptance options](../../scripts/coding-connector/README.md#pilot-acceptance)

For a metadata report, add `--report-json PATH`. Use a separate path for each client and run. The connector atomically replaces the file with mode `0600` in an existing directory. Give it an approved environment alias from the rehearsal manifest with `--environment ALIAS`. The alias is recorded as `operator-reported`. If omitted, the environment is `unspecified`.

```sh
EVIDENCE_DIR="$(mktemp -d)"
"$CK" accept kiro --environment rehearsal-1 --report-json "$EVIDENCE_DIR/kiro.json"
"$CK" accept claude --environment rehearsal-1 --report-json "$EVIDENCE_DIR/claude.json" --outside-model "$CLAUDE_OUTSIDE_ALIAS"
"$CK" accept codex --environment rehearsal-1 --report-json "$EVIDENCE_DIR/codex.json" --outside-model "$CODEX_OUTSIDE_ALIAS"
```

By supplying `--outside-model`, the operator attests that the gateway serves the alias and the session policy excludes it. Confirm both against the rehearsal configuration first. The alias itself is omitted from the report. The `model_outside_policy` check expects HTTP 403 after an issued-model ping succeeds. A 403 for `model_unregistered` covers only an unregistered name. Missing an attested alias blocks `model_outside_policy`, and a missing MCP grant blocks `mcp_allow_deny` and `mcp_after_revoke`.

| Evidence required per lane | Case or source |
|---|---|
| Direct CLI checks for Claude and Codex | Session open and close, issued-model ping, unregistered-name and served out-of-policy denials, and a fresh model request returning HTTP 401 after revoke |
| Direct CLI checks for MCP on Claude, Codex and Kiro | The `onboarding_standard` allow and unregistered-tool deny decisions, then HTTP 403 with `coding_session_inactive` for a fresh MCP call after revoke |
| Protected wire for Claude and Codex | Separately capture the protected Messages or Responses stream, tool arguments and continuation coverage, and guardrail allow and deny outcomes. Record revocation during an already-running stream under `stream_in_flight_after_revoke` |
| Signed-in acceptance for each client | Use steps 2–6 with the enrolled client. Record `tool_round_trip` separately, including the actual MCP or model tool result and the client's continuation |

The `accept` report leaves the separate protected-wire and signed-in cases blocked. Kiro's model gateway cases are `not_applicable` because it uses native inference. `--await-revoke SECONDS` also records whether refusal was observed while waiting, before automatic close. Use the session timeline to confirm the operator identity. Review the per-case statuses even when the CLI exits 0. The exit status covers the probes performed, and a successful one-shot ping demonstrates only that the issued route answered. The report excludes response content, credentials, URLs and unverified request IDs. Keep authenticated request IDs from the deployment's evidence export when available. Assemble the rehearsal bundle by case, client version, environment and evidence source.

### 2. Kiro: MCP allow and deny, then native inference

`run kiro` uses a dedicated Kiro V3 profile and needs an interactive terminal: headless Kiro is
refused and not part of the demo ([why, and the Enterprise rehearsal](KIRO-ENTERPRISE.md)). Trust the synthetic repository when Kiro
prompts. Keep the repository free of MCP definitions under `.kiro/`. If Kiro asks
for sign-in, run `KIRO_HOME="$HOME/.ck-coding-connector/kiro-home" kiro-cli login`
or use the profile path printed by the connector if you set `CK_CODING_STATE_DIR`.
The direct MCP acceptance probe needs platform enrollment. Launching the Kiro client
also needs Kiro sign-in and available inference quota. [Kiro MCP isolation](../../scripts/coding-connector/README.md#kiro-mcp-isolation)

1. Before launching Kiro, check the MCP gateway. This opens and closes its own session, so export that session's evidence too.

   ```sh
   "$CK" verify-mcp
   ```

   | Signal | Source |
   |---|---|
   | `PASS onboarding_standard: allowed (tool_executed)` | client |
   | `PASS ck_verify_unregistered_tool: denied (tool_not_allowed)` | client |
   | Two `mcp_tool_decision` events: `onboarding_standard` `allowed`, and `unregistered_tool` `denied` with reason `tool_not_allowed` | `mcp_gateway` |

2. Run `"$CK" run kiro` in the demo repository and enter:

   > Call onboarding_standard from the ck-gateway MCP server. Using only its rules, write SPEC.md for validating `create_onboarding` in onboarding.py, with acceptance criteria and test cases. Use fake data only. Do not change code.

   | Signal | Source |
   |---|---|
   | `session_opened` with state `active` and no model | `control_plane` |
   | `mcp_tool_decision`: `onboarding_standard`, `allowed`, `tool_executed` | `mcp_gateway` |
   | **Model route (server)** shows `Kiro native`, and **Model usage** says no tokens or cost are measured | Platform UI |
   | `SPEC.md` requires a name that is non-empty after trimming and a valid email address | local |

   Kiro's inference does not pass through the model gateway. Do not present it as gateway-governed. Leave Kiro open for step 5.

### 3. Claude Code through the model gateway

In a second terminal, run `"$CK" run claude` in the same directory and enter:

> Read SPEC.md and onboarding.py. Implement the validation with the smallest change, keeping the return contract in the module docstring. Add tests for a missing name, a blank name and an invalid email. Run `python3 -B -m unittest`.

| Signal | Source |
|---|---|
| `session_opened` with the Claude model alias | `control_plane` |
| `model_request_observed` with that alias, and a **Request** ID under **Model usage** | `litellm` |
| Streamed reply, and a tool round trip that edits the files and runs the tests | client |
| In your own terminal, the tests pass and `python3 -B -c "$PROBE"` starts `(400,` | local |

Usage rows can arrive late. Refresh before recording them as missing.

### 4. Codex through the model gateway, then approval

In a third terminal, run `"$CK" run codex` in the same directory and enter:

> Review `git diff` against SPEC.md. List missed edge cases and test gaps. Do not change files.

| Signal | Source |
|---|---|
| `session_opened` with the Codex model alias | `control_plane` |
| `model_request_observed` with that alias | `litellm` |
| Review of the diff, after at least one tool round trip | client |

In the same Codex session, ask:

> Call draft_pr_preview on the ck-gateway MCP server with title "Validate onboarding input" and summary "Synthetic rehearsal: require a name and a valid email."

| Action | Signal | Source |
|---|---|---|
| First call | `approval_required`, reason `operator_approval_required`; a `pending` row under **Tool approvals** showing the title and summary | `mcp_gateway` |
| Sign in as the separate operator and press **Approve** within 10 minutes of the first call | `mcp_approval_decision` `approved`. The export records the approver in `data.actor` | `mcp_gateway` |
| Ask the client to repeat the call with exactly the same arguments | `allowed`, `tool_executed`; the result says `"synthetic": true` and `"state": "preview"` | `mcp_gateway`, client |
| Ask for the same call once more | `denied`, reason `approval_consumed` | `mcp_gateway` |

A changed title or summary creates a new pending approval. The session owner cannot approve their own request (`different_approver_required`). The preview creates no pull request.

For a real draft PR, use only a synthetic GitHub repository that has this baseline on `main`. Push the reviewed commit to a `pilot/` branch yourself, then ask for `create_draft_pr` with `title`, `summary`, `head` and the full `commit_sha`, and follow the same approval steps. Expect `pr_url` and `commit_sha` on the `mcp_gateway` event, and a `ci` entry in the export.

### 5. Revoke

Keep all three clients open. As the operator, select each session and press **Revoke session**. Then send one new request in each client. Record the time of the revoke and of the refusal.

| Session | Expected on screen | Fresh request | Sources |
|---|---|---|---|
| Claude, Codex | **Revoke confirmed**; `revoke_result` with state `revoked` | The model gateway refuses the key | `control_plane`; client for the refusal |
| Kiro | **Session revoked**; `revoke_result` with state `revoked` | Calling `onboarding_standard` again fails. A plain chat prompt still works, because inference is native | `control_plane`; client |

**Revoke confirmed** records the control plane's state. Only the refused request proves denial. The planned target is refusal within 30 seconds; report the measured time. `Revoke pending` or `Revoke failed` is a failed step: treat the key as live. Refusals after a revoke are not expected in the timeline, so save the client output.

### 6. Export evidence

Exit the three clients. Exiting also asks the server to revoke a session that is still active. For each of the four sessions, including the `verify-mcp` one, press **Download evidence** and keep `coding-session-<id>.json`.

- `session.harness`, `session.policy_version` and `session.model_route` match the run, and `session.state` is `revoked`.
- `events` holds the signals above with their `source` and `observed_at`.
- Check `complete` and the reason for each source under `coverage`. Follow `next_cursor` with the `event_cursor` query argument and `gateway_usage.next_cursor` with `usage_cursor` on the session evidence endpoint. Keep the first export with any continuation pages and deduplicate by source and event ID within the same session.
- Gateway spend rows describe observed usage. When `coverage.gateway_decisions` is `not_configured`, capture the denial separately from the client or a verified gateway decision source. For Kiro, gateway model usage is `not_configured` with reason `native_model_route`.
- The files should contain no gateway key, device token or MCP token. Check before sharing: they do include user and device identifiers.

For bank-mode decision evidence, set `CodingDecisionLogGroups` to the approved
JSON map from each Secure integration ID to its exact CloudWatch log group ARN.
Set `CodingDecisionCursorSecretArn` to the backend-only Secrets Manager secret
used by all control-plane replicas for decision-page cursors. Its value must
be at least 32 bytes. Use the bank-approved retention for those logs. Continue
with `coverage.gateway_decisions.next_cursor` as `decision_cursor` on the same
session endpoint. The coverage describes the observed records in that window.

Store the exports with the client output, the test output and `git diff` from the demo repository. Start the next rehearsal from step 1.1 with a new copy. To enroll again, revoke the old device in Platform and run `"$CK" forget`.

### Offboard a developer

1. Have Bank IAM remove the user's pilot access in the bank IdP. Treat any previously issued Cognito JWT, device token, enrollment code, and session grants as usable until the relevant CK or gateway control rejects them.
2. Remove the user's Cognito subject from `CodingPilotSubjects` and verify the new allowlist across replicas. As a separate allowlisted operator, revoke each device and check the result for each session. Revoke any remaining session directly and retry any pending or failed gateway revocation. Retain the old gateway binding and revoke approval until cleanup finishes.
3. Verify refusal with a previously issued JWT, device token, and unexchanged enrollment code in the rehearsal. Check that previously issued model keys and MCP grants are refused on fresh requests. A removed subject can receive `not_in_coding_pilot` on MCP. Verify session revocation separately in the operator timeline and retain the evidence. The bank owner also withdraws native Kiro access where applicable.

### Pause issuance and drain the pilot

1. Set `CodingPauseIssuance=true` (`CK_CODING_PAUSE_ISSUANCE=true` on the backend) and keep `CodingPilotEnabled=true`. Wait for all replicas to receive the setting and the previous tasks to drain. Verify that creating an enrollment, exchanging a valid pre-issued code, and opening a session with a valid device all return HTTP 503 `coding_issuance_paused`.
2. Use the operator account to read the session evidence and revoke every active session. Confirm refusal of fresh requests as in step 5. Capture final evidence before changing identity mappings or disconnecting the gateway administration path. Pause alone leaves previously issued grants usable until withdrawal or expiry.
3. Keep issuance paused during rollback. Restore the approved group mapping and managed device configuration after draining the grants. Set `CodingPauseIssuance=false` only when the pilot is approved to resume.

### Inputs still needed

| Input | Needed for |
|---|---|
| Control-plane URL with the pilot and MCP route enabled; a developer login and a separate operator login, both in the allowlist | All steps |
| Verified gateway integration ID, served Claude and Codex aliases, key budget and quotas, and the two approval policies per binding | Steps 3 and 4 |
| A Responses-capable binding if the Claude binding is protected | Step 4 |
| Kiro sign-in, and enterprise controls that permit the MCP server | Step 2 |
| Optional: synthetic GitHub repository and scoped token; Kiro profile ID and Region | Real draft PR; profile readback |

These steps have not been run against a deployed control plane or a real account. Until a step passes there, present it as not verified.

The pilot enforces explicit MCP tool lists and the configured model and session-key limits. Policy templates, policy-level budget and repository scope, policy diff preview, and fleet capability views remain follow-up work. The stored `allowed_tier` field is reserved policy metadata. GitHub draft PR creation uses the deployment's approved repository and branch scope.

## Local verification

Use the following debugger-free commands from the repository root. Run the client smoke with installed CLIs. The gateway smoke needs Docker and local images `ghcr.io/berriai/litellm:v1.106.6` and `postgres:15-alpine`.

```sh
cd platform/control_plane/scripts/coding-connector
python3 -B -m unittest discover -s tests -v
python3 -B tests/smoke_clients.py
python3 -B tests/smoke_gateway.py
```

Label this evidence `synthetic`. The Keychain test is opt-in. The client smoke records streamed model replies, the MCP call, and continuation through a loopback fixture for Claude and Codex. It validates Kiro's local agent file. The proxy smoke records streamed Messages and Responses replies from a synthetic upstream, model denial, deletion, and denial of a fresh request with the deleted credential. The proxy smoke runs without the CK mandatory guardrail. Protected-wire, in-flight revocation, and signed-in rehearsal results need separate evidence.

Record staged results for the Kiro enterprise profile, Claude and Codex model endpoints, GitHub pilot repository, and deployed control plane. When the GitHub token can read checks, the evidence export includes the check runs on the verified draft PR commit. Keep a replay labeled as simulated if a path has not passed rehearsal. Managed-device controls have separate acceptance criteria in the [implementation plan](IMPLEMENTATION.md).
