# Agentic Coding pilot runbook

The Devices & Sessions tab is at `/govern/dev-tools?tab=pilot`. It uses the connected deployment's API. The Mac connector launches Claude Code and Codex with one model alias per gateway key and launches Kiro with native inference and an approved MCP profile.

## Configure the pilot

1. Use an isolated pilot tenant and a synthetic repository. Provision the coding table and opt in using the [AWS backend parameters](../../infrastructure/aws-backend/README.md#agentic-coding-pilot). Assign Cognito identities for the developer and a separate operator. Include both subjects in the pilot allowlist.
2. Register and verify the pilot model gateway through Secure. Configure two `llm_gateway_key` approval policies in `auto_approve` mode per pilot binding. Scope `create` to the exact integration ID and `revoke` to `<integration_id>/*`. Specify an approved served alias for each tool and size the session quotas for rehearsal. LiteLLM's pinned CK mandatory guardrail refuses Responses requests on protected gateways. Set `CodingCodexGatewayIntegrationId` to a separately approved Responses-capable binding when the Claude binding is protected. A protected gateway also refuses message shapes beyond what its guardrail can scan, so check actual Claude tool calls in rehearsal.
3. Set the pilot MCP API base URL and publish a policy from **Pilot policies**. Assign the harnesses to the policy, set the model aliases, and add `onboarding_standard` and `draft_pr_preview` to the MCP allowlist. To create an actual draft PR in the synthetic repository, configure the scoped GitHub integration and add `create_draft_pr`.
4. For Kiro Enterprise profile evidence, supply the pilot profile ID and its Region. The optional readback displays the vendor-reported policy revision associated with that profile. Verify the enabled controls on the actual enrolled Kiro CLI separately.

## Rehearse

1. Use **Connect machine** to create the developer's one-time code. Enter it at the prompt:

   ```sh
   platform/control_plane/scripts/coding-connector/ck-coding enroll --api-url https://pilot.example.com
   ```

2. Open the synthetic repository on the enrolled Mac. Launch one harness at a time and keep the terminal open while revealing the gateway evidence in the session panel:

   ```sh
   platform/control_plane/scripts/coding-connector/ck-coding run kiro
   platform/control_plane/scripts/coding-connector/ck-coding run claude
   platform/control_plane/scripts/coding-connector/ck-coding run codex
   ```

   Use `ck-coding verify-mcp` to record one allowed and one denied synthetic MCP call
   without starting the Kiro client. Run it before launching Kiro itself.

3. In Kiro, ask for a spec for validating a name and email using `onboarding_standard`. In Claude, implement the spec and run the demo repo's tests. In Codex, review the diff. Hand off the spec and diff by using the shared repository.
4. Ask the active harness to request `draft_pr_preview` and show the pending MCP approval in Platform. For a GitHub pilot, push a branch under `pilot/` in the approved repository and request `create_draft_pr` with that branch and the commit SHA. Approve from the separate operator identity and retry the exact tool arguments. Show that execution succeeds once and a repeat is denied. Use the local gateway smoke below to demonstrate model denial.
5. While a harness is still open, revoke its session from the operator's view. Send a new request and confirm the applicable gateway refuses it. For Kiro, retest an MCP call. Close the clients and export the session timeline. The timeline includes LiteLLM observations when the gateway attributes the row to the session key. Capture refusals that happen before key attribution from the client response during rehearsal.

The pilot enforces explicit MCP tool lists and the configured model and session-key limits. Policy templates, policy-level budget and repository scope, policy diff preview, and fleet capability views remain follow-up work. The stored `allowed_tier` field is reserved policy metadata. GitHub draft PR creation uses the deployment's approved repository and branch scope.

## Local verification

Run the disposable LiteLLM smoke with Docker and the local LiteLLM v1.106.6 and PostgreSQL 15 images:

```sh
python3 platform/control_plane/scripts/coding-connector/tests/smoke_gateway.py
```

The smoke sends synthetic Messages and Responses requests through a real local LiteLLM proxy. It checks streamed responses, model denial, deletion, and denial of a fresh request with the deleted credential. It uses a synthetic upstream and does not enable the CK mandatory guardrail.

Record staged results for the Kiro enterprise profile, Claude and Codex model endpoints, GitHub pilot repository, and deployed control plane. When the GitHub token can read checks, the evidence export includes the check runs on the verified draft PR commit. Keep a replay labeled as simulated if a path has not passed rehearsal. Managed-device controls have separate acceptance criteria in the [implementation plan](IMPLEMENTATION.md).
