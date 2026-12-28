# Coding pilot: synthetic customer demonstration

[Demo on the deployed CK website](AWS-DEMO.md)

A single command walks a synthetic onboarding repository from install to revocation, in about two minutes. It shows how the CK control plane behaves. It is not evidence about a deployed environment, a bank's configuration, or any real model. The signed-in rehearsal against a deployment is still [PILOT.md](PILOT.md).

Say this before you start:

> Everything here runs on this laptop with made-up data. The control plane, the connector, the coding clients and the model gateway software are real. The identities, the AWS storage and the model behind the gateway are stand-ins, and the screen names which is which.

## What is real and what is a stand-in

| Real in this run | Stand-in |
|---|---|
| CK coding API routes, services and approval gate, on a loopback port | Two synthetic tokens instead of Cognito sign-in |
| `ck-coding` connector: `enroll`, `run`, `accept`, `heartbeat` | In-memory credential store instead of the macOS Keychain |
| Installed Claude Code and Codex, each sending a model request | A local responder instead of a model provider; every reply is `Synthetic streamed reply` |
| Stock LiteLLM 1.106.6 issuing, limiting and deleting session keys | CK mandatory guardrail and protected-route admission **off** |
| MCP allow, deny and approval decisions | Registry record seeded as verified; session-key pre-approvals seeded; in-memory approval audit; moto instead of DynamoDB |
| | Two bank hostnames mapped to loopback; no TLS or private ingress |

## Prepare (once)

Needs Docker, [uv](https://docs.astral.sh/uv/), Git, and the coding clients you want to show. A client that is not installed is reported as `PENDING`. Tested on macOS.

```sh
docker pull ghcr.io/berriai/litellm:v1.106.6
docker pull postgres:15-alpine
cd platform/control_plane/backend
uv venv --python 3.11 /tmp/ck-demo-venv
VIRTUAL_ENV=/tmp/ck-demo-venv uv pip install --require-hashes -r requirements.lock
```

## Run

From `platform/control_plane/backend`:

```sh
CK_CODING_DEMO=1 /tmp/ck-demo-venv/bin/python -m pytest tests/test_coding_pilot_demo.py -q -s --tb=short --disable-warnings
```

If a stage fails, the run stops, later stages show `NOT_RUN`, and `summary.json` records it. Say that the stage failed. Do not present it from memory or from an earlier run.

| Setting | Effect |
|---|---|
| `CK_CODING_DEMO_PAUSE=1` | Waits for Enter before each stage, so you can narrate |
| `CK_CODING_DEMO_OUT=DIR` | Writes the metadata files there instead of a new temporary directory. Use an empty directory per run |
| `DOCKER_CONTEXT=NAME` | Uses another Docker context |

The run creates three disposable containers and a network named `ck-demo-*`, and removes them when it ends. Without `CK_CODING_DEMO=1` the test is skipped, so the normal backend suite never needs Docker.

## Presenter script

Each stage prints its title and the source of its evidence.

| Stage | Say | Point at | Do not claim |
|---|---|---|---|
| Synthetic repository and clients | "This onboarding service accepts a blank name and a bad email. It is our sandbox." | The `201` for invalid input, and the client versions | That the clients are version-pinned for a bank |
| Policy | "Only an operator can publish what a developer's tools may do." | `403` for the developer, then version 1 with its models and tools | That this is a repository or budget policy |
| Enrollment | "A laptop joins with a code that works once." | `Enrolled device`, then `401` for the same code | That this was a bank sign-in |
| Claude Code and Codex | "The installed client gets a short-lived key for one model and uses it. It never sees a provider credential." | The `ck-coding run` line and the reply | That a model answered, or that any tool ran |
| Three lanes | "Inside the policy it works. Outside it is refused. Then a different person revokes it, and the next request fails." | `403` for the other model and the unknown tool; after revoke, `401` at the gateway and `coding_session_inactive` on MCP; `revoked by operator-sub` | A time-to-deny across replicas, or that a reply already streaming is cut off |
| Approval | "A sensitive tool waits for someone else, and the approval is used up once." | `approval_required`, the developer's `403`, `allowed`, then `approval_consumed` | That a pull request was created. The tool returns a preview |
| Pause | "In an incident we stop issuing without losing the ability to see and revoke." | Three `503 coding_issuance_paused`, the old session **still working**, then revoke and refusal | That pausing withdraws existing access, or that it stops Kiro's native inference |
| Metadata | "What we keep is who, when, which model and tool, and the decision." | `complete=False` and its reason on model sessions, the client timeline, the secret check | That the export is a complete audit record |
| Offboarding | "Revoking the laptop closes the door for new work." | `401 device_credential_invalid` | That removing someone from the identity provider does this automatically |

Points to make out loud:

- **Claude Code and Codex** run here on an unprotected gateway. A bank deployment uses a [protected route qualified per protocol and client version](PILOT.md#qualify-protected-claude-and-codex-routes), which this run does not do.
- **Kiro** uses its own inference. CK governs its MCP tools only. This run uses Kiro's MCP grant through `ck-coding accept` and does not start a Kiro session. The [Kiro Enterprise guide](KIRO-ENTERPRISE.md) says what a live lane needs.
- **Customer credentials**: none are supplied or used. Bank IdP users, model entitlement and Kiro Enterprise seats and profile are still to be arranged.
- **Incomplete exports**: no gateway decision log is configured for this stock gateway, so model sessions say `complete=False` with `decision_log_group_not_authorized`. Model denials in this demo are what the client observed.
- **Usage rows** include refused attempts, with zero tokens. A `model_request_observed` event does not mean the request was allowed. The model name shown is the gateway's configured route; the responder behind it is local.

## Interactive demo with three windows

Use the native Claude Code and Codex terminal interfaces alongside the CK Agentic Coding web panel. All three use the same local control plane and model proxy. The panel uses synthetic Developer and Operator identities. Displayed token counts and cost estimates come from the synthetic gateway traffic.

Install the frontend dependencies with `npm ci` in `platform/control_plane/frontend`. Then start the demo from `platform/control_plane/backend`:

```sh
CK_CODING_DEMO=1 CK_CODING_DEMO_INTERACTIVE=1 \
  /tmp/ck-demo-venv/bin/python -m pytest -q -s --disable-warnings tests/test_coding_pilot_demo.py -k interactive
```

The server prints the web URL and the two client commands. Keep the server terminal open.

1. Open the web URL. As **Developer**, create two enrollment codes with distinct device names. Use each code once.
2. Run the printed Claude and Codex commands in separate terminal tabs. Enter the corresponding codes and review any workspace prompt each client presents. Ask each client to say hello from the synthetic repository.
3. Switch the web panel to **Operator**, click **Refresh**, and select one of the active sessions. Show the client version, model route, usage and timeline. Spend data may take a few seconds to appear.
4. Click **Revoke session** and wait for **Revoke confirmed**. Send a new prompt from that same client session to see it refused. The other client's session can still make a request until you revoke it as well.
5. Exit both clients. Press Enter in the server terminal to stop the demo and remove its disposable containers.

The web server listens on loopback. Set `CK_CODING_DEMO_WEB_PORT` if the default port 4317 is already in use. This mode uses the stock synthetic gateway and does not produce the automated walkthrough's twelve-step report. The protected image check below covers guardrail enforcement separately.

## What the run leaves behind

| File | Content |
|---|---|
| `summary.json` | Status and source per stage, gaps found, fixtures, and what was not shown. A failure is recorded as `fail`, without error text |
| `accept-{claude,codex,kiro}.json` | The connector's [allowlisted case report](../../scripts/coding-connector/README.md#pilot-acceptance) |
| `evidence-<harness>-<id>.json` | The CK session evidence export |

The metadata stage fails if a key, token, enrollment code, the prompt or the reply appears in these files. They do contain synthetic user and device identifiers. Client terminal output is not copied into them.

## Source and result matrix

Measured on 2026-12-28 with Claude Code 2.1.358, Codex 0.180.0, Kiro CLI 3.14.0 and LiteLLM 1.106.6. Rerun before presenting; `summary.json` is the record for your run.

| Claim | Source | Result |
|---|---|---|
| Developer cannot publish policy or approve a tool | Control plane | Pass |
| Enrollment code works once | Control plane, connector | Pass |
| Installed Claude Code and Codex complete a request with a CK-issued key | Installed client, pinned gateway | Pass |
| Unknown model, served-but-unlisted model and unregistered tool are refused | Connector probes, control plane, pinned gateway | Pass |
| Fresh model and MCP requests are refused after an operator revoke | Connector probes, pinned gateway | Pass |
| Operator-gated tool call is approved by someone else and used once | Control plane | Pass |
| Pause refuses enrollment, exchange and new sessions; operator still reads and revokes | Control plane, fixture toggle | Pass |
| Exports are free of the listed secrets and content | Control plane | Pass |
| Each installed model client's session shows a usage row with tokens | Control plane, pinned gateway | Pass |
| Model-session export is complete | Control plane | **No**: `decision_log_group_not_authorized` |
| No gateway usage row is dropped, including Codex's non-streaming probe | Control plane, pinned gateway | Pass |

Long gateway request IDs are exported as shortened `gwreq-` references. Real provider IDs differ from the local responder's, so check Codex usage again in the signed-in rehearsal. The run lists any dropped row under gaps.

## Separate client and gateway checks

These do not go through the control plane. From `platform/control_plane/scripts/coding-connector`:

```sh
python3 -B tests/smoke_clients.py   # installed Claude Code and Codex: streamed tool call and continuation, loopback stub
python3 -B tests/smoke_gateway.py   # pinned LiteLLM: Messages and Responses streams, deny, delete, refusal
```

## Protected Claude Messages on the pinned image

The local walkthrough can be followed by this check from the repository root. It builds the protected gateway image for Linux amd64 and runs its probes with the synthetic Bedrock guardrail and model servers inside a container with networking disabled. The base image is a separate build input.

```sh
DOCKER_CONTEXT=colima-bank-coding-rehearsal PLATFORM=linux/amd64 REF="$(git rev-parse HEAD)" \
  bash platform/control_plane/backend/scripts/verify-litellm-overlay-image.sh
```

Use the `messages:` lines to show that the gateway scans both directions of a synthetic tool exchange, withholds denied content and stops when the guardrail has no valid verdict. The same run exercises the explicit stateless Responses contract and shows that the encrypted-reasoning request from the tested Codex version is refused. The local walkthrough is the evidence for the installed clients using CK-issued keys. The image probe is the evidence for enforcement of the tested wire requests.

## Not shown

Keep these two claims apart from each other and from this demo. Both are pending here:

- **Signed-in bank rehearsal.** Identities here are synthetic. Follow [PILOT.md](PILOT.md) against a deployment.
- **Protected Codex route.** Codex here uses a stock gateway over Responses with no CK guardrail or protected admission. Passing this run says nothing about the protected route.

Also not shown: a live model provider; protected Claude Messages; a tool round trip through a CK-issued key by a signed-in client; revoking a reply that is already streaming; two-admin pre-approval and Secure verification of the gateway; Kiro Enterprise native inference; a real GitHub draft pull request; managed-device controls, private ingress and SIEM export; the browser UI. No network sandbox is applied to the client processes, and the run does not check what a client loads from your own home directory.
