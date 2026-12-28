# Kiro Enterprise lane: evidence and rehearsal

Kiro uses its own inference. The control plane governs the CK MCP route and reads the published
Kiro profile policy. Enrollment and the shared session steps are in the [pilot runbook](PILOT.md).

**Status on 2026-12-28:** synthetic checks only. No bank Kiro Enterprise account, profile or quota
was available, so nothing below has run against an Enterprise profile and Kiro's native inference
was not exercised.

## What each piece of evidence shows

| Evidence | Shows | Does not show |
|---|---|---|
| Profile readback, `observed` (session's **Kiro profile policy** panel) | The vendor lists a control for this profile and reports its enforcing revision | That a device applied it. The response says `device_applied: unverified` |
| `mcp_tool_decision` events (session export) | A holder of this session's MCP grant called, and what the gateway decided | That the caller was Kiro. `verify-mcp` and `accept kiro` use the grant without starting Kiro |
| `gateway_usage`: `not_configured`, `native_model_route` | Model requests did not pass through CK | Token use, credits or cost. `complete: true` does not cover them |
| A reply in a `run kiro` session | Native inference answered for the signed-in account | CK control over that request |
| Connector launch checks | The pilot `KIRO_HOME` is used, and neither it nor the project configures another MCP server | Enterprise controls on the device |

The vendor documents no API that reports the policy a particular device applied. Its
[reference](https://kiro.dev/docs/enterprise/enterprise-management/reference/) says settings sync
every five minutes or on restart and that client-side decisions are not recorded. Record a
device-side observation separately, with who observed it.

## Profile readback states

| `state` | `reason` | Meaning |
|---|---|---|
| `observed` | | `enforcing_revision`, and `latest_revision` when the vendor reports one |
| `not_configured` | | No Region or profile ID on this deployment |
| `unsupported` | `profile_configuration_invalid` | Region is not `us-east-1` or `eu-central-1`, or the ID is too long |
| `unverified` | `profile_policy_not_observed` | No listed control is associated with this profile |
| `unverified` | `enforcing_revision_missing` | The control has no enforcing revision |
| `partial` | `page_limit` | Five pages read without finding the profile |
| `unavailable` | `timeout`, `http_403`, `bad_response`, other codes | The read failed. Vendor response text is not kept |

`enforcing_revision` is the oldest revision any profile associated with the control still serves in
the Region ([API](https://kiro.dev/docs/enterprise/enterprise-management/api/)). With a control
shared between profiles, the pilot profile can be on a newer revision than the number shown. Use a
control associated with the pilot profile only.

## What `run kiro` refuses or changes

- Trusting tools: `-a`, including inside bundled flags such as `-ra`, `--trust-all-tools` and
  `--trust-tools`.
- Trusting the workspace from the command line: `--trust-workspace` and `--workspace-trust`.
- `KIRO_API_KEY` is removed. Kiro
  [uses it when there is no stored login](https://kiro.dev/docs/cli/headless/), which could put the
  session on an account other than the pilot's.
- A signed-out Kiro is not started, and the message gives the sign-in command for the pilot profile.
- Headless runs: `--no-interactive`, `--output-format`, and any run whose input or output is piped
  or redirected. The refusal comes before a session is issued.

These limit the launch command. They do not limit what a user approves or changes inside an open
Kiro session, or a `kiro-cli` started without the connector. That needs the bank's Kiro Enterprise
policy and device management.

In the interactive session Kiro asks whether to trust the workspace, and it starts no server, the
CK gateway included, until you do. Trusting also loads the repository's Kiro hooks, agents and MCP
servers, so trust the approved repository only.

## Headless runs: not supported in the pilot

Measured on 2026-12-28 with Kiro CLI 3.14.0, using `kiro-cli acp` sessions in an empty home, a
made-up access token, a loopback MCP stub and no prompt:

| Where the gateway is declared | `--workspace-trust untrusted` | `--workspace-trust trusted` |
|---|---|---|
| The connector's agent (what `run kiro` writes) | Not started | Started, with the workspace's servers |
| The pilot profile's `mcp.json` | Not started | Started, with the workspace's servers |
| Passed in by the ACP client | Started, without the workspace's servers | Started, with them |

A server that was not started reported "Kiro starts this MCP server after you trust this
workspace." With no flag, the connector's agent behaved as with `trusted`. `chat --no-interactive`
needs a sign-in and was not run. Its help gives the same default: trusted unless told otherwise.

So a headless `chat` run either trusts the repository without asking or has no CK gateway.
Headless is **pending** an isolated ACP design, where the connector passes the gateway in as the
client's server, and the bank's approval of that design. None of it is implemented, and its prompt
path is untested.

## Needed before a live rehearsal

- A bank Kiro Enterprise profile in `us-east-1` or `eu-central-1` with Enterprise Management, its
  profile ID, and a pilot account with inference quota. Moving an existing profile to Enterprise
  Management is one-way.
- Bank acceptance of native inference. If only CK-routed inference is allowed, this lane stays
  **blocked**: no vendor-supported route has been demonstrated.
- Agreement to depend on the readback API, which the vendor marks as not yet publicly released.
- An approver for the profile policy change and a copy of the policy in force before it.
- An operator other than the developer, for the approval steps.

## Rehearsal

The pilot user signs in themselves. The CK policy must allow `onboarding_standard` and
`draft_pr_preview`.

| Step | Act | Expected | Result |
|---|---|---|---|
| 1 | With `CodingKiroRegion` and `CodingKiroProfileId` set, `"$CK" run kiro`; sign in with the printed command if asked, and trust the approved repository when Kiro asks. Record `kiro-cli --version` | Kiro starts in the pilot profile | |
| 2 | Open this session's **Kiro profile policy** panel | `observed` with the revision the bank published | |
| 3 | List MCP tools in Kiro | Only the tools the CK policy allows | |
| 4 | Ask for `onboarding_standard` | `allowed`; a `mcp_tool_decision` event | |
| 5 | Ask for `draft_pr_preview`, have the operator deny it, ask again with the same input | `approval_required`, then `approval_denied` | |
| 6 | Ask a plain question | A native reply. Record Kiro's own credit usage, apart from the CK export | |
| 7 | Operator revokes the session, then ask for `onboarding_standard` again | Refused with `coding_session_inactive`; no new tool event. Plain chat still answers | |
| 8 | Download the session evidence | Decisions from steps 4 and 5, `native_model_route`, no tokens or credentials | |
| 9 | `"$CK" run kiro -- --no-interactive hello` | Refused with the interactive-session message; no new session in the UI | |

Record a step that cannot run as `blocked` with its reason, for example no quota.

**Rollback:** disable the Kiro MCP policy, revoke active sessions, then restore the bank's previous
profile policy.

## Synthetic checks

```bash
cd platform/control_plane/backend
python -m pytest -q tests/test_govern_coding_kiro.py tests/test_govern_coding_mcp.py tests/test_govern_coding_evidence.py

cd ../scripts/coding-connector
python3 -B -m unittest discover -s tests

cd ../../frontend
npm test -- src/tests/coding-pilot.test.ts src/tests/coding-pilot-kiro.test.ts
```

`tests/test_kiro_profile.py`, in that suite, runs the real `ck-coding run kiro` script on a
pseudo-terminal and with piped streams, against a loopback control plane and a stand-in `kiro-cli`.

With Kiro installed, this asks it to validate the generated agent file with no sign-in and with
network access denied. It passed on 3.14.0 and refused a malformed control file:

```bash
python3 -B tests/smoke_kiro.py --offline   # from the coding-connector directory
```

`smoke_kiro.py` without `--offline` is not a synthetic check. It uses the signed-in Kiro account and bills a reply per
launch. Run it on the pilot device after a Kiro update, with the account owner's agreement.
