# Coding connector (macOS pilot)

`ck-coding` enrolls a Mac with the control plane and starts Claude Code, Codex CLI or Kiro CLI
in a governed session. It needs macOS and Python 3.9 or later, with no packages to install.

## Use

```sh
./ck-coding enroll --api-url https://<control-plane>   # prompts for the one-time code
./ck-coding status
./ck-coding heartbeat
./ck-coding run claude
./ck-coding run codex -- exec "explain this repository"
./ck-coding run kiro
./ck-coding verify-mcp                                 # check the MCP gateway; does not start Kiro
./ck-coding accept kiro                                # allow, deny and revoke acceptance for one client
./ck-coding forget                                     # local only; an operator revokes on the server
```

Create the enrollment code in the control plane while signed in. The code is read from a prompt
or stdin, never from an argument. `--api-url` must be https (http is accepted for loopback);
`/api/v1` is appended when missing. State is in `~/.ck-coding-connector/`
(`CK_CODING_STATE_DIR` overrides it).

## Pilot access and offboarding

Sign in through the deployment's approved Cognito identity provider to get an enrollment code.
The server selects the pilot tenant and checks the Cognito subject allowlist. If enrollment,
exchange, or launch reports `coding_issuance_paused`, wait for the operator to reopen issuance.
Operators can still read session evidence and revoke grants during a pause.

To offboard a user, the identity owner withdraws sign-in access and CK removes the subject from
the pilot allowlist. The operator revokes every enrolled device and verifies that the issued
model and MCP grants are refused. Run `./ck-coding forget` to clear the local enrollment on the
Mac. See the [pilot offboarding runbook](../../docs/agentic-coding-plan-2026-12-25/PILOT.md#offboard-a-developer).

## Verify the MCP gateway

On an enrolled Mac with Kiro CLI installed, `./ck-coding verify-mcp` opens a Kiro session, calls the
issued MCP gateway directly with that session's grant, and closes the session. It passes (exit 0)
when `onboarding_standard` is allowed and the unregistered `ck_verify_unregistered_tool` is refused
with `tool_not_allowed`:

```
session <id>
PASS onboarding_standard: allowed (tool_executed)
PASS ck_verify_unregistered_tool: denied (tool_not_allowed)
```

It prints no credential or tool content, and both calls appear in the session's evidence. A pass
shows that the gateway enforces those two decisions. It does not show that Kiro loads the server,
or limit Kiro's other tools.

## Pilot acceptance

`./ck-coding accept {kiro,claude,codex}` uses your enrollment to open one scoped session, calls the
issued gateways itself, closes the session and calls them again with the same credentials. It starts
no client and reads or writes no provider settings. The client must be installed, because its version
is reported. Exit 0 and `ACCEPTED` mean every check that ran passed; read the `SKIP` and `NOTE` lines.

| Check | Passes when |
|---|---|
| MCP allow and deny (the `verify-mcp` checks) | as described above |
| Model, issued alias (claude, codex) | one minimal Messages or Responses request is answered |
| Model, unregistered name | refused with 403 |
| Model outside allowlist, with `--outside-model ALIAS` | the served alias is refused with 403 |
| Session close | the control plane answers `revoked` |
| MCP after revoke | 403 `coding_session_inactive` |
| Model after revoke | 401 |

- Run `accept kiro` first. It needs only the MCP integration, with `onboarding_standard` in the
  policy. Claude and Codex also need an approved model integration; without one the session is
  refused and nothing is checked.
- Refusing an unregistered model name does not show that the key's allowlist is enforced. For that,
  ask the operator for an alias the gateway serves that your policy does not include.
- An outage, a server error or any other status after revoke is a failure, not a refusal. A route
  that never accepted the credential is skipped rather than counted as revoked.
- Accepted model requests are billed to the session key (output capped at 1 token for Claude, 16 for
  Codex). Use the connector output for denial and revoke probes and the session evidence for MCP
  decisions and recorded usage. Output contains no credential or reply content.
- `--await-revoke 300` prints the session ID and waits for an operator to revoke it from the control
  plane, then checks that both routes are refused before closing. The connector cannot see who
  revoked, so confirm it in the session timeline. Without an MCP gateway it polls with model
  requests every few seconds.

It does not show how a client behaves: streaming, tool use, interruption and what each client can
reach still need a rehearsal with `run`.

## What a session changes

| | Claude Code | Codex CLI | Kiro CLI |
|---|---|---|---|
| Inference | gateway, Anthropic Messages | gateway, Responses | native Kiro, unchanged |
| Provider sign-in | inherited variables removed | inherited variables removed | your Kiro account |
| Configuration | temporary `CLAUDE_CONFIG_DIR` | temporary `CODEX_HOME` | pilot profile (`KIRO_HOME`), plus one temporary agent |
| MCP | only the issued gateway, if any | only the issued gateway, if any | only the issued gateway (required) |

Your `~/.claude`, `~/.codex` and Kiro settings are never edited. Consequences:

- Claude and Codex sessions do not see your user settings, memory, plugins or MCP servers, and
  their history is deleted on exit, so they cannot be resumed.
- Claude is started with `--setting-sources user`, so repository settings (permissions, hooks,
  `env`) do not apply. They could otherwise redirect or read the session key.
- Codex treats the working tree as untrusted, so its `.codex/` layer does not load.
- Kiro runs with `KIRO_HOME=~/.ck-coding-connector/kiro-home` (under `CK_CODING_STATE_DIR`), so your
  `~/.kiro` settings, agents, steering, hooks and MCP servers are not used. See below.
- The Kiro agent is written to that profile's `agents/ck-coding-<session>.json` and removed on exit.
  It holds no secret. A launch that was killed is cleaned up by the next one.
- Options that would replace the provider, model, configuration or approval mode are refused.

## Kiro MCP isolation

Kiro CLI 3.14.0 contacts the user's global and workspace MCP servers even when the session's agent
sets `includeMcpJson` to `false`. This was observed on both the V2 and V3 engines. Restricting
`tools` hid their tools in V3 but still started them. So `run kiro`:

- uses the pilot profile as `KIRO_HOME`, and checks with `kiro-cli agent list` that Kiro reads it;
- pins `--agent-engine v3`, and refuses `--v2`, `--v3`, `--classic` and `--legacy-ui`;
- runs only as an interactive session: `--no-interactive`, `--output-format` and piped or redirected
  input or output are refused ([why](../../docs/agentic-coding-plan-2026-12-25/KIRO-ENTERPRISE.md#headless-runs-not-supported-in-the-pilot));
- refuses to start if the profile, or a `.kiro/` directory between the working directory and the
  repository root, has an `mcp.json` with servers or an agent that mentions `mcpServers` or
  `includeMcpJson`;
- refuses a profile that is a symbolic link or lies inside `~/.kiro`, and Kiro older than 3.14.0.

Your default Kiro profile is not read for configuration or written, and no credential is copied.

**Sign-in.** On the tested Mac, Kiro was already signed in under the new profile. Kiro's
documentation says V3 keeps sign-ins in `KIRO_HOME`, so if it asks, sign in once with the command
`run kiro` prints:

```sh
KIRO_HOME=~/.ck-coding-connector/kiro-home kiro-cli login
```

The profile persists between sessions, including Kiro's history and its "Trust this workspace?"
answers. In a new directory Kiro starts no server, the gateway included, until you trust it.

**Limits.** Only 3.14.0 was exercised. Later versions are allowed, and could load servers from
somewhere new: run `python3 -B tests/smoke_kiro.py --control` after an update. The check runs at
launch, so a server added during a session, by you or by a tool you approve, is not caught.
Workspace hooks are not MCP servers and are not checked. Enterprise controls were not tested. This
configures a client the developer owns; the gateway must still enforce policy.

## Session close

Once a session ID is issued, the connector calls `POST /sessions/{id}/close` when the launch ends,
including a client failure, a failure to build the profile, Ctrl-C, SIGTERM and SIGHUP. The
client's exit status is kept. Unless the reply is `{"state":"revoked"}`, the connector names the
session and asks you to have an operator revoke it. It does not retry.

Nothing runs after SIGKILL, a crash or power loss, and a lost reply to `POST /sessions` leaves no
ID to close. Those credentials last until they expire or an operator revokes them. The next launch
removes the leftover files but does not close the old session.

Claude's background, subagent, web search and auto mode models are all set to the issued model.

The connector does not fall back: a missing gateway, a failed API call or a client error ends the
command with a message.

## Credentials

- The device token is stored in the login Keychain and is sent only to the control plane. The
  Keychain item trusts the Python interpreter that created it, so other scripts run with that
  interpreter by the same user can read it.
- The model key and MCP token are passed to the client in its environment. They are not written to
  files or arguments. The same user, and root, can inspect a process environment.
- Claude: tool subprocesses have the model key removed. They **can** read the MCP grant
  (`CK_CODING_MCP_BEARER`), because Claude blanks credential-looking names in MCP headers when
  the scrub is on.
- Codex: variables named `*KEY*`, `*TOKEN*` and `*SECRET*` are removed from tool subprocesses.
- Kiro: tool subprocesses may inherit `CK_CODING_MCP_TOKEN`; not verified either way.

These controls configure a client the developer owns. They are not a boundary against that
developer; the gateway must enforce policy and revocation.

## API use

All routes are under `/api/v1/govern/coding`.

| Call | Auth | Body |
|---|---|---|
| `POST /enrollments/exchange` | one-time code | `{code}` |
| `POST /devices/{id}/heartbeat` | device bearer | `{harnesses:[{harness,version}], applied_policy_version?}` |
| `POST /sessions` | device bearer | `{device_id, harness, version}` |
| `POST /sessions/{id}/close` | device bearer | `{}`, returns `{state}` |

Errors show a string `detail`, or `detail.code` and `detail.message` (for example
`route_refused_by_guardrail`). Other shapes are not printed.

No fields are added to the agreed bodies. The exchange body has no device name, so
`--device-name` is a local label. `base_url` is accepted with or without a trailing `/v1`.
Each launch sends a heartbeat before the session request and another with the new policy
version. There is no background heartbeat.

## Checks

```sh
python3 -B -m unittest discover -s tests -v                              # synthetic, loopback only
CK_CODING_LIVE_KEYCHAIN=1 python3 -B -m unittest discover -s tests       # adds a throwaway Keychain item
python3 -B tests/smoke_clients.py                                        # installed CLIs against a loopback stub
python3 -B tests/smoke_gateway.py                                        # Docker: LiteLLM v1.106.6, synthetic provider
python3 -B tests/smoke_kiro.py --control                                 # real Kiro session: which MCP servers it contacts
```

The smoke script passed with Claude Code 2.1.358 (`-p`) and codex-cli 0.180.0 (`exec`): route,
bearer headers, MCP tool listing and ignored repository settings. Kiro CLI 3.14.0 accepted the
agent file with `agent validate`. `smoke_kiro.py` passed with 3.14.0: a non-interactive session
contacted only the issued server and listed its tools. The model reply failed on the test account's
monthly usage limit, so no tool call from Kiro has been observed. The gateway smoke runs the `accept` model checks against a real
LiteLLM proxy.

## Needs live validation

None of this has run against a staging gateway or a real account.

- Streaming, tool round trips, interruption, policy denial and denial after revoke, per client.
- That the gateway's base URL serves `/v1/messages` and `/v1/responses` for the issued model.
  Claude Code warns that it does not recognise a custom model name and assumes a 1M context window.
- Interactive Claude and Codex in the empty configuration directory: first-run screens, and
  whether repository instruction files (`CLAUDE.md`, `AGENTS.md`) load.
- Kiro: a tool call from a real session against the deployed gateway, approval prompts, and that
  enterprise MCP controls permit the server. `${CK_CODING_MCP_TOKEN}` expanded correctly in the
  loopback run.
- Managed configuration: the connector refuses file-based Claude and Codex managed settings that
  set the provider. It cannot see MDM or server-delivered settings.
- The `SecKeychain` calls are deprecated by Apple, though they work on the tested macOS.

Docs used: [Claude environment variables](https://code.claude.com/docs/en/env-vars),
[Claude MCP](https://code.claude.com/docs/en/mcp),
[Codex advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced),
[Kiro agent configuration](https://kiro.dev/docs/custom-agents/configuration-reference/),
[Kiro MCP configuration](https://kiro.dev/docs/mcp/configuration/).
