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
./ck-coding forget                                     # local only; an operator revokes on the server
```

Create the enrollment code in the control plane while signed in. The code is read from a prompt
or stdin, never from an argument. `--api-url` must be https (http is accepted for loopback);
`/api/v1` is appended when missing. State is in `~/.ck-coding-connector/`
(`CK_CODING_STATE_DIR` overrides it).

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

## What a session changes

| | Claude Code | Codex CLI | Kiro CLI |
|---|---|---|---|
| Inference | gateway, Anthropic Messages | gateway, Responses | native Kiro, unchanged |
| Provider sign-in | inherited variables removed | inherited variables removed | your own, unchanged |
| Configuration | temporary `CLAUDE_CONFIG_DIR` | temporary `CODEX_HOME` | your own, plus one temporary agent |
| MCP | only the issued gateway, if any | only the issued gateway, if any | only the issued gateway (required) |

Your `~/.claude`, `~/.codex` and Kiro settings are never edited. Consequences:

- Claude and Codex sessions do not see your user settings, memory, plugins or MCP servers, and
  their history is deleted on exit, so they cannot be resumed.
- Claude is started with `--setting-sources user`, so repository settings (permissions, hooks,
  `env`) do not apply. They could otherwise redirect or read the session key.
- Codex treats the working tree as untrusted, so its `.codex/` layer does not load.
- The Kiro agent is written to `~/.kiro/agents/ck-coding-<session>.json` (or under `KIRO_HOME`)
  and removed on exit. It holds no secret. A launch that was killed is cleaned up by the next one.
- Options that would replace the provider, model, configuration or approval mode are refused.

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
```

The smoke script passed with Claude Code 2.1.358 (`-p`) and codex-cli 0.180.0 (`exec`): route,
bearer headers, MCP tool listing and ignored repository settings. Kiro CLI 3.14.0 accepted the
agent file with `agent validate`.

## Needs live validation

None of this has run against a staging gateway or a real account.

- Streaming, tool round trips, interruption, policy denial and denial after revoke, per client.
- That the gateway's base URL serves `/v1/messages` and `/v1/responses` for the issued model.
  Claude Code warns that it does not recognise a custom model name and assumes a 1M context window.
- Interactive Claude and Codex in the empty configuration directory: first-run screens, and
  whether repository instruction files (`CLAUDE.md`, `AGENTS.md`) load.
- Kiro: an actual session. Check that `${CK_CODING_MCP_TOKEN}` expands in the header (Kiro's
  documentation describes approving variables before expansion), that `--require-mcp-startup`
  stops on failure, and that enterprise MCP controls permit the server. Check which agent engine
  is used and that global hooks or steering do not weaken the control.
- Managed configuration: the connector refuses file-based Claude and Codex managed settings that
  set the provider. It cannot see MDM or server-delivered settings.
- The `SecKeychain` calls are deprecated by Apple, though they work on the tested macOS.

Docs used: [Claude environment variables](https://code.claude.com/docs/en/env-vars),
[Claude MCP](https://code.claude.com/docs/en/mcp),
[Codex advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced),
[Kiro agent configuration](https://kiro.dev/docs/custom-agents/configuration-reference/),
[Kiro MCP configuration](https://kiro.dev/docs/mcp/configuration/).
