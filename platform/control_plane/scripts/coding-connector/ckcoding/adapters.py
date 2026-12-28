"""Per-client launch plans.

Each adapter turns an issued session into (argv, env, files). Credentials go in
env only; files and argv refer to them by variable name.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ConnectorError

BINARIES = {"claude-code": "claude", "codex-cli": "codex", "kiro-cli": "kiro-cli"}
MODEL_KEY_VAR = "CK_CODING_GATEWAY_KEY"
MCP_TOKEN_VAR = "CK_CODING_MCP_TOKEN"
# Claude Code, with the subprocess scrub on, expands credential-looking names to nothing in MCP
# headers. The scrub is kept for the model key, so the scoped MCP grant gets a neutral name.
CLAUDE_MCP_VAR = "CK_CODING_MCP_BEARER"
MCP_SERVER = "ck-gateway"

# Inherited variables that carry provider credentials, endpoints or client configuration.
_STRIP_PREFIXES = ("ANTHROPIC_", "CLAUDE_", "OPENAI_", "AZURE_OPENAI_", "CODEX_", "CK_CODING_")
_STRIP_NAMES = {"CLAUDECODE", "AWS_BEARER_TOKEN_BEDROCK", "NODE_TLS_REJECT_UNAUTHORIZED"}

# Client options that would replace the governed provider, model, configuration or approval mode.
_BLOCKED = {
    "claude-code": {"--settings", "--setting-sources", "--mcp-config", "--strict-mcp-config", "--model",
                    "--fallback-model", "--bare", "--safe-mode", "--cloud", "--environment", "--teleport",
                    "--remote-control", "--bg", "--background", "--debug", "-d", "--debug-file",
                    "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
                    "--permission-mode", "--plugin-dir", "--plugin-url"},
    "codex-cli": {"-c", "--config", "-m", "--model", "-p", "--profile", "--oss", "--local-provider",
                  "--remote", "--remote-auth-token-env", "--cloud", "--env", "--enable", "-C", "--cd", "--worktree",
                  "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust"},
    "kiro-cli": {"--agent", "--cloud", "--repo", "-a", "--trust-all-tools", "--trust-tools",
                 "--trust-workspace", "--workspace-trust",
                 "--agent-engine", "--v2", "--v3", "--classic", "--legacy-ui"},
}
# The oldest version whose MCP loading was observed with a separate KIRO_HOME.
_MIN_VERSION = {"kiro-cli": (3, 14, 0)}
# Claude reads "-p" as --print, so only Codex treats an attached value (-mfoo) as the short option.
_ATTACHED = {"codex-cli": {"-c", "-m", "-p", "-C"}}
# Management subcommands that act outside a governed coding session.
_BLOCKED_COMMANDS = {
    "claude-code": {"auth", "setup-token", "update", "upgrade", "install", "mcp", "plugin", "plugins",
                    "gateway", "import", "agents", "attach", "respawn", "ultrareview"},
    "codex-cli": {"login", "logout", "update", "mcp", "plugin", "app", "app-server", "remote-control",
                  "exec-server", "agents", "queue"},
    "kiro-cli": set(),
}


@dataclass
class Plan:
    argv: list
    env: dict
    files: dict = field(default_factory=dict)  # Path -> text, written 0600 and removed after the run


def _bundles_trust_all(arg: str) -> bool:
    """Kiro accepts bundled short flags, so -ra is --resume --trust-all-tools."""
    if not arg.startswith("-") or arg.startswith("--"):
        return False
    for flag in arg[1:]:
        if flag == "a":
            return True
        if flag in "dfw=":  # these take the rest of the argument as their value
            return False
    return False


def at_terminal() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):  # a missing or closed stream
        return False


# Headless Kiro 3.14.0 trusts the workspace without asking, and --workspace-trust untrusted
# also withholds the MCP server of the connector's own agent. Neither is a governed session.
_HEADLESS = {"--no-interactive", "--output-format"}
_INTERACTIVE_ONLY = ("Governed Kiro runs only as an interactive session; headless runs are not supported yet. "
                     "Run `ck-coding run kiro` in a terminal, without --no-interactive or --output-format, "
                     "and without piping or redirecting its input or output.")


def check_args(harness: str, args: list) -> None:
    blocked = _BLOCKED[harness]
    for index, arg in enumerate(args):
        if arg == "--":
            break
        name = arg.split("=", 1)[0]
        if harness == "kiro-cli" and name in _HEADLESS:
            raise ConnectorError(_INTERACTIVE_ONLY)
        attached = arg[:2] if len(arg) > 2 and arg[:2] in _ATTACHED.get(harness, ()) else None
        if name in blocked or attached or (harness == "kiro-cli" and _bundles_trust_all(arg)):
            raise ConnectorError(f"'{attached or name}' would override the governed configuration and is not allowed.")
        if index == 0 and arg in _BLOCKED_COMMANDS[harness]:
            raise ConnectorError(f"'{arg}' is a client management command; run it with the client directly.")
    if harness == "kiro-cli" and not at_terminal():
        raise ConnectorError(_INTERACTIVE_ONLY)


def check_version(harness: str, version: str) -> None:
    minimum = _MIN_VERSION.get(harness)
    if minimum and tuple(int(part) for part in re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups()) < minimum:
        raise ConnectorError(f"{BINARIES[harness]} {version} is older than {'.'.join(map(str, minimum))}, "
                             "the first version checked for MCP isolation. Update it.")


def _declares_mcp(path: Path) -> bool:
    """Whether a workspace file could make Kiro start a server. Unreadable counts as yes."""
    try:
        text = path.read_text()
        if path.name == "mcp.json":
            config = json.loads(text)
            return bool(config.get("mcpServers") or config.get("powers", {}).get("mcpServers"))
    except (OSError, ValueError, AttributeError):
        return True
    return "mcpServers" in text or "includeMcpJson" in text


def check_mcp_sources(harness: str, cwd: Path, env: dict) -> None:
    """Refuse a Kiro launch where the project or the connector's Kiro home configures MCP servers."""
    if harness != "kiro-cli":
        return
    profile = kiro_profile(env)
    check_profile_location(env)
    agents = [path for path in [*profile.glob("agents/**/*.json"), *profile.glob("agents/**/*.md")]
              if not path.name.startswith("ck-coding-")]  # other live connector sessions
    _refuse_mcp([*profile.glob("**/mcp.json"), *agents])
    ancestors = [cwd, *cwd.parents]
    root = next((index for index, directory in enumerate(ancestors) if (directory / ".git").exists()), 0)
    for directory in ancestors[:root + 1]:
        kiro = directory / ".kiro"
        agents = [*kiro.glob("agents/**/*.json"), *kiro.glob("agents/**/*.md")]
        _refuse_mcp([kiro / "settings" / "mcp.json", *agents])


def _refuse_mcp(paths: list) -> None:
    for path in paths:
        if path.exists() and _declares_mcp(path):
            raise ConnectorError(f"{path} configures MCP servers, which Kiro would run beside the governed "
                                 "gateway. Remove them, or start from a directory without them.")


def check_profile_location(env: dict) -> None:
    """The connector writes into its profile, so it must not lead into another Kiro configuration."""
    path = state_dir(env) / "kiro-home"
    user = Path(os.path.realpath(Path(env.get("HOME") or os.path.expanduser("~")) / ".kiro"))
    profile = kiro_profile(env)
    if any(p.is_symlink() for p in (path, path / "agents", path / "settings")) or user in (profile, *profile.parents):
        raise ConnectorError(f"The Kiro pilot profile {path} is a link to, or inside, another configuration. "
                             "Remove the link, or set CK_CODING_STATE_DIR elsewhere.")


def check_kiro_home(binary: str, env: dict) -> None:
    """Require that this Kiro build reads its global configuration from KIRO_HOME. Starts no server."""
    profile = kiro_profile(env)
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        result = subprocess.run([binary, "agent", "list"], capture_output=True, text=True, timeout=30,
                                env={**isolated_env(env), "KIRO_HOME": str(profile)})
    except (OSError, subprocess.SubprocessError):
        result = None
    if result and result.returncode and "not logged in" in result.stdout + result.stderr:
        raise ConnectorError("Kiro is not signed in, so it was not started. Sign in with the pilot account: "
                             f"KIRO_HOME={shlex.quote(str(profile))} {shlex.quote(binary)} login")
    if not result or result.returncode or str(profile / "agents") not in result.stdout + result.stderr:
        raise ConnectorError(f"{binary} did not report {profile} as its Kiro home, so the user's MCP servers "
                             "cannot be kept out. Kiro was not started.")


def isolated_env(parent: dict) -> dict:
    return {k: v for k, v in parent.items() if not k.startswith(_STRIP_PREFIXES) and k not in _STRIP_NAMES}


def _toml(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)  # a JSON string is a valid TOML basic string


def project_dirs(cwd: Path) -> list:
    """The working directory, its ancestors and, in a linked worktree, the main checkout."""
    found = [cwd, *cwd.parents]
    for directory in list(found):
        pointer = directory / ".git"
        if not pointer.is_file():
            continue
        try:
            gitdir = (directory / pointer.read_text().split("gitdir:", 1)[1].strip()).resolve()
        except (OSError, IndexError):
            continue
        if gitdir.parent.name == "worktrees":  # <main>/.git/worktrees/<name>
            found.append(gitdir.parents[2])
    return found


def claude_plan(binary: str, session: dict, home: Path, args: list, parent: dict) -> Plan:
    gateway = session["model_gateway"]
    base = gateway["base_url"]
    base = base[:-3] if base.endswith("/v1") else base  # Claude Code appends /v1/messages itself
    model = gateway["model"]
    pinned = {
        "ANTHROPIC_BASE_URL": base,
        "ANTHROPIC_MODEL": model,
        "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
        "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,  # also the background model
        "ANTHROPIC_SMALL_FAST_MODEL": model,  # deprecated name for the background model
        "ANTHROPIC_DEFAULT_FABLE_MODEL": model,
        "ANTHROPIC_DEFAULT_MODEL": model,
        "CLAUDE_CODE_AUTO_MODE_MODEL": model,
        "CLAUDE_CODE_WEB_SEARCH_MODEL": model,
        "CLAUDE_CODE_SUBAGENT_MODEL": model,
        "CLAUDE_CODE_SUBAGENT_MODEL_FORCE": "1",
        "CLAUDE_CODE_USE_BEDROCK": "0",
        "CLAUDE_CODE_USE_VERTEX": "0",
        "CLAUDE_CODE_USE_FOUNDRY": "0",
        "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }
    env = isolated_env(parent)
    env.update(pinned)
    env["CLAUDE_CONFIG_DIR"] = str(home)
    env["ANTHROPIC_AUTH_TOKEN"] = gateway["api_key"]
    servers = {}
    mcp = session["mcp_gateway"]
    if mcp:
        env[CLAUDE_MCP_VAR] = mcp["token"]
        servers[MCP_SERVER] = {"type": "http", "url": mcp["url"],
                               "headers": {"Authorization": "Bearer ${%s}" % CLAUDE_MCP_VAR}}
    settings = home / "settings-override.json"
    mcp_file = home / "mcp.json"
    # "user" resolves to the empty isolated directory. Repository settings are left out because
    # their env, hooks and apiKeyHelper could read or redirect the session credential.
    argv = [binary, "--setting-sources", "user", "--settings", str(settings),
            "--strict-mcp-config", "--mcp-config", str(mcp_file), *args]
    return Plan(argv, env, {settings: json.dumps({"env": pinned}), mcp_file: json.dumps({"mcpServers": servers})})


def codex_plan(binary: str, session: dict, home: Path, args: list, parent: dict) -> Plan:
    gateway = session["model_gateway"]
    base = gateway["base_url"]
    base = base if base.endswith("/v1") else base + "/v1"  # Codex appends /responses
    lines = [
        f"model = {_toml(gateway['model'])}",
        'model_provider = "ck_gateway"',
        "check_for_update_on_startup = false",
        'web_search = "disabled"',
        "",
        "[model_providers.ck_gateway]",
        'name = "CK governed gateway"',
        f"base_url = {_toml(base)}",
        f"env_key = {_toml(MODEL_KEY_VAR)}",
        'wire_api = "responses"',
        "requires_openai_auth = false",
        "supports_websockets = false",
        "",
        "[shell_environment_policy]",
        "ignore_default_excludes = false",  # drops *KEY*, *SECRET*, *TOKEN* from tool subprocesses
        "",
        "[history]",
        'persistence = "none"',
        "",
        "[analytics]",
        "enabled = false",
    ]
    # A trusted repository's .codex/config.toml could add an MCP server that is sent the session key,
    # or let tool subprocesses inherit it. An explicit entry also suppresses the trust prompt.
    for directory in project_dirs(Path.cwd().resolve()):
        lines += ["", f"[projects.{_toml(str(directory))}]", 'trust_level = "untrusted"']
    env = isolated_env(parent)
    env["CODEX_HOME"] = str(home)
    env[MODEL_KEY_VAR] = gateway["api_key"]
    mcp = session["mcp_gateway"]
    if mcp:
        env[MCP_TOKEN_VAR] = mcp["token"]
        lines += ["", f"[mcp_servers.{MCP_SERVER}]", f"url = {_toml(mcp['url'])}",
                  f"bearer_token_env_var = {_toml(MCP_TOKEN_VAR)}", "required = true"]
    # A shared background server would outlive the session and keep its credential.
    daemonless = [] if args and args[0] in ("exec", "e", "review") else ["--no-daemon"]
    return Plan([binary, *daemonless, *args], env, {home / "config.toml": "\n".join(lines) + "\n"})


def state_dir(env: dict) -> Path:
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    return Path(env.get("CK_CODING_STATE_DIR") or home / ".ck-coding-connector")


def kiro_profile(env: dict) -> Path:
    """The connector's own Kiro home. Kiro ignores a relative KIRO_HOME, so it is made absolute."""
    return Path(os.path.realpath(state_dir(env) / "kiro-home"))


def kiro_plan(binary: str, session: dict, home: Path, args: list, parent: dict) -> Plan:
    """Native Kiro inference in the connector's Kiro home, plus a throwaway agent for this session.

    Kiro 3.14.0 starts the global and workspace MCP servers even with includeMcpJson false, on both
    engines. A separate KIRO_HOME leaves the user's global ones out; check_mcp_sources refuses any
    defined in that home or the project. The engine is pinned because V2 cannot load this agent and
    starts the configured servers anyway.
    """
    mcp = session["mcp_gateway"]
    name = f"ck-coding-{session['session_id']}"
    agent = {
        "name": name,
        "description": "Temporary governed session created by ck-coding. Safe to delete.",
        "tools": ["*"],
        "includeMcpJson": False,
        "includePowers": False,
        "mcpServers": {MCP_SERVER: {"url": mcp["url"],
                                    "headers": {"Authorization": "Bearer ${%s}" % MCP_TOKEN_VAR}}},
    }
    # Without a stored login Kiro would sign in with an inherited API key, as whichever account owns it.
    env = {k: v for k, v in parent.items() if not k.startswith("CK_CODING_") and k != "KIRO_API_KEY"}
    env[MCP_TOKEN_VAR] = mcp["token"]
    profile = kiro_profile(parent)
    env["KIRO_HOME"] = str(profile)
    argv = [binary, "chat", "--agent-engine", "v3", "--agent", name, "--require-mcp-startup", *args]
    return Plan(argv, env, {profile / "agents" / f"{name}.json": json.dumps(agent, indent=2)})


PLANNERS = {"claude-code": claude_plan, "codex-cli": codex_plan, "kiro-cli": kiro_plan}

# Machine-wide configuration outranks anything the connector sets: (path, markers that conflict).
MANAGED_FILES = {
    "claude-code": (Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                    ("ANTHROPIC_", "apiKeyHelper", "CLAUDE_CODE_USE_")),
    "codex-cli": (Path("/etc/codex/managed_config.toml"), ("model_provider", "openai_base_url")),
}


def check_managed(harness: str, managed=None) -> None:
    entry = (MANAGED_FILES if managed is None else managed).get(harness)
    if not entry or not entry[0].exists():
        return
    path, markers = entry
    try:
        text = path.read_text(errors="replace")
    except OSError:
        raise ConnectorError(f"Cannot read managed configuration {path}; refusing to assume it is harmless.") from None
    if any(marker in text for marker in markers):
        raise ConnectorError(f"Managed configuration {path} sets the provider or credential and would override "
                             "the governed session. Ask your device administrator.")
