"""CK protected readiness: what THIS LiteLLM worker is enforcing right now (PR-03).

    GET /ck/protected-readiness?nonce=<32 hex>        Authorization: Bearer <master key>

    {"nonce", "task_arn", "guardrail_id", "guardrail_version", "guardrail_revision",
     "mode", "protocols", "config_sha256"}

The control plane admits a bank coding session only while every serving task answers this
for the approved tuple (secure/protected_routes.py, which rejects any extra field). It is
not a health probe: each field is read from the running process, and anything that cannot
be established is an error, never a default.

* config_sha256: the config file bytes LiteLLM itself read in this worker. A later read of
  other bytes leaves the process in a mixed state, so it answers 503 until restarted.
* guardrail_*, mode: the one mandatory guardrail instance registered in `litellm.callbacks`,
  which must still equal the binding written in those bytes.
* protocols: derived from the call types that loaded guardrail module accepts.
* task_arn: the ECS task metadata endpoint of this task.

Wiring (both in the image): this file in the proxy's site-packages, so the worker can import
it, and LITELLM_WORKER_STARTUP_HOOKS=ck_protected_readiness:install. Pinned v1.106.6 runs the
hook in every worker before it loads the config. Nothing here logs a request, a credential or
a value it read: a caller without the master key is refused before LiteLLM's authentication
would log it, and the access log keeps this route without its query.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

import litellm
import yaml
from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from litellm.proxy import proxy_server
from litellm.proxy.auth.user_api_key_auth import user_api_key_auth

PATH = "/ck/protected-readiness"
GUARDRAIL_MODULE, GUARDRAIL_CLASS = "ck_secure_guardrails", "CKSecureBedrockGuardrail"
#: (protocol ID the control plane knows, LiteLLM call type the mandatory guardrail must accept)
PROTOCOL_CALL_TYPES = (("anthropic_messages", "anthropic_messages"), ("openai_responses", "aresponses"))
METADATA_HOST = "169.254.170.2"  # the link-local ECS task metadata endpoint, v4
METADATA_TIMEOUT_S = 1.0  # the control plane gives the whole readback 2s
METADATA_MAX_BYTES = 64 * 1024
_NONCE = re.compile(r"[0-9a-f]{32}")
_TASK_ARN = re.compile(r"arn:aws(?:-cn|-us-gov)?:ecs:[a-z0-9-]+:\d{12}:task/(?:[A-Za-z0-9_-]+/)?[A-Za-z0-9]+")

#: (guardrail id, published version, binding revision, mode)
Binding = Tuple[Any, Any, Any, Any]


class _LoadedConfig:
    """What this worker read at boot."""

    def __init__(self) -> None:
        self.digest: Optional[str] = None
        self.binding: Optional[Binding] = None
        self.changed = False
        self.metadata_url: Optional[str] = None

    def record(self, raw: Optional[bytes]) -> None:
        if raw is None:
            self.changed = True
        elif self.digest is None:
            self.digest, self.binding = hashlib.sha256(raw).hexdigest(), _binding_in(raw)
        elif hashlib.sha256(raw).hexdigest() != self.digest:
            self.changed = True


_loaded = _LoadedConfig()
_installed = False


def install() -> None:
    """The worker startup hook: record what LiteLLM reads, then serve the route."""
    global _installed
    if _installed:
        return
    # Taken now: a config's `environment_variables` may rewrite the environment later.
    _loaded.metadata_url = os.environ.get("ECS_CONTAINER_METADATA_URI_V4")
    read_config = proxy_server.ProxyConfig._get_config_from_file

    async def recording_read(self: Any, config_file_path: Optional[str] = None) -> dict:
        path = config_file_path or proxy_server.user_config_file_path
        before = _read_bytes(path)
        config = await read_config(self, config_file_path=config_file_path)
        # Unchanged across the parse, so these are the bytes that were parsed.
        _loaded.record(before if before == _read_bytes(path) else None)
        return config

    proxy_server.ProxyConfig._get_config_from_file = recording_read
    logging.getLogger("uvicorn.access").addFilter(_drop_query)
    # In this order: LiteLLM's authentication only ever sees the master key on this route.
    proxy_server.app.add_api_route(PATH, protected_readiness, methods=["GET"], include_in_schema=False,
                                   dependencies=[Depends(_require_master_key), Depends(user_api_key_auth)])
    _installed = True


async def protected_readiness(request: Request) -> JSONResponse:
    params = request.query_params.multi_items()
    if len(params) != 1 or params[0][0] != "nonce" or not _NONCE.fullmatch(params[0][1]):
        raise _refuse(400, "ck_readiness_invalid_request")
    if _loaded.changed or _loaded.digest is None or _loaded.binding is None:
        raise _refuse(503, "ck_readiness_config_unavailable")
    guardrail = _live_guardrail()
    if guardrail is None:
        raise _refuse(503, "ck_readiness_guardrail_unavailable")
    (guardrail_id, version, revision, mode), protocols = guardrail
    try:
        task_arn = await asyncio.wait_for(asyncio.to_thread(_task_arn, _loaded.metadata_url),
                                          METADATA_TIMEOUT_S * 1.5)
    except asyncio.TimeoutError:
        task_arn = None
    if task_arn is None:
        raise _refuse(503, "ck_readiness_task_identity_unavailable")
    return JSONResponse(
        {"nonce": params[0][1], "task_arn": task_arn, "guardrail_id": guardrail_id,
         "guardrail_version": int(version), "guardrail_revision": revision, "mode": mode,
         "protocols": protocols, "config_sha256": _loaded.digest},
        headers={"Cache-Control": "no-store"})


def _refuse(status: int, code: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code})


async def _require_master_key(request: Request) -> None:
    """Ahead of LiteLLM's own authentication, which admits any valid key (and, on a proxy
    with no master key, anybody): only the integration master credential reads this."""
    master = proxy_server.master_key
    if not isinstance(master, str) or not master:
        raise _refuse(503, "ck_readiness_auth_unavailable")
    presented = request.headers.get("authorization")
    if presented is None:
        raise _refuse(401, "ck_readiness_unauthenticated")
    if not secrets.compare_digest(presented.encode(), f"Bearer {master}".encode()):
        raise _refuse(403, "ck_readiness_forbidden")


def _drop_query(record: logging.LogRecord) -> bool:
    """uvicorn.access args are (client, method, path with query, HTTP version, status)."""
    args = record.args
    if isinstance(args, tuple) and len(args) == 5:
        path = str(args[2]).partition("?")[0]
        if path.endswith(PATH):
            record.args = (*args[:2], path, *args[3:])
    return True


def _read_bytes(path: Optional[str]) -> Optional[bytes]:
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _binding_in(raw: bytes) -> Optional[Binding]:
    """The single mandatory guardrail block of these bytes. None with `include`, which
    loads settings from files the hash does not cover."""
    try:
        config = yaml.safe_load(raw)
        if not isinstance(config, dict) or "include" in config:
            return None
        blocks = [g["litellm_params"] for g in config["guardrails"]]
        mine = [p for p in blocks if p["guardrail"] == f"{GUARDRAIL_MODULE}.{GUARDRAIL_CLASS}"]
        if len(mine) != 1:
            return None
        return (mine[0]["guardrailIdentifier"], mine[0]["guardrailVersion"],
                mine[0]["ck_binding_revision"], mine[0]["ck_mode"])
    except (yaml.YAMLError, KeyError, TypeError):
        return None


def _live_guardrail() -> Optional[Tuple[Binding, List[str]]]:
    # LiteLLM executes the module from the config directory without registering it in
    # sys.modules, so the class is matched by name and its globals are read through it.
    found = [c for c in litellm.callbacks
             if (type(c).__module__, type(c).__qualname__) == (GUARDRAIL_MODULE, GUARDRAIL_CLASS)]
    if len(found) != 1 or found[0].default_on is not True:
        return None
    guardrail = found[0]
    binding = (guardrail.guardrailIdentifier, guardrail.guardrailVersion,
               guardrail.ck_binding_revision, guardrail.ck_mode)
    accepted = type(guardrail).async_pre_call_hook.__globals__.get("SUPPORTED_CALL_TYPES") or ()
    protocols = [protocol for protocol, call_type in PROTOCOL_CALL_TYPES if call_type in accepted]
    if binding != _loaded.binding or not protocols:
        return None
    return binding, protocols


def _task_arn(url: Optional[str]) -> Optional[str]:
    # http.client: no proxy from the environment and no redirect is ever followed.
    try:
        parts = urlsplit(url or "")
        if parts.scheme != "http" or parts.hostname != METADATA_HOST:
            return None
        connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=METADATA_TIMEOUT_S)
        try:
            connection.request("GET", parts.path.rstrip("/") + "/task")
            response = connection.getresponse()
            if response.status != 200:
                return None
            raw = response.read(METADATA_MAX_BYTES + 1)
        finally:
            connection.close()
        if len(raw) > METADATA_MAX_BYTES:
            return None
        arn = json.loads(raw)["TaskARN"]
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        return None
    return arn if isinstance(arn, str) and _TASK_ARN.fullmatch(arn) else None
