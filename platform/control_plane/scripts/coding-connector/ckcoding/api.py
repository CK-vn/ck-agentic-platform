"""Client for the /govern/coding routes and validation of what they return."""
from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .errors import ConnectorError

USER_AGENT = "ck-coding-connector/0.1"
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}")
_CODE = re.compile(r"[A-Za-z0-9_.-]{1,80}")


def _has_space_or_control(value: str) -> bool:
    return any(c.isspace() or not c.isprintable() for c in value)


def check_url(url, label: str) -> str:
    """Accept https anywhere and http on loopback only; no userinfo, query or fragment."""
    if not isinstance(url, str) or _has_space_or_control(url):
        raise ConnectorError(f"{label} is missing or malformed.")
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise ConnectorError(f"{label} is missing or malformed.") from None
    if not host or not (parts.scheme == "https" or (parts.scheme == "http" and host in _LOOPBACK)):
        raise ConnectorError(f"{label} must be an https URL.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectorError(f"{label} must not carry credentials, a query or a fragment.")
    return url.rstrip("/")


def api_root(url: str) -> str:
    url = check_url(url, "--api-url")
    return url if url.endswith("/api/v1") else url + "/api/v1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward the Authorization header to the redirect target.
    def redirect_request(self, *args, **kwargs):
        return None


class Api:
    def __init__(self, root: str, token: str | None = None, timeout: float = 30):
        self.root, self._token, self._timeout = root, token, timeout
        handlers = [_NoRedirect()]
        if urlsplit(root).hostname in _LOOPBACK:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def post(self, path: str, body: dict, redact: tuple = (), timeout: float | None = None) -> dict:
        return self.send(f"{self.root}/govern/coding{path}", f"POST /govern/coding{path}", body,
                         redact=redact, timeout=timeout)

    def send(self, url: str, where: str, body: dict, headers: dict | None = None,
             redact: tuple = (), timeout: float | None = None) -> dict:
        """POST JSON with this client's bearer. `where` names the call in errors."""
        request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
            "Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT,
            **(headers or {})})
        if self._token:
            request.add_header("Authorization", f"Bearer {self._token}")
        try:
            with self._opener.open(request, timeout=timeout or self._timeout) as response:
                raw = response.read(1_000_000)
        except urllib.error.HTTPError as err:
            text, code = self._detail(err, redact)
            raise ConnectorError(f"{where} failed: HTTP {err.code}{text}", err.code, code) from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
            reason = getattr(err, "reason", err)
            raise ConnectorError(f"{where} could not reach the control plane: {reason}") from None
        try:
            payload = json.loads(raw or b"{}")
        except ValueError:
            raise ConnectorError(f"{where} did not return JSON. Check --api-url points at the API.") from None
        if not isinstance(payload, dict):
            raise ConnectorError(f"{where} returned an unexpected response shape.")
        return payload

    def _detail(self, err, redact: tuple) -> tuple:
        """(text to append to the message, the reply's detail.code or None)."""
        try:
            detail = json.loads(err.read(65536)).get("detail")
        except (ValueError, AttributeError, OSError, http.client.HTTPException):
            return "", None
        finally:
            err.close()
        # Validation errors echo the request body, so lists and other objects are never shown:
        # only a plain string, or a {code, message} object's code and message.
        code = None
        if isinstance(detail, dict):
            code, message = detail.get("code"), detail.get("message")
            if not isinstance(code, str) or not _CODE.fullmatch(code):
                return "", None
            detail = f"{code}: {message}" if isinstance(message, str) and message else code
        if not isinstance(detail, str):
            return "", None
        for secret in (self._token, *redact):
            if secret:
                detail = detail.replace(secret, "[redacted]")
        return " - " + "".join(c for c in detail if c.isprintable())[:300], code


def require_str(payload: dict, key: str, label: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value or _has_space_or_control(value):
        raise ConnectorError(f"The control plane did not issue {label}.")
    return value


def require_id(payload: dict, key: str) -> str:
    value = require_str(payload, key, key)
    if not _ID.fullmatch(value):
        raise ConnectorError(f"The control plane returned a malformed {key}.")
    return value


def parse_session(payload: dict, harness: str) -> dict:
    """Validate a POST /sessions response. Nothing is defaulted: a missing value fails the launch."""
    session = {
        "session_id": require_id(payload, "session_id"),
        "policy_version": payload.get("policy_version"),
        "model_route": payload.get("model_route"),
        "model_gateway": None,
        "mcp_gateway": None,
    }
    if session["policy_version"] in (None, ""):
        raise ConnectorError("The control plane did not report a policy_version for this session.")
    model = payload.get("model_gateway")
    mcp = payload.get("mcp_gateway")
    if harness == "kiro-cli":
        if mcp is None:
            raise ConnectorError("No mcp_gateway was issued, so there is no governed MCP control to launch Kiro with. "
                                 "Ask the pilot operator to configure the MCP integration.")
    else:
        if not isinstance(model, dict):
            raise ConnectorError(f"No model_gateway was issued for {harness}. The model integration is not configured "
                                 "for this pilot; the connector will not fall back to your own provider login.")
        name = require_str(model, "model", "model_gateway.model")
        if not _MODEL.fullmatch(name):
            raise ConnectorError("The control plane returned a malformed model name.")
        session["model_gateway"] = {
            "base_url": check_url(model.get("base_url"), "model_gateway.base_url"),
            "model": name,
            "api_key": require_str(model, "api_key", "model_gateway.api_key"),
        }
    if mcp is not None:
        if not isinstance(mcp, dict):
            raise ConnectorError("The control plane returned a malformed mcp_gateway.")
        session["mcp_gateway"] = {
            "url": check_url(mcp.get("url"), "mcp_gateway.url"),
            "token": require_str(mcp, "token", "mcp_gateway.token"),
        }
    return session
