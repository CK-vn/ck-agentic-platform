"""Secure command authorization: one verified actor, one action table.

`authorize_secure_command(principal, action, integration_id)` is the gate every Secure
side effect calls. The actor comes from the VERIFIED Cognito JWT (`core.rbac._decode_jwt`),
never from a client-supplied header. The dev-auth bypass still works locally, but the
actor it yields is marked `verified=False`, and outside dev auth an unverified actor is
refused outright.

Unknown actions are denied: a typo in an action name must fail closed, not fall through
to the VIEWER floor.

No `secure/__init__.py` on purpose: lane D owns the package marker and the shared
contracts. This module imports only `core.rbac`, which exists today.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Optional

from fastapi import HTTPException, Request

from core.rbac import Role, _decode_jwt, _extract_role, _is_dev_auth_allowed


@dataclass(frozen=True)
class AuthorizedActor:
    """Who is acting, at which role, and whether a verified token says so."""

    sub: str
    email: Optional[str]
    role: Role
    verified: bool
    action: Optional[str] = None
    integration_id: Optional[str] = None


#: Minimum role per Secure action. Absent = denied.
SECURE_ACTIONS: dict[str, Role] = {
    # Read the CK connection/status view of a vendor console (no vendor session).
    "connection.read": Role.VIEWER,
    # Sanitized gateway config/key metadata.
    "gateway.config.read": Role.VIEWER,
    # Send a test completion with the caller's own scoped virtual key.
    "gateway.inference.test": Role.OPERATOR,
    # Write-only deployment secret input (for example the LiteLLM master key typed into
    # the deploy form). OPERATOR because creating a deployment is OPERATOR.
    "deployment.secret_input.store": Role.OPERATOR,
    # Confidential IdP client secret. Identity changes how people sign in.
    "identity.secret.store": Role.ADMIN,
    # Edge gate pass for a vendor admin console. It opens the vendor's own login page,
    # never a shared admin session.
    "vendor_admin.handoff": Role.ADMIN,
}


def principal_from_request(request: Request) -> AuthorizedActor:
    """The caller as an unbound actor. Raises 401 when no identity can be established."""
    role = _extract_role(request)  # raises 401 outside dev auth
    claims: dict = {}
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            claims = _decode_jwt(auth.split(" ", 1)[1])
        except Exception:
            claims = {}
    sub = claims.get("sub")
    if sub:
        email = claims.get("email")
        return AuthorizedActor(sub=str(sub), email=str(email) if email else None, role=role, verified=True)
    if _is_dev_auth_allowed():
        header = request.headers.get("x-user-email")
        return AuthorizedActor(
            sub="dev-auth",
            email=f"{header} (dev-auth, unverified)" if header else None,
            role=role,
            verified=False,
        )
    raise HTTPException(status_code=401, detail="Verified identity required")


def authorize_secure_command(
    principal: AuthorizedActor, action: str, integration_id: Optional[str] = None
) -> AuthorizedActor:
    """Bind `principal` to `action`, or raise 401/403."""
    min_role = SECURE_ACTIONS.get(action)
    if min_role is None:
        raise HTTPException(status_code=403, detail=f"Unknown Secure action: {action}")
    if not principal.verified and not _is_dev_auth_allowed():
        raise HTTPException(status_code=401, detail="Verified identity required")
    if principal.role < min_role:
        raise HTTPException(status_code=403, detail=f"Requires {min_role.name.lower()} role or higher")
    return replace(principal, action=action, integration_id=integration_id)
