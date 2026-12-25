"""FSI Foundry SSO — mints HMAC-signed handoff tokens for cross-app auth.

Every token now carries an `aud`. Generic FSI app tokens get `aud="fsi-app"` and keep
their old reach (VIEWER+, per-app ACLs live inside the app; existing FSI edges ignore
`aud`). Secure vendor admin consoles (LiteLLM, Langfuse) accept ONLY their own audience,
which is minted for ADMIN actors with a verified identity. That token only opens the
edge gate in front of the vendor's own login page; no shared admin session is created
anywhere in this flow. Each audience is signed with its own key (core/edge_signing.py).
"""

import base64
import hashlib
import hmac
import json
import logging
import time

from typing import Any, Dict, List, Mapping, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from core import edge_signing
from core.rbac import Role, _decode_jwt, _extract_role
from secure import vendor_consoles
from secure.access import authorize_secure_command, principal_from_request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/fsi", tags=["fsi-sso"])

# Handoff token lifetime — matches the ava_session cookie Max-Age set by
# each FSI app's CloudFront Function so the two expire together.
TOKEN_TTL_SECONDS = 3600

#: Audience of a generic FSI Foundry app handoff.
FSI_APP_AUDIENCE = edge_signing.FSI_APP
#: Secure vendor admin console audiences. Each edge accepts exactly its own.
VENDOR_ADMIN_AUDIENCES = frozenset({edge_signing.LITELLM, edge_signing.LANGFUSE})


class SignAppTokenRequest(BaseModel):
    audience: Optional[str] = None


class SignAppTokenResponse(BaseModel):
    token: str
    expires_at: int


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _mint_handoff_token(sub: str, email: str, audience: str = FSI_APP_AUDIENCE,
                        ttl: int = TOKEN_TTL_SECONDS) -> tuple[str, int]:
    """Build header.payload.signature triple. Same shape as JWT, HS256 alg."""
    now = int(time.time())
    exp = now + ttl
    header = {"alg": "HS256", "typ": "AVA"}
    payload = {"sub": sub, "email": email, "aud": audience, "iat": now, "exp": exp}
    header_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    sig = hmac.new(
        edge_signing.signing_key(audience).encode(),
        signing_input,
        hashlib.sha256,
    ).digest()
    return f"{header_b64}.{payload_b64}.{_b64u(sig)}", exp


@router.post("/sign-app-token", response_model=SignAppTokenResponse)
async def sign_app_token(request: Request, body: Optional[SignAppTokenRequest] = None) -> SignAppTokenResponse:
    """
    Mint an HMAC-signed handoff token for opening an FSI Foundry app.

    Real Cognito RS256 verification happens here (via _decode_jwt against
    the Cognito JWKS). Only after that succeeds do we HMAC-sign the handoff
    token that the FSI app's edge will verify. Any authenticated user
    (VIEWER+) may request a token; per-app ACLs live inside the FSI app.
    """
    audience = (body.audience if body else None) or FSI_APP_AUDIENCE
    if audience != FSI_APP_AUDIENCE and audience not in VENDOR_ADMIN_AUDIENCES:
        raise HTTPException(status_code=400, detail="Unknown handoff audience")
    if not edge_signing.signing_key(audience):
        raise HTTPException(
            status_code=503,
            detail=f"Sign-in for '{audience}' is not configured: it needs a signing key of its own",
        )

    if audience in VENDOR_ADMIN_AUDIENCES:
        actor = authorize_secure_command(principal_from_request(request), "vendor_admin.handoff", audience)
        token, exp = _mint_handoff_token(actor.sub, actor.email or "unknown@ava", audience)
        return SignAppTokenResponse(token=token, expires_at=exp)

    role = _extract_role(request)
    if role < Role.VIEWER:
        raise HTTPException(status_code=403, detail="Not authorized")

    # Pull sub + email from the caller's Cognito id_token for traceability.
    sub, email = "unknown", "unknown@ava"
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            claims = _decode_jwt(auth.split(" ", 1)[1])
            sub = claims.get("sub", sub)
            email = claims.get("email", email)
        except Exception:
            # _extract_role already gated on role — dev-mode fall-through
            # returns defaults which is fine for the handoff payload.
            pass

    token, exp = _mint_handoff_token(sub, email)
    return SignAppTokenResponse(token=token, expires_at=exp)


def _deployment_records() -> List[Mapping[str, Any]]:
    """Every gateway and foundation deployment record, paged to the end (or it raises)."""
    from core import aws_clients, region_config
    from core.config import settings
    from secure.registry import AwsDeploymentSource

    table = aws_clients.resource("dynamodb", region_config.table_region("DEPLOYMENTS")).Table(settings.DEPLOYMENTS_TABLE_NAME)
    source = AwsDeploymentSource(table)
    return source.list_gateway_records() + source.list_foundation_records()


# SYNC ON PURPOSE: this handler blocks on DynamoDB and on one request per console, so it is `def`.
@router.get("/vendor-consoles")
def list_vendor_consoles(request: Request) -> Dict[str, Any]:
    """ADMIN. Each deployed LiteLLM and Langfuse console, and whether its gate accepts our sign-in.

    Reads only. A console that is not `ready` would send the admin to the platform's home page or
    past no gate at all, so the UI does not open it (see `secure.vendor_consoles`).
    """
    actor = authorize_secure_command(principal_from_request(request), "vendor_admin.handoff", "vendor-consoles")
    try:
        records = _deployment_records()
    except Exception as exc:  # noqa: BLE001 - an unreadable table is not "no consoles"
        logger.error("deployment records could not be read: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail={
            "code": "deployments_unavailable", "message": "The deployment records could not be read."}) from None

    def mint(audience: str, ttl: int) -> str:
        return _mint_handoff_token(actor.sub, actor.email or "unknown@ava", audience, ttl)[0]

    return {"items": vendor_consoles.list_consoles(records, mint)}
