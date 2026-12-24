"""Which key signs for which edge gate (review finding L6)."""

from __future__ import annotations

from core.config import settings

FSI_APP = "fsi-app"
LANGFUSE = "langfuse-admin"
LITELLM = "litellm-admin"

_SETTING = {
    FSI_APP: "FSI_APP_SIGNING_SECRET",
    LANGFUSE: "LANGFUSE_EDGE_SIGNING_SECRET",
    LITELLM: "LITELLM_EDGE_SIGNING_SECRET",
}


def signing_key(audience: str) -> str:
    """The key of one audience, or "" when it must not be signed for.

    A key that is configured twice counts as missing for the consoles: a template build holds the
    FSI app key, and a gate that accepts it is open to every template."""
    key = getattr(settings, _SETTING[audience]) or ""
    others = {getattr(settings, name) for a, name in _SETTING.items() if a != audience}
    return "" if audience != FSI_APP and key in others else key
