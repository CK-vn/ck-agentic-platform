"""The one rule for a link the platform hands to a browser.

Build outputs are written by the code that was built, so they are untrusted. Only a plain
https URL may be opened: no other scheme, no userinfo, and no character a URL parser could
silently strip or reinterpret. `frontend/src/lib/safeUrl.ts` applies the same rule.
"""

from __future__ import annotations

import unicodedata
from typing import Any
from urllib.parse import urlsplit


def safe_https_url(value: Any) -> str:
    """`value` unchanged when it is safe to open, otherwise ""."""
    if not isinstance(value, str) or not value[:8].lower() == "https://" or "\\" in value:
        return ""
    # C* = control, format (bidi overrides), unassigned; Z* = every kind of space.
    if any(unicodedata.category(c)[0] in "CZ" for c in value):
        return ""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises on a port that is not one
    except ValueError:
        return ""
    if not parts.hostname or "@" in parts.netloc:
        return ""
    return value
