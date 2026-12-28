"""Request bodies for the pilot coding control plane.

Every body forbids unknown fields: tenant and owner come from trusted configuration and the
verified credential, so a client that sends either is refused rather than ignored.
"""

from __future__ import annotations

from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from models.govern_harness_policy import ToolTier

Harness = Literal["claude-code", "codex-cli", "kiro-cli", "kiro-ide"]
KIRO_HARNESSES = frozenset({"kiro-cli", "kiro-ide"})


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollmentCreate(_Body):
    device_name: str = Field(min_length=1, max_length=64)


class EnrollmentExchange(_Body):
    code: str = Field(min_length=16, max_length=128)


class HarnessVersion(_Body):
    harness: Harness
    version: str = Field(min_length=1, max_length=64)


class Heartbeat(_Body):
    harnesses: List[HarnessVersion] = Field(max_length=10)
    applied_policy_version: Optional[int] = Field(default=None, ge=0)


class SessionOpen(HarnessVersion):
    device_id: str = Field(min_length=1, max_length=64)


class PolicyPublish(_Body):
    #: The revision the publisher read; 0 creates the policy.
    expected_version: int = Field(ge=0)
    display_name: str = Field(min_length=1, max_length=128)
    #: Harnesses this revision is assigned to.
    harnesses: List[Harness] = Field(min_length=1, max_length=4)
    #: Allowed gateway models. Empty leaves the gateway's own allowlist as the only limit.
    models: List[str] = Field(default_factory=list, max_length=20)
    #: Reserved policy metadata. The pilot enforces the explicit MCP tool lists.
    allowed_tier: ToolTier = ToolTier.READ_ONLY
    allowed_tools: List[str] = Field(default_factory=list, max_length=100)
    blocked_tools: List[str] = Field(default_factory=list, max_length=100)
    mcp_enabled: bool = False
