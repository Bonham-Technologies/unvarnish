from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.schemas.cost import Usage

SelftestStatus = Literal["pass", "weak", "unfit"]
DimensionName = Literal["schema", "citations", "capability", "placeholder", "verification"]
CaseName = Literal["extract", "capability", "verify"]


class SelftestDimension(BaseModel):
    """One scored property of the model's replies to the bundled fixture."""

    name: DimensionName
    status: SelftestStatus
    detail: str


class SelftestCase(BaseModel):
    """One fixture case: a single request (two when the server rejects the schema)."""

    name: CaseName
    valid: bool  # the reply validated against the case's schema
    calls: int = 1
    error: str | None = None
    usage: Usage = Field(default_factory=Usage)
    # Output tokens the model spent reasoning (UNVAR-179): the server's count, or an estimate
    # from the reasoning's length when the server returned reasoning without counting it.
    reasoning_tokens: int = 0
    reasoning_estimated: bool = False


class ModelSelftest(BaseModel):
    """Artifact model-selftest.json at the engagement root: the latest
    `unvarnish model selftest` result (UNVAR-103). A weak or unfit result for the model a
    tool was analysed with is noted under "Not analysed" in that tool's findings document."""

    backend: str
    model: str
    effort: str | None = None
    verdict: SelftestStatus
    dimensions: list[SelftestDimension]
    cases: list[SelftestCase]
    calls: int
    usage: Usage = Field(default_factory=Usage)
    fixture_version: str
    tested_at: datetime
    # The share of the output tokens spent reasoning (None: no reasoning seen), and the
    # warning given above REASONING_WARN_SHARE (UNVAR-179).
    reasoning_tokens: int = 0
    reasoning_estimated: bool = False
    reasoning_share: float | None = None
    reasoning_warning: str | None = None

    def failed(self) -> list[SelftestDimension]:
        return [d for d in self.dimensions if d.status != "pass"]
