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

    def failed(self) -> list[SelftestDimension]:
        return [d for d in self.dimensions if d.status != "pass"]
