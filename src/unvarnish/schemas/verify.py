from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from unvarnish.schemas.cost import Usage
from unvarnish.schemas.finding import Effort, Finding, coerce_effort


class Verdict(BaseModel):
    """Model output of one independent verification call."""

    verdict: Literal["confirmed", "downgraded", "rejected"]
    reason: str
    effort: Effort | None = None  # the band the lines support; None keeps the claimed one

    @field_validator("effort", mode="before")
    @classmethod
    def _effort(cls, value: object) -> object:
        return coerce_effort(value)


class ModelFindings(BaseModel):
    """Artifact analysis/findings.json: deduplicated model findings after verification."""

    tool: str
    findings: list[Finding] = Field(default_factory=list)
    verified: int = 0
    confirmed: int = 0
    downgraded: int = 0
    rejected: int = 0
    unverified: int = 0
    # Findings whose only evidence is documentation, labelled and capped at low (UNVAR-184),
    # counted as `findings` holds them, one per root-cause group (UNVAR-185). For the CLI's
    # status; the documents count them from the triaged findings.
    documentation_only: int = 0
    # The model that checked them (UNVAR-268); None when it gave no verdict, and in artifacts
    # written before this.
    backend: str | None = None
    model: str | None = None
    usage: Usage = Field(default_factory=Usage)
    stopped_for_budget: bool = False
