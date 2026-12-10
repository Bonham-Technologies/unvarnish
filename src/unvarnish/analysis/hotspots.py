"""Churn hotspots (UNVAR-177): the tool's code files by how often they changed, from the change
history the git phase records, for findings.md's "Where change concentrates" table and the
oversized_files scanner's hotspot finding.

Only code a consultant would fix is ranked: files the census keeps (not excluded) and classes
as source or test, the classes that have metrics. Vendored, generated, documentation, config,
data and binary files are left out, and so is any path the census does not hold (a file
deleted since, or one outside the tool). The git phase already counts a renamed file's
history under its current name."""

from __future__ import annotations

import math

from unvarnish.analysis.languages import Classification
from unvarnish.schemas.git import ChurnEntry, GitStats
from unvarnish.schemas.inventory import Census

HOTSPOT_CLASSES = frozenset({Classification.source, Classification.test})
# A file changed in one commit (an import, its own creation) is not churning, however small the
# history: the decile needs at least this many changes.
MIN_DECILE_CHANGES = 2


def code_files(census: Census) -> set[str]:
    """The files the ranking may list: kept by the census, and source or test."""
    return {r.path for r in census.files
            if not r.excluded and r.classification in HOTSPOT_CLASSES}


def code_churn(census: Census, git: GitStats) -> list[ChurnEntry]:
    """The churn of the tool's current code files, most changed first; empty without history."""
    if not git.available:
        return []
    keep = code_files(census)
    return sorted((e for e in git.churn_hotspots if e.path in keep),
                  key=lambda e: (-e.changes, -e.lines_changed, e.path))


def top_churn_decile(census: Census, git: GitStats) -> list[ChurnEntry]:
    """The most changed tenth of the tool's code files (at least one file), by rank, so ties
    never widen it; a file changed fewer than MIN_DECILE_CHANGES times is never in it."""
    population = len(code_files(census))
    if not population:
        return []
    size = math.ceil(population / 10)
    return [e for e in code_churn(census, git)[:size] if e.changes >= MIN_DECILE_CHANGES]
