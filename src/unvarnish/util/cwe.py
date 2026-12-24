"""CWE ids on findings (UNVAR-95): parsing, and the closed list a model may choose from.

A finding's `cwe` is a sorted list of canonical ids such as "CWE-798". Scanner rules take
theirs from `scanners.cwe.CWE_RULES`, sast from each Opengrep rule's metadata, and a model
from `CWE_IDS` only (an id outside it is dropped and logged, the finding kept). The list's
source and refresh rule are in docs/decisions.md.
"""

from __future__ import annotations

import logging
import re
import reprlib
from typing import Literal

log = logging.getLogger("unvarnish.cwe")

# MITRE's 2024 CWE Top 25 Most Dangerous Software Weaknesses, in rank order.
CWE_TOP25_2024: tuple[str, ...] = (
    "CWE-79", "CWE-787", "CWE-89", "CWE-352", "CWE-22", "CWE-125", "CWE-78", "CWE-416",
    "CWE-862", "CWE-434", "CWE-94", "CWE-20", "CWE-77", "CWE-287", "CWE-269", "CWE-502",
    "CWE-200", "CWE-863", "CWE-918", "CWE-119", "CWE-476", "CWE-798", "CWE-190", "CWE-400",
    "CWE-306",
)
# Every other id the scanner rule table uses (scanners/cwe.py); a test keeps the two in step.
CWE_RULE_IDS: tuple[str, ...] = (
    "CWE-212", "CWE-250", "CWE-284", "CWE-494", "CWE-506", "CWE-538", "CWE-668", "CWE-732",
    "CWE-770", "CWE-829", "CWE-942", "CWE-1007", "CWE-1104", "CWE-1392", "CWE-1395",
    "CWE-1426", "CWE-1427",
)
# Ids a model proposed on a real run that neither list above has, added by ruling
# (docs/decisions.md). CWE-346, Origin Validation Error: the usual id for a missing
# postMessage or CORS origin check (UNVAR-186).
CWE_MODEL_EXTRA: tuple[str, ...] = ("CWE-346",)
# Ids only the bundled Opengrep rules use (UNVAR-254): CWE-295, Improper Certificate Validation,
# and CWE-916, Password Hash With Insufficient Computational Effort. Kept out of CWE_IDS, which
# is the enum every model prompt offers: growing it would change every prompt and re-extract
# every engagement. A test holds the bundled rules to CWE_IDS and these.
CWE_SAST_IDS: tuple[str, ...] = ("CWE-295", "CWE-916")
MAX_SAST_CWE = 5  # an Opengrep rule rarely names more; a long list is noise in a tag set

MAX_CWE_DIGITS = 6  # CWE numbers run to four digits; int() never sees an unbounded run
# ASCII digits only ("\d" takes any script's), at most MAX_CWE_DIGITS of them: a longer run
# is no id, and int() over more than 4300 digits would raise and fail an artifact's load.
_NUM = rf"0*([1-9][0-9]{{0,{MAX_CWE_DIGITS - 1}}})(?![0-9])"
_PREFIXED = re.compile(rf"CWE[-_ ]?{_NUM}\b", re.IGNORECASE)
_BARE = re.compile(rf"\s*(?:CWE[-_ ]?)?{_NUM}\s*", re.IGNORECASE)


def cwe_number(cwe: str) -> int:
    return int(cwe.split("-", 1)[1])


def _sorted(ids: set[str]) -> list[str]:
    return sorted(ids, key=cwe_number)


def parse_cwe(value: object) -> str | None:
    """One well-formed id ("CWE-79", "cwe-79" or "79") as "CWE-79"; None for anything else."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    if isinstance(value, int):  # str() over more than 4300 digits would raise
        return f"CWE-{value}" if 0 < value < 10 ** MAX_CWE_DIGITS else None
    m = _BARE.fullmatch(value)
    return f"CWE-{int(m.group(1))}" if m else None


def normalise_cwe(value: object) -> list[str]:
    """Canonical ids from a string, an int or a list of them: "798", "cwe-798" and
    "CWE-89: Improper Neutralization..." all count; anything without an id is dropped. Sorted
    by number, without duplicates. Never raises: an artifact always loads."""
    items = value if isinstance(value, list | tuple) else [value]
    out: set[str] = set()
    for item in items:
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            if 0 < item < 10 ** MAX_CWE_DIGITS:
                out.add(f"CWE-{item}")
        elif isinstance(item, str):
            if (one := parse_cwe(item)) is not None:
                out.add(one)
            else:
                out.update(f"CWE-{int(n)}" for n in _PREFIXED.findall(item))
    return _sorted(out)


CWE_IDS: tuple[str, ...] = tuple(_sorted(set(CWE_TOP25_2024) | set(CWE_RULE_IDS)
                                          | set(CWE_MODEL_EXTRA)))
_KNOWN = frozenset(CWE_IDS)
# The closed list as a type: the strict schema offers it to a model as an enum.
CweId = Literal[CWE_IDS]  # type: ignore[valid-type]


def model_cwe(value: object) -> list[str]:
    """A model's ids, normalised and kept only when on the closed list. What is dropped is
    logged; the finding itself is always kept."""
    if value is None:
        return []
    ids = normalise_cwe(value)
    kept = [i for i in ids if i in _KNOWN]
    dropped = [i for i in ids if i not in _KNOWN]
    if dropped or (not ids and value not in ([], "", ())):
        # reprlib: bounded, and safe on an int too long for str()
        log.warning("dropped CWE ids outside the closed list: %s",
                    ", ".join(dropped) or reprlib.repr(value)[:80])
    return kept
