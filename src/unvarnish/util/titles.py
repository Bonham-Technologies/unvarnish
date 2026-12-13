"""Finding titles as word sets, for telling when two findings restate one problem: the
tool-level merge in rollup_tool and the root-cause grouping after verify (UNVAR-185)."""

from __future__ import annotations

import re

STOPWORDS = {"a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "with", "from", "by",
             "is", "are", "be", "can", "may", "no", "not", "using", "via", "into", "its", "it"}


def title_words(title: str) -> set[str]:
    """Lower-cased words less stopwords, a plural "s" dropped from words over three letters."""
    words = re.findall(r"[a-z0-9]+", title.lower())
    return {w[:-1] if len(w) > 3 and w.endswith("s") else w for w in words} - STOPWORDS


def normalised_title(title: str) -> str:
    return " ".join(title.lower().split())


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / max(1, len(a | b))
