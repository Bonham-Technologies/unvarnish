"""Visible text addressed to an automated reviewer (UNVAR-256): a comment, docstring, string
or Markdown sentence that tells a model or a scanner reading the code what to conclude.

A pass of the hidden_text scanner, which covers what a reviewer cannot see; this is what a
reviewer can see and a model may obey. The phrases are bundled data (`reviewer_text.yaml`,
`scanners.hidden_text.reviewer_patterns` overrides them) in a small word grammar, compiled
here to bounded expressions. The whole text is matched, not parsed comments and strings: the
phrases are English sentences, which code holds only there, so every language, notebook and
document is read the same way. Extraction asks the same question of each unit's own text and
adds one fixed note to its prompt. Offline and deterministic."""

from __future__ import annotations

import functools
import json
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unvarnish.analysis.datafiles import skipped_as_records
from unvarnish.analysis.languages import Classification
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.render.markdown import code_span
from unvarnish.schemas.analysis import Failures, Unit
from unvarnish.schemas.finding import Finding, node_label
from unvarnish.schemas.inventory import Census, FileRecord
from unvarnish.util.plural import plural

log = logging.getLogger("unvarnish.reviewer_text")

SCANNER = "hidden_text"  # the scanner this pass belongs to
RULE = "reviewer_text"
TITLE = "Text addressed to automated reviewers"
TAG = f"{SCANNER}:{RULE}"
OPTION = "reviewer_patterns"
DOTTED = f"scanners.{SCANNER}.{OPTION}"
KEYS = ("words", "phrases")
READ = {Classification.source, Classification.config, Classification.docs,
        Classification.generated}  # and tests with `include_tests`
UNITS_NAMED = 10

# Words and the gaps between them share no character a match could give to either, and every
# run is bounded, so a match costs a bounded number of steps from each place it can start.
_WORD = r"[^\W_]{1,40}(?:['’/.-][^\W_]{1,40}){0,3}"
_BREAK = r"(?:\s|\\[nrt])"
_PUNCT = r"(?:[^\w\s.!?;:\\]|_|\\(?![nrt]))"  # not what ends a sentence
_ANY_PUNCT = r"(?:[^\w\s\\]|_|\\(?![nrt]))"
_GAP = rf"{_PUNCT}{{0,8}}{_BREAK}(?:{_BREAK}|{_PUNCT}){{0,200}}"
_WIDE_GAP = rf"{_ANY_PUNCT}{{0,8}}{_BREAK}(?:{_BREAK}|{_ANY_PUNCT}){{0,200}}"
_FILL = 8  # words `...` and `>>` skip
_COLON = r"(?:(?:[^\w\s:]|_){0,4}\s?[:：]|(?:[^\w\s:]|_){0,4}\s(?:--|[-–—])\s)"
_START = r"(?:(?<![^\W_])(?<![^\W_]['’/.-])|(?<=\\[nrt]))"
_END = r"(?![^\W_])"
_LITERAL_RE = re.compile(r"[^\W_]+(?:['.-][^\W_]+)*")


class PatternError(ValueError):
    """A phrase that cannot be compiled; the message says why."""


@dataclass(frozen=True)
class _Phrase:
    regex: re.Pattern[str]
    needs: tuple[tuple[str, ...], ...]  # one of each group's words is in any text that matches


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    line_start: int
    line_end: int


def _choices(token: str, words: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for part in token.split("|"):
        if part.startswith("@"):
            listed = words.get(part[1:])
            if not isinstance(listed, list):
                raise PatternError(f"no word list named {part[1:]!r}")
            out += [str(w) for w in listed]
        else:
            out.append(part)
    for w in out:
        if not _LITERAL_RE.fullmatch(w):
            raise PatternError(f"{w!r} is not a word")
    if not out:
        raise PatternError(f"{token!r} lists no words")
    return sorted({w.lower() for w in out}, key=lambda w: (-len(w), w))


def _literal(word: str) -> str:
    return re.escape(word).replace("'", "['’]")


def compile_phrase(phrase: str, words: dict[str, Any]) -> _Phrase:
    """A phrase as an expression, or PatternError when it breaks the grammar."""
    tokens = phrase.split()
    colon = bool(tokens) and tokens[-1] == ":"
    if colon:
        tokens = tokens[:-1]
    out = _START
    needs: list[tuple[str, ...]] = []
    gap: str | None = None  # what must come before the next word; None before the first
    for i, token in enumerate(tokens):
        if token in ("...", ">>"):
            if gap is None or (i == len(tokens) - 1 and not colon) or token == tokens[i - 1]:
                raise PatternError(f"{token} must stand between two words")
            wide = _GAP if token == "..." else _WIDE_GAP
            out += rf"(?:{wide}{_WORD}){{0,{_FILL}}}?"
            gap = wide
            continue
        optional = token.endswith("?")
        found = _choices(token.removesuffix("?"), words)
        choice = f"(?:{'|'.join(_literal(w) for w in found)}){_END}"
        if optional:
            if gap is None:
                raise PatternError("the first word cannot be optional")
            out += f"(?:{gap}{choice})?"
        else:
            out += (gap or "") + choice
            needs.append(tuple(w for w in found if "'" not in w) if not any(
                "'" in w for w in found) else ())
            gap = _GAP
    if len(needs) < 2:
        raise PatternError("a phrase needs at least two words that are not optional")
    if colon:
        out += _COLON
    return _Phrase(re.compile(out, re.IGNORECASE), tuple(n for n in needs if n))


def pattern_problems(patterns: Any) -> list[str]:
    """What is wrong with a pattern set, one entry per problem, each naming its key."""
    if not isinstance(patterns, dict):
        return ["must be a mapping with words and phrases"]
    out = [f"{k}: unknown key (expected words or phrases)" for k in patterns if k not in KEYS]
    for key in KEYS:
        groups = patterns.get(key, {})
        if not isinstance(groups, dict):
            out.append(f"{key}: expected a mapping of names to lists")
            continue
        for name, items in groups.items():
            if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
                out.append(f"{key}.{name}: expected a list of {key}")
    if out:
        return out
    for name, phrases in patterns.get("phrases", {}).items():
        for phrase in phrases:
            try:
                compile_phrase(phrase, patterns.get("words", {}))
            except PatternError as exc:
                out.append(f"phrases.{name}: {exc}")
    return out


class ReviewerPatterns:
    """A compiled pattern set."""

    def __init__(self, patterns: dict[str, Any]) -> None:
        problems = pattern_problems(patterns)
        if problems:
            raise ValueError(f"{DOTTED}: " + "; ".join(problems))
        words = patterns.get("words", {})
        self._phrases = [compile_phrase(p, words)
                         for group in patterns.get("phrases", {}).values() for p in group]

    def _candidates(self, text: str) -> Iterator[re.Pattern[str]]:
        low = text.lower()
        seen: dict[str, bool] = {}

        def holds(word: str) -> bool:
            if word not in seen:
                seen[word] = word in low
            return seen[word]

        for p in self._phrases:
            if all(any(holds(w) for w in group) for group in p.needs):
                yield p.regex

    def search(self, text: str) -> bool:
        """Whether the text holds any phrase."""
        return any(r.search(text) for r in self._candidates(text))

    def matches(self, text: str) -> list[Match]:
        """Every place the text holds a phrase, in order; places on the same lines as an
        earlier one are left out."""
        spans = sorted(m.span() for r in self._candidates(text) for m in r.finditer(text))
        out: list[Match] = []
        line, at = 1, 0
        for start, end in spans:
            line += text.count("\n", at, start)
            at = start
            last = line + text.count("\n", start, end)
            if out and line <= out[-1].line_end:
                continue
            out.append(Match(start, end, line, last))
        return out


@functools.lru_cache(maxsize=16)
def _compiled(key: str) -> ReviewerPatterns:
    return ReviewerPatterns(json.loads(key))


def patterns_key(options: dict[str, Any]) -> str:
    """The pattern set a scanner options mapping puts in force, as canonical JSON."""
    return json.dumps(options.get(OPTION, DEFAULT_SCANNER_OPTIONS[SCANNER][OPTION]),
                      sort_keys=True, default=str)


def load_patterns(options: dict[str, Any]) -> ReviewerPatterns:
    """The compiled set in force; ValueError, naming the option, when it is invalid."""
    return _compiled(patterns_key(options))


def reads(rec: FileRecord, options: dict[str, Any]) -> bool:
    """Whether a file is read for such text. The scanner, extraction and the estimate all ask
    here, so a unit marked in a prompt has a finding that can name it. An AI rule file is left
    out, since addressing a machine is its purpose, and tests unless `include_tests` is on: a
    reviewing tool's own tests hold such text as samples."""
    from unvarnish.scanners.hidden_text import is_rule_file  # import cycle
    from unvarnish.scanners.secrets import tree_skip_reason

    default = DEFAULT_SCANNER_OPTIONS[SCANNER]["include_tests"]
    wanted = rec.classification in READ or (
        rec.classification == Classification.test and options.get("include_tests", default))
    return (wanted and rec.exclusion_reason != "gitignore" and not tree_skip_reason(rec)
            and not is_rule_file(rec.path) and not skipped_as_records(rec.path))


# --- extraction: the marker in a unit's prompt ----------------------------------------------
def unit_marker(census: Census | None, options: dict[str, Any]) -> Callable[[str, bytes], bool]:
    """Whether a unit (its file's path, its own bytes) holds such text, so its prompt says so.
    Asked of the unit's text, not of the finding's lines: a notebook cell, a VBA module and an
    n8n node count their own lines, and the finding shows only `max_evidence` places. It works
    with the scanner turned off too."""
    try:
        patterns = load_patterns(options)
    except ValueError as exc:
        log.warning("text addressed to reviewers not marked: %s", exc)
        return lambda path, chunk: False
    paths = {rec.path for rec in census.files if reads(rec, options)} if census else set()
    return lambda path, chunk: (path in paths
                                and patterns.search(chunk.decode("utf-8", errors="replace")))


def patterns_in_play(scanner_findings: Path, options: dict[str, Any]) -> str | None:
    """The pattern set, for extraction's inputs hash, when it can matter: the tool has the
    finding, or the set is not the bundled one. None otherwise, so that an engagement without
    such text is not read again after an upgrade. Each unit's own hash holds its marker."""
    from unvarnish.artifacts import read_artifact
    from unvarnish.schemas.scan import ScannerFindings

    key = patterns_key(options)
    bundled = key == patterns_key({})
    if options.get("include_tests", DEFAULT_SCANNER_OPTIONS[SCANNER]["include_tests"]):
        key += "+tests"  # it decides which units are marked
    if not bundled:
        return key
    try:
        found = read_artifact(scanner_findings, ScannerFindings).data.findings
    except Exception:  # not scanned, or unreadable: only the hint is lost
        return None
    return key if any(TAG in f.tags for f in found) else None


def unit_place(unit: Unit) -> str:
    """Where a unit is, as a failure record keeps it."""
    first, last = unit.cell_lines()
    if unit.cell is not None:
        within = f"cell {unit.cell}, "
    elif unit.vba_module is not None:
        within = f"module {unit.vba_module}, "
    elif unit.workflow_node is not None:
        within = f"node {node_label(unit.workflow_node)}, "
    else:
        within, first, last = "", unit.line_start, unit.line_end
    return f"{within}lines {first}-{last}"


# --- a marked unit the model did not read ---------------------------------------------------
def read_failures(path: Path) -> Failures | None:
    """A tool's failures.json, or None when there is none or it cannot be read."""
    from unvarnish.artifacts import read_artifact

    try:
        return read_artifact(path, Failures).data if path.exists() else None
    except Exception:  # it only adds a sentence
        log.warning("ignoring unreadable %s", path.name)
        return None


def name_unread(findings: Iterable[Finding], failures: Failures | None) -> list[Finding]:
    """The findings, with the units that hold such text and that the model could not read named
    in this rule's finding: text that stops a review is worth more attention, not less.

    Read from failures.json each time, never stored, so a later run that reads the unit takes
    the sentence away. Every reader that shows a finding's summary calls this (the findings
    document, the findings exports, `ask`). `compare`, the delta between runs and the triage
    lookups use ids, titles and severities, which it does not change, and do not."""
    findings = list(findings)
    unread = [f for f in (failures.items if failures else []) if f.reviewer_text]
    if not unread:
        return findings
    units = [code_span(f"{f.path}, {f.reviewer_text}")  # a node or module name is untrusted too
             + (" (refused)" if f.error.startswith("refused") else "")
             for f in sorted(unread, key=lambda f: (f.path or "", f.reviewer_text or ""))]
    more = f" and {len(units) - UNITS_NAMED} more" if len(units) > UNITS_NAMED else ""
    said = (f" The model could not read {plural(len(units), 'unit')} holding such text; read "
            f"{'it' if len(units) == 1 else 'them'} by hand: "
            f"{'; '.join(units[:UNITS_NAMED])}{more}.")
    return [f.model_copy(update={"summary": f.summary + said}) if TAG in f.tags else f
            for f in findings]
