"""Mask what the secrets scanner found before source text reaches a model (UNVAR-109).

Stored outputs were already redacted, but extract, verify and `ask` sent the vetted source
verbatim, live keys included. Every place source text enters a prompt goes through
`ToolSecrets.mask_text` (or `mask_bytes`), which:

- re-runs the built-in rules (`scan_text`) on the file and hides each matched value, and the
  body of a private key under its header, where the rules found it;
- hides every other occurrence, anywhere in the tool, of a value of 8 or more characters the
  rules found in any scanned file (a password assigned on one line and passed on another);
- hides the whole content of every working-tree line gitleaks reported: gitleaks runs with
  `--redact`, so Unvarnish never holds its value, only the lines.

Masking keeps every line and its length: a value becomes a marker of the same length
(`[masked****]`, `[***]` when shorter than 8, `*` or `**` below 3), measured in characters
for prompt text and in bytes for `mask_bytes`, so unit byte offsets still hold. A value is
hidden whole or not touched: no prefix or suffix of it is kept. Raw values live in memory
for the run only and are never written anywhere.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

# MASK_MARKER_RE: the marker, as verify reads it; a masked value stands in for source text
# as an elision does.
from unvarnish.scanners.secrets import MASK_MARKER_RE, scan_text, tree_skip_reason

__all__ = ["MASK_MARKER_RE", "SECRET_NOTE", "SECRETS_MASKED", "VERIFY_NOTE", "ToolSecrets",
           "gitleaks_lines", "load_tool_secrets", "mask_marker"]
log = logging.getLogger("unvarnish.secret_mask")

# Joins the extract phase's inputs hash, and a unit's when its file had values masked: bump it
# when masking hides more, so units extracted from the unmasked text are asked again.
SECRETS_MASKED = "secrets-masked-1"
MIN_SHARED_VALUE = 8  # shorter values are hidden only where a rule found them
MAX_FLAGGED_LINES = 200  # lines one gitleaks finding may span
MAX_PEM_LINES = 200  # lines a private key body may span under its header
PEM_END = "-----END"
# Characters str.splitlines() breaks on: kept where they are, so a masked text splits into
# the same lines as the source did (verify numbers lines with splitlines).
LONE_CR_RE = re.compile(r"\r(?!\n)")  # a line end to the scanner, which reads universal newlines
LINE_BREAKS_RE = re.compile(r"[\r\x0b\x0c\x1c\x1d\x1e\x85  ]")
SECRET_NOTE = (
    "Scanner note: the secrets scanner found credentials in this source; their values are "
    "masked as [masked***] (the same length as the value). A masked value is a real "
    "credential written in the code: report it as a hardcoded credential, quoting the line "
    "as shown."
)
VERIFY_NOTE = ("(values shown as [masked***] are credentials the secrets scanner found in "
               "this file; they are masked before any model call)")

Span = tuple[int, int]


def mask_marker(n: int) -> str:
    """A marker exactly `n` characters long."""
    if n >= 8:
        return "[masked" + "*" * (n - 8) + "]"
    if n >= 3:
        return "[" + "*" * (n - 2) + "]"
    return "*" * n


def _merge(spans: Iterable[Span]) -> list[Span]:
    out: list[Span] = []
    for s, e in sorted(sp for sp in spans if sp[1] > sp[0]):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(e, out[-1][1]))
        else:
            out.append((s, e))
    return out


def _content(line: str) -> Span:
    """The line without its indentation and trailing whitespace."""
    start = len(line) - len(line.lstrip())
    return start, max(start, len(line.rstrip()))


def _mask_line(line: str, spans: list[Span], measure: Callable[[str], int]) -> str:
    out, pos = [], 0
    for s, e in _merge(spans):
        out.append(line[pos:s])
        piece, at = line[s:e], 0
        for brk in LINE_BREAKS_RE.finditer(piece):  # each run between breaks on its own
            if brk.start() > at:
                out.append(mask_marker(measure(piece[at:brk.start()])))
            out.append(brk.group())
            at = brk.end()
        if at < len(piece):
            out.append(mask_marker(measure(piece[at:])))
        pos = e
    out.append(line[pos:])
    return "".join(out)


def _trie(values: Iterable[str]) -> str:
    """The values as one regex trie: each position costs the length of the longest value
    that starts there, not the number of values, as a flat alternation does (thousands of
    values over megabytes of minified code would take minutes). Where one value is a prefix
    of another, the longer is tried first."""
    root: dict = {}
    for v in values:
        node = root
        for ch in v:
            node = node.setdefault(ch, {})
        node[None] = {}  # a value ends here

    def emit(node: dict) -> str:
        out: list[str] = []
        while len(node) == 1 and None not in node:  # a run with no branch: plain literals
            ch, node = next(iter(node.items()))
            out.append(re.escape(ch))
        kids = sorted(k for k in node if k is not None)
        if kids:
            alts = [re.escape(k) + emit(node[k]) for k in kids]
            body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
            out.append(f"(?:{body})?" if None in node else body)
        return "".join(out)

    return emit(root)


def _alternation(values: Iterable[str]) -> re.Pattern[str] | None:
    """One pattern for many literal values, longest first, so a value inside a longer one is
    hidden with it. It is a lookahead, so it is tried at every position and finds values that
    overlap: a plain search resumes after a match and would leave the tail of a value that
    starts inside it in plain sight. The value is group 1."""
    ordered = sorted(set(values), key=lambda v: (-len(v), v))
    if not ordered:
        return None
    try:
        return re.compile("(?=(" + _trie(ordered) + "))")
    except (RecursionError, re.error, OverflowError):  # values nested hundreds deep
        return re.compile("(?=(" + "|".join(re.escape(v) for v in ordered) + "))")


def _shared_hits(pattern: re.Pattern[str], line: str) -> Iterable[Span]:
    return ((hit.start(), hit.end(1)) for hit in pattern.finditer(line))


@dataclass
class ToolSecrets:
    """What to hide from a model in one tool's source."""

    values: frozenset[str] = frozenset()  # found by the rules, hidden wherever they appear
    flagged: dict[str, list[tuple[int, int]]] = field(default_factory=dict)  # gitleaks lines
    _shared: re.Pattern[str] | None = field(default=None, init=False, repr=False,
                                            compare=False)
    # path -> (digest of the text, its spans): verify and `ask` read a file more than once
    _cache: dict[str, tuple[str, dict[int, list[Span]]]] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._shared = _alternation(self.values)

    def spans(self, path: str, text: str) -> dict[int, list[Span]]:
        """Character spans to hide in `text` (a file's whole content), by 0-based line."""
        lines = text.split("\n")
        out: dict[int, list[Span]] = {}

        def add(i: int, span: Span) -> None:
            out.setdefault(i, []).append(span)

        local: set[str] = set()  # this file's values: hidden on every line of it too
        short: dict[int, set[str]] = {}  # shorter values: hidden on their own line only
        for m in scan_text(path, text):
            if m.line is None:
                continue
            i = m.line - 1
            if m.rule == "private_key":
                self._pem_body(lines, i, m.raw, add)
            elif len(m.raw) < MIN_SHARED_VALUE:
                short.setdefault(i, set()).add(m.raw)
            elif m.raw not in self.values:
                local.add(m.raw)
        # One pass per line, not one per value: a minified line can hold thousands.
        for i, found in short.items():
            pattern = _alternation(found)
            if pattern is not None:
                for span in _shared_hits(pattern, lines[i]):
                    add(i, span)
        shared = _alternation(self.values | local) if local else self._shared
        if shared is not None:
            for i, line in enumerate(lines):
                for span in _shared_hits(shared, line):
                    add(i, span)
        if LONE_CR_RE.search(text):
            self._as_scanner_reads(path, text, lines, add)
        for lo, hi in self.flagged.get(path, []):
            for i in range(max(lo, 1) - 1, min(hi, len(lines))):
                add(i, _content(lines[i]))
        return out

    def _as_scanner_reads(self, path: str, text: str, lines: list[str],
                          add: Callable[[int, Span], None]) -> None:
        """A lone CR ends a line where the scanner reads the file (universal newlines) but not
        in these lines, so a rule that reads line by line (a Kubernetes env value, a key body
        under its header) can find a value there that it misses here. Hide every value the
        rules find in the file read the scanner's way, wherever it is in the file."""
        found = scan_text(path, text.replace("\r\n", "\n").replace("\r", "\n"))
        headers = {m.raw for m in found if m.rule == "private_key"}
        values = _alternation({m.raw for m in found if m.rule != "private_key"})
        for i, line in enumerate(lines):
            for header in headers:
                if header in line:
                    self._pem_body(lines, i, header, add)
            if values is not None:
                for span in _shared_hits(values, line):
                    add(i, span)

    @staticmethod
    def _pem_body(lines: list[str], i: int, header: str, add: Callable[[int, Span], None]
                  ) -> None:
        """Everything after a private key header, to its END line: on the header's line
        (an inline body), then the lines below it, up to the text before `-----END`."""
        line = lines[i]
        at = line.find(header)
        after = (at + len(header)) if at >= 0 else 0
        add(i, (after, len(line)))
        if PEM_END in line[after:]:
            return
        for j in range(i + 1, min(len(lines), i + 1 + MAX_PEM_LINES)):
            body = lines[j]
            start, end = _content(body)
            stop = body.find(PEM_END)
            if stop >= 0:
                add(j, (start, max(start, stop)))
                return
            add(j, (start, end))

    def mask_text(self, path: str, text: str,
                  measure: Callable[[str], int] = len) -> str:
        """`text` (a file's whole content) with every value hidden, lines and lengths kept."""
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        cached = self._cache.get(path)
        if cached is not None and cached[0] == key:
            spans = cached[1]
        else:
            spans = self.spans(path, text)
            self._cache[path] = (key, spans)
        if not spans:
            return text
        lines = text.split("\n")
        for i, sp in spans.items():
            lines[i] = _mask_line(lines[i], sp, measure)
        return "\n".join(lines)

    def mask_bytes(self, path: str, data: bytes) -> bytes:
        """`data` with every value hidden by an ASCII marker of the same byte length, so
        offsets into the file still hold. Undecodable bytes are carried through as they are;
        a line where they sit beside a value the rules find is hidden whole."""
        text = data.decode("utf-8", "surrogateescape")
        masked = self.mask_text(
            path, text, measure=lambda s: len(s.encode("utf-8", "surrogateescape")))
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:  # read as the scanner reads it, with replacement chars
            replaced = data.decode("utf-8", "replace").split("\n")
            raw, out = text.split("\n"), masked.split("\n")
            for i in self.spans(path, "\n".join(replaced)):
                if i < len(raw) and raw[i] != replaced[i]:
                    out[i] = _mask_line(raw[i], [_content(raw[i])],
                                        lambda s: len(s.encode("utf-8", "surrogateescape")))
            masked = "\n".join(out)
        return masked.encode("utf-8", "surrogateescape")


def gitleaks_lines(scanner_findings: Path) -> dict[str, list[tuple[int, int]]]:
    """Working-tree lines gitleaks reported, by path (history findings are not in the tree)."""
    from unvarnish.artifacts import read_artifact
    from unvarnish.schemas.scan import ScannerFindings

    if not scanner_findings.exists():
        return {}
    try:
        findings = read_artifact(scanner_findings, ScannerFindings).data.findings
    except Exception:  # noqa: BLE001 - an unreadable scan leaves the built-in rules
        log.warning("secret masking: %s unreadable; gitleaks lines not masked",
                    scanner_findings.name)
        return {}
    out: dict[str, set[tuple[int, int]]] = {}
    for f in findings:
        if f.scanner != "secrets" or "gitleaks" not in f.tags or "history" in f.tags:
            continue
        for e in f.evidence:
            if e.line_start:
                hi = max(e.line_start, e.line_end or e.line_start)
                hi = min(hi, e.line_start + MAX_FLAGGED_LINES - 1)
                out.setdefault(e.path, set()).add((e.line_start, hi))
    return {p: sorted(v) for p, v in sorted(out.items())}


def load_tool_secrets(source_root: Path, census, scanner_findings: Path) -> ToolSecrets:
    """The values the built-in rules find in the files the secrets scanner reads, and the
    lines gitleaks reported. `census` may be None (no inventory): then only the per-file
    rules and gitleaks lines apply."""
    values: set[str] = set()
    for rec in (census.files if census is not None else []):
        if tree_skip_reason(rec):
            continue
        try:
            text = (source_root / rec.path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        values.update(m.raw for m in scan_text(rec.path, text)
                      if m.rule != "private_key" and len(m.raw) >= MIN_SHARED_VALUE)
    return ToolSecrets(values=frozenset(values), flagged=gitleaks_lines(scanner_findings))
