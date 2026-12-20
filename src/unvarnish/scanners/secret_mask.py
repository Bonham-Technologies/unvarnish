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

A notebook read cell by cell (UNVAR-133) reaches a model as its view, the cells' sources, so
its values are found in the view and in its stored outputs' text, and a gitleaks line (a line
of the notebook's JSON) hides every view line that one of that JSON line's strings holds.

Masking keeps every line and its length: a value becomes a marker of the same length
(`[masked****]`, `[***]` when shorter than 8, `*` or `**` below 3), measured in characters
for prompt text and in bytes for `mask_bytes`, so unit byte offsets still hold. A value is
hidden whole or not touched: no prefix or suffix of it is kept. Raw values live in memory
for the run only and are never written anywhere.
"""

from __future__ import annotations

import bisect
import json
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

# MASK_MARKER_RE: the marker, as verify reads it; a masked value stands in for source text
# as an elision does.
from unvarnish.analysis.notebooks import Notebook, is_notebook, json_line_texts, load_notebook
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.analysis.workflows import Workflow, is_workflow_name, load_workflow, raw_text
from unvarnish.scanners.secrets import MASK_MARKER_RE, scan_text, tree_skip_reason

__all__ = ["MASK_MARKER_RE", "SECRET_NOTE", "SECRETS_MASKED", "VERIFY_NOTE", "ToolSecrets",
           "gitleaks_lines", "load_tool_secrets", "mask_marker"]
log = logging.getLogger("unvarnish.secret_mask")

# Joins the extract phase's inputs hash, and a unit's when its file had values masked: bump it
# when masking hides more, so units extracted from the unmasked text are asked again.
SECRETS_MASKED = "secrets-masked-2"  # UNVAR-201: encrypted and one-line keys
MIN_SHARED_VALUE = 8  # shorter values are hidden only where a rule found them
MAX_FLAGGED_LINES = 200  # lines one gitleaks finding may span
MAX_PEM_LINES = 200  # lines a private key body may span under its header
MAX_TRIE_VALUE = 64  # longer values are searched with str.find, not the trie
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
    starts inside it in plain sight. The value is group 1. Each position costs up to the
    longest value's length, so `_Matcher` gives it only values of `MAX_TRIE_VALUE` or less."""
    ordered = sorted(set(values), key=lambda v: (-len(v), v))
    if not ordered:
        return None
    try:
        return re.compile("(?=(" + _trie(ordered) + "))")
    except (RecursionError, re.error, OverflowError):  # values nested hundreds deep
        return re.compile("(?=(" + "|".join(re.escape(v) for v in ordered) + "))")


def _period(value: str) -> int:
    """The smallest p > 0 with value[i] == value[i + p] throughout (KMP's failure function)."""
    fail, k = [0] * len(value), 0
    for i in range(1, len(value)):
        while k and value[i] != value[k]:
            k = fail[k - 1]
        if value[i] == value[k]:
            k += 1
        fail[i] = k
    return len(value) - fail[-1]


def _periodic_end(line: str, p: int, r: int) -> int:
    """How far `line` keeps period `p` from `r` on, given it holds before `r`: the first x
    at or past `r` with line[x] != line[x - p], or the line's length. Doubling steps, then
    halving ones, so the cost is linear in the stretch, in a few dozen slice compares."""
    n, h = len(line), p
    while r < n:
        h = min(h, n - r)
        if line[r:r + h] != line[r - p:r - p + h]:
            break
        r, h = r + h, h * 2
    else:
        return n
    lo, hi = r, r + h  # the first break lies in [lo, hi)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if line[lo:mid] == line[lo - p:mid - p]:
            lo = mid
        else:
            hi = mid
    return lo


def _long_hits(line: str, value: str, period: Callable[[str], int]) -> Iterator[Span]:
    """Where `value` (longer than `MAX_TRIE_VALUE`) occurs in `line`, overlaps included, as
    merged spans, in time linear in the line. Two occurrences that overlap by `p` (the
    value's period) or more lie on a stretch of period `p`, every `p` characters along it,
    so one occurrence's stretch gives every occurrence on it at once; the next search starts
    where an occurrence would overlap the stretch's last one by less than `p`."""
    n, pos = len(value), 0
    while (i := line.find(value, pos)) >= 0:
        p = period(value)
        last = i + (_periodic_end(line, p, i + n) - i - n) // p * p
        yield i, last + n
        pos = last + n - p + 1


class _LongValues:
    """The values longer than `MAX_TRIE_VALUE` that share one head, its first
    `MAX_TRIE_VALUE` characters, laid out to be found per stretch of the head's period `d`.

    Where the head appears at `p`, the line keeps period `d` up to some `e`, and the head
    appears again only every `d` characters up to `e - MAX_TRIE_VALUE` (anywhere else, a
    shift smaller than `d` would be a period of the head). A value keeps period `d` from its
    head on up to some `r`. If that is its end (`periodic`), it occurs at every one of those
    places it fits before `e`, as one run. If not (`broken`), it can occur only where its
    break meets the line's, at `e - r`: one comparison, however many places the head has."""

    def __init__(self, head: str, values: list[str]) -> None:
        self.period = _period(head)
        periodic: set[int] = set()
        self.broken: dict[int, dict[int, set[str]]] = {}  # r -> length -> values
        for v in values:
            r = _periodic_end(v, self.period, MAX_TRIE_VALUE)
            if r == len(v):
                periodic.add(r)
            else:
                self.broken.setdefault(r, {}).setdefault(len(v), set()).add(v)
        self.periodic = sorted(periodic)
        self.breaks = sorted(self.broken)
        # Steps a stretch of length `room` costs: a Python step per value shape it can hold,
        # one per kilobyte compared; `steps[j]` for the shapes that break before breaks[j].
        self.steps = [0]
        for r in self.breaks:
            by = self.broken[r]
            self.steps.append(self.steps[-1] + len(by) + sum(by) // 1024)
        self.by_length = sorted(values, key=lambda v: (len(v), v))  # for the search instead
        self.lengths = [len(v) for v in self.by_length]

    def stretches(self, line: str, at: list[int]) -> list[Span]:
        """The stretches of period `d` that hold the places `at` (sorted) of the head."""
        out: list[Span] = []
        i = 0
        while i < len(at):
            p = at[i]
            e = _periodic_end(line, self.period, p + MAX_TRIE_VALUE)
            out.append((p, e))
            i = bisect.bisect_right(at, e - MAX_TRIE_VALUE, i)
        return out

    def cost(self, stretches: list[Span]) -> int:
        """The steps `hits` takes on these stretches."""
        return sum(1 + bisect.bisect_right(self.periodic, e - p)
                   + self.steps[bisect.bisect_right(self.breaks, e - p)] for p, e in stretches)

    def hits(self, line: str, stretches: list[Span]) -> Iterator[Span]:
        n, d = len(line), self.period
        for p, e in stretches:
            room = e - p
            for length in self.periodic[:bisect.bisect_right(self.periodic, room)]:
                yield p, p + (room - length) // d * d + length
            if e == n:  # no break in the line: a value that breaks its period is not here
                continue
            for r in self.breaks[:bisect.bisect_right(self.breaks, room)]:
                q = e - r
                if (q - p) % d:
                    continue  # the head is not there
                for length, values in self.broken[r].items():
                    if q + length <= n and line[q:q + length] in values:
                        yield q, q + length


class _Matcher:
    """Finds every occurrence of a set of literal values in a line, overlaps included. Values
    of up to `MAX_TRIE_VALUE` characters go through one regex trie. A longer value (a quoted
    value runs to its closing quote) is looked for only where its first `MAX_TRIE_VALUE`
    characters, its head, found by a second trie, appear: so no position is walked for more
    than `MAX_TRIE_VALUE` characters however long the values are.

    On a line, the values under one head are resolved the cheaper of two ways: per stretch of
    the head's period (`_LongValues`), at a cost of the stretches times the values' distinct
    shapes, whatever the number of values (thousands of same-issuer tokens, one per line);
    or each value with `str.find` and its own period (`_long_hits`), at a cost of the values
    that fit the line times its length (a few values, a line full of different stretches)."""

    def __init__(self, values: Iterable[str]) -> None:
        values = set(values)
        self._short = _alternation(v for v in values if len(v) <= MAX_TRIE_VALUE)
        heads: dict[str, list[str]] = {}
        for v in values:
            if len(v) > MAX_TRIE_VALUE:
                heads.setdefault(v[:MAX_TRIE_VALUE], []).append(v)
        self._long = {head: _LongValues(head, vs) for head, vs in heads.items()}
        self._heads = _alternation(self._long)
        self._periods: dict[str, int] = {}  # computed for a long value once it is found

    def __bool__(self) -> bool:
        return self._short is not None or self._heads is not None

    def _period_of(self, value: str) -> int:
        if value not in self._periods:
            self._periods[value] = _period(value)
        return self._periods[value]

    def hits(self, line: str) -> Iterator[Span]:
        if self._short is not None:
            for hit in self._short.finditer(line):
                yield hit.start(), hit.end(1)
        if self._heads is None or len(line) <= MAX_TRIE_VALUE:
            return
        at: dict[str, list[int]] = {}  # head -> where it appears, in order
        for hit in self._heads.finditer(line):
            at.setdefault(hit.group(1), []).append(hit.start())
        n = len(line)
        for head in sorted(at):
            group = self._long[head]
            stretches = group.stretches(line, at[head])
            # Each in steps of a Python call and about a kilobyte of C-speed comparison.
            fit = bisect.bisect_right(group.lengths, n - at[head][0])
            per_stretch = group.cost(stretches)
            per_value = fit * (1 + n // 1024)
            if per_stretch <= per_value:
                yield from group.hits(line, stretches)
            else:
                for value in group.by_length[:fit]:
                    yield from _long_hits(line, value, self._period_of)


@dataclass
class ToolSecrets:
    """What to hide from a model in one tool's source."""

    values: frozenset[str] = frozenset()  # found by the rules, hidden wherever they appear
    flagged: dict[str, list[tuple[int, int]]] = field(default_factory=dict)  # gitleaks lines
    # A notebook's gitleaks lines as lines of its view (UNVAR-133): path -> (view, lines).
    # They apply when the text masked is that view; `flagged` when it is the JSON.
    view_flagged: dict[str, tuple[str, list[tuple[int, int]]]] = field(default_factory=dict)
    _shared: _Matcher | None = field(default=None, init=False, repr=False,
                                            compare=False)
    # path -> (digest of the text, its spans): verify and `ask` read a file more than once
    _cache: dict[str, tuple[str, dict[int, list[Span]]]] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._shared = _Matcher(self.values)

    def spans(self, path: str, text: str) -> dict[int, list[Span]]:
        """Character spans to hide in `text` (a file's whole content), by 0-based line."""
        lines = text.split("\n")
        out: dict[int, list[Span]] = {}

        def add(i: int, span: Span) -> None:
            out.setdefault(i, []).append(span)

        local: set[str] = set()  # this file's values: hidden on every line of it too
        short: dict[int, set[str]] = {}  # shorter values: hidden on their own line only
        for m in scan_text(path, text, mask=True):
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
            for span in _Matcher(found).hits(lines[i]):
                add(i, span)
        shared = _Matcher(self.values | local) if local else self._shared
        if shared:
            for i, line in enumerate(lines):
                for span in shared.hits(line):
                    add(i, span)
        if LONE_CR_RE.search(text):
            self._as_scanner_reads(path, text, lines, add)
        flagged = self.flagged.get(path, [])
        view = self.view_flagged.get(path)
        if view is not None and text == view[0]:
            flagged = view[1]
        for lo, hi in flagged:
            for i in range(max(lo, 1) - 1, min(hi, len(lines))):
                add(i, _content(lines[i]))
        return out

    def _as_scanner_reads(self, path: str, text: str, lines: list[str],
                          add: Callable[[int, Span], None]) -> None:
        """A lone CR ends a line where the scanner reads the file (universal newlines) but not
        in these lines, so a rule that reads line by line (a Kubernetes env value, a key body
        under its header) can find a value there that it misses here. Hide every value the
        rules find in the file read the scanner's way, wherever it is in the file."""
        found = scan_text(path, text.replace("\r\n", "\n").replace("\r", "\n"), mask=True)
        headers = {m.raw for m in found if m.rule == "private_key"}
        values = _Matcher({m.raw for m in found if m.rule != "private_key"})
        for i, line in enumerate(lines):
            for header in headers:
                if header in line:
                    self._pem_body(lines, i, header, add)
            for span in values.hits(line):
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
        # Keyed on the text itself: comparing is as cheap as hashing, and no digest of
        # credential-bearing text is computed.
        cached = self._cache.get(path)
        if cached is not None and cached[0] == text:
            spans = cached[1]
        else:
            spans = self.spans(path, text)
            self._cache[path] = (text, spans)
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


def view_lines_flagged(raw: str, view: str, flagged: list[tuple[int, int]],
                       code_lines: set[int] | None = None) -> list[tuple[int, int]]:
    """The view lines a notebook's or an n8n export's gitleaks lines stand for (UNVAR-133,
    UNVAR-232). gitleaks reads the JSON, where a cell's source or a Code node's code is JSON
    strings (one per line, or the whole source in one), so every string on a flagged JSON
    line is decoded and each view line equal to one of its lines is hidden. In a workflow
    (`code_lines`, the view lines of its Code nodes) that holds for Code-node lines only;
    its other nodes are JSON in the view, so a line of theirs is hidden when it holds one of
    the flagged line's values as JSON writes it. A flagged line in a stored output matches
    no view line: outputs' text is not part of the view."""
    raw_lines = raw.split("\n")
    wanted: set[str] = set()
    encoded: set[str] = set()
    for lo, hi in flagged:
        for i in range(max(lo, 1) - 1, min(hi, len(raw_lines))):
            for decoded in json_line_texts(raw_lines[i]):
                wanted.update(part.strip() for part in decoded.split("\n") if part.strip())
            if code_lines is not None:
                encoded.update(json.dumps(v, ensure_ascii=False)
                               for v in json_line_texts(raw_lines[i], keys=False) if v.strip())
    if not wanted and not encoded:
        return []
    if code_lines is None:
        return [(n, n) for n, line in enumerate(view.split("\n"), start=1)
                if line.strip() in wanted]
    return [(n, n) for n, line in enumerate(view.split("\n"), start=1)
            if (line.strip() in wanted if n in code_lines
                else any(e in line for e in encoded))]


def load_tool_secrets(source_root: Path, census, scanner_findings: Path) -> ToolSecrets:
    """The values the built-in rules find in the files the secrets scanner reads, and the
    lines gitleaks reported. `census` may be None (no inventory): then only the per-file
    rules and gitleaks lines apply. A notebook read cell by cell is read as the scanner reads
    it: its view and its stored outputs' text (UNVAR-133). An n8n export's view has its
    literal values masked already; they are hidden wherever else they appear in the tool,
    even when the scanner skips the export itself (UNVAR-232)."""
    values: set[str] = set()
    notebooks: dict[str, Notebook] = {}
    flows: dict[str, Workflow] = {}
    for rec in (census.files if census is not None else []):
        wf = load_workflow(source_root / rec.path) if is_workflow_name(rec.path) else None
        if wf is not None:
            flows[rec.path] = wf
            values.update(v for sec in wf.secrets if sec.plausible for v in sec.values
                          if len(v) >= MIN_SHARED_VALUE)
        reason = tree_skip_reason(rec)
        nb = (load_notebook(source_root / rec.path)
              if reason in (None, "over 5 MB") and is_notebook(rec.path) else None)
        if reason and nb is None:
            continue
        if nb is not None:
            notebooks[rec.path] = nb
            texts = [nb.view, *(o.text for _, o in nb.outputs())]
        else:
            try:
                texts = [read_file_text(source_root / rec.path)]
            except OSError:
                continue
        for text in texts:
            values.update(m.raw for m in scan_text(rec.path, text, mask=True)
                          if m.rule != "private_key" and len(m.raw) >= MIN_SHARED_VALUE)
    flagged = gitleaks_lines(scanner_findings)
    view_flagged: dict[str, tuple[str, list[tuple[int, int]]]] = {}
    for path, ranges in flagged.items():
        wf = flows.get(path)
        if wf is None and is_workflow_name(path):
            wf = load_workflow(source_root / path)
        if wf is not None:  # gitleaks read the export's JSON; the view is its nodes
            try:
                raw = raw_text(source_root / path)
            except OSError:
                continue
            code = {n.first_line + i for n in wf.code_nodes for i in range(n.lines)}
            view_flagged[path] = (wf.view, view_lines_flagged(raw, wf.view, ranges, code))
            continue
        nb = notebooks.get(path)
        if nb is None and is_notebook(path):
            nb = load_notebook(source_root / path)
        if nb is None:
            continue
        try:
            raw = read_file_text(source_root / path)
        except OSError:
            continue
        view_flagged[path] = (nb.view, view_lines_flagged(raw, nb.view, ranges))
    return ToolSecrets(values=frozenset(values), flagged=flagged, view_flagged=view_flagged)
