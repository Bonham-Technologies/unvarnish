"""Duplicated code by token-window hashing (UNVAR-136), with the standard library only.

Each file the duplication scanner compares becomes a *segment*: a sequence of units, each a
tree-sitter leaf token (comments left out, so whitespace and comments never matter) or, for
a language without a grammar, a normalised line (whitespace collapsed, blank lines dropped).
A unit's value is a stable 61-bit hash of its text, so two tools hash alike.

A rolling (Karp-Rabin) hash over every `gram` consecutive units, and winnowing (Schleimer,
Wilkerson and Aiken, 2003) over every `window` consecutive gram hashes, selects about
2 / (window + 1) of the positions as fingerprints. With `gram + window - 1 == threshold`,
every run of `threshold` identical units shares at least one fingerprint, so:

- within a tool, each fingerprint that occurs twice is extended to the maximal identical
  run around it; runs of at least `threshold` units are clones, grouped by their content;
- across tools, `compare` joins the persisted fingerprints alone (`shared_code`), never the
  code.

Every step is linear in the units: one pass to hash, one to winnow, and each clone extended
once (a pair already inside a found clone is skipped), with the extension done by comparing
slices of an `array`, in C.
"""

from __future__ import annotations

import bisect
import hashlib
import heapq
import re
from array import array
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from unvarnish.analysis.treesitter import _kind_ids
from unvarnish.schemas.comparison import SharedCode
from unvarnish.schemas.duplication import DuplicationInventory

PRIME = (1 << 61) - 1
BASE = 1_000_003
MAX_WINDOW = 32
CHUNK = 256  # units compared per slice while extending a clone
LOOKBACK = 8  # earlier matches, nearest by start, a pair is checked against
Method = Literal["tokens", "lines"]

# Literal data (UNVAR-213): a clone made (almost) only of these units is a table, not code
# to consolidate. A token is a literal when its leaf kind names one (strings and their parts,
# numbers, booleans, null) or when its text is only brackets, separators, quotes or a sign.
LITERAL_KIND_RE = re.compile(
    r"string|number|integer|float|decimal|char|escape_sequence|boolean|rune|imaginary"
    r"|^(?:true|false|null|none|nil|undefined)$", re.IGNORECASE)
# The share of a clone's units that makes it data: a table's own name and `=` (`ROWS = [`)
# come with it, while code made mostly of string arguments (`print("...")`) stays under.
LITERAL_SHARE = 0.95
SEPARATOR_CHARS = frozenset(b",;:[](){}\"'`+-")
# A normalised line made only of literals and separators, for languages compared by lines.
# The repetition is possessive: each alternative is deterministic (a quote opens only a
# string, a digit only a number), and a backtracking `+` splits a run of digits in
# exponentially many ways before a failing fullmatch gives up.
LITERAL_LINE_RE = re.compile(
    r"""(?:\s|[,;:\[\](){}+-]|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'"""
    r"""|\d[\w.]*|(?:true|false|null|none|nil|undefined)\b)++""", re.IGNORECASE)


def window_sizes(threshold: int) -> tuple[int, int]:
    """(gram, window) whose winnowing guarantees a fingerprint in every run of `threshold`."""
    window = max(1, min(MAX_WINDOW, threshold // 3))
    return threshold - window + 1, window


@dataclass
class Segment:
    """One file, notebook cell or inline script, as units."""

    path: str
    cell: int | None
    language: str | None
    method: Method
    values: array = field(default_factory=lambda: array("q"))
    lines: array = field(default_factory=lambda: array("l"))  # each unit's line
    literal: bytearray = field(default_factory=bytearray)  # each unit: 1 when literal data

    @property
    def code_lines(self) -> int:
        """Lines that hold at least one unit."""
        lines = self.lines
        return sum(1 for i in range(len(lines)) if i == 0 or lines[i] != lines[i - 1])

    def gaps(self) -> str:
        """The lines between the first and the last line of code that hold no unit (blank,
        comment-only, or inside a multi-line token), as space-separated `<line>` or
        `<first>-<last>`, so a join counts lines of code, as the share's denominator does."""
        out = []
        held = sorted(set(self.lines))
        for prev, nxt in zip(held, held[1:], strict=False):
            if nxt > prev + 1:
                out.append(f"{prev + 1}" if nxt == prev + 2 else f"{prev + 1}-{nxt - 1}")
        return " ".join(out)


def _value(salt: bytes, text: bytes, memo: dict[bytes, int]) -> int:
    key = salt + text
    v = memo.get(key)
    if v is None:
        v = int.from_bytes(hashlib.blake2b(key, digest_size=8).digest(), "big") % PRIME
        memo[key] = v
    return v


def token_segment(seg: Segment, source: bytes, parser: Any, memo: dict[bytes, int],
                  line_offset: int = 0) -> Segment:
    """Fill `seg` with the leaf tokens of `source`'s parse tree, comments left out."""
    tree = parser.parse(source)
    comments = _kind_ids(tree.language, seg.language or "")[2]
    values, lines = seg.values, seg.lines
    cursor = tree.walk()
    while True:
        node = cursor.node
        if node.kind_id not in comments:
            if cursor.goto_first_child():
                continue
            start, end = node.start_byte, node.end_byte
            if end > start:
                text = source[start:end]
                values.append(_value(b"t", text, memo))
                lines.append(node.start_point.row + 1 + line_offset)
                seg.literal.append(LITERAL_KIND_RE.search(node.type) is not None
                                   or all(c in SEPARATOR_CHARS for c in text))
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return seg


def line_segment(seg: Segment, text: str, memo: dict[bytes, int],
                 line_offset: int = 0) -> Segment:
    """Fill `seg` with `text`'s normalised lines: whitespace collapsed, blank lines dropped."""
    for n, raw in enumerate(text.splitlines(), start=1 + line_offset):
        norm = " ".join(raw.split())
        if norm:
            seg.values.append(_value(b"l", norm.encode("utf-8"), memo))
            seg.lines.append(n)
            seg.literal.append(LITERAL_LINE_RE.fullmatch(norm) is not None)
    return seg


def gram_hashes(values: array, gram: int) -> array:
    """The rolling hash of every `gram` consecutive values."""
    out = array("q")
    n = len(values)
    if n < gram:
        return out
    top = pow(BASE, gram - 1, PRIME)
    h = 0
    for v in values[:gram]:
        h = (h * BASE + v) % PRIME
    out.append(h)
    for i in range(gram, n):
        h = ((h - values[i - gram] * top) * BASE + values[i]) % PRIME
        out.append(h)
    return out


def winnow(hashes: array, window: int) -> list[int]:
    """Indices of the hashes winnowing selects: the minimum of every `window` consecutive
    hashes, the rightmost on a tie, each recorded once. Empty when there are fewer than
    `window` hashes (the segment is shorter than the threshold)."""
    if len(hashes) < window:
        return []
    picked: list[int] = []
    dq: deque[int] = deque()
    last = -1
    for i, h in enumerate(hashes):
        while dq and hashes[dq[-1]] >= h:
            dq.pop()
        dq.append(i)
        if dq[0] <= i - window:
            dq.popleft()
        if i >= window - 1 and dq[0] != last:
            last = dq[0]
            picked.append(last)
    return picked


@dataclass(frozen=True)
class Place:
    segment: int
    line_start: int
    line_end: int


@dataclass
class CloneGroup:
    units: int  # identical units in each place
    places: list[Place]
    method: Method
    copies: int = 0  # copies found; more than places when copies share a line (UNVAR-213)

    @property
    def span(self) -> int:
        return sum(p.line_end - p.line_start + 1 for p in self.places)


@dataclass
class Clones:
    groups: list[CloneGroup]
    duplicated_lines: int
    lines: int
    fingerprints: list[str]  # per segment, the persisted string (FileFingerprints)


def _forward(vals: array, a: int, b: int) -> int:
    k = 0
    while vals[a + k:a + k + CHUNK] == vals[b + k:b + k + CHUNK]:
        k += CHUNK
    while vals[a + k] == vals[b + k]:
        k += 1
    return k


def _backward(vals: array, a: int, b: int) -> int:
    k = 0
    while a - k - CHUNK >= 0 and vals[a - k - CHUNK:a - k] == vals[b - k - CHUNK:b - k]:
        k += CHUNK
    while vals[a - k - 1] == vals[b - k - 1]:
        k += 1
    return k


def code_span(literal: bytearray, a0: int, length: int,
              threshold: int) -> tuple[int, int] | None:
    """The (offset, units) of a clone at `a0` that is code, not literal data, or None
    (UNVAR-213). A run of at least `threshold` literal units is a table. A piece between
    tables shorter than a quarter of `threshold` is trimmed off either end (the `ROWS = [`
    header of a table copied with a function). What remains, inner tables included (a
    function holds its list), counts when its units outside tables reach `threshold` and are
    under 95% literal."""
    if literal.count(1, a0, a0 + length) < threshold:  # no room for a table
        if literal.count(1, a0, a0 + length) >= LITERAL_SHARE * length:
            return None
        return 0, length
    pieces: list[tuple[int, int]] = []  # (start, end) between tables
    start = run = 0
    for i in range(length + 1):
        if i < length and literal[a0 + i]:
            run += 1
            continue
        if run >= threshold:
            if i - run > start:
                pieces.append((start, i - run))
            start = i
        run = 0
    if length > start:
        pieces.append((start, length))
    # A table's own header (`ROWS = [`, `export const ROWS = [`) or closing `]` is a few units;
    # code beside a list inside a function is more, and stays.
    stub = max(1, threshold // 4)
    while len(pieces) > 1 and pieces[0][1] - pieces[0][0] < stub:
        pieces.pop(0)
    while len(pieces) > 1 and pieces[-1][1] - pieces[-1][0] < stub:
        pieces.pop()
    code = sum(e - s for s, e in pieces)
    if code < threshold:
        return None
    lit = sum(literal.count(1, a0 + s, a0 + e) for s, e in pieces)
    if lit >= LITERAL_SHARE * code:
        return None
    return pieces[0][0], pieces[-1][1] - pieces[0][0]


def separate_copies(positions: set[int], length: int) -> int:
    """How many of a clone's places do not overlap: a line that repeats itself matches itself
    shifted, which is one copy, not two (UNVAR-169, UNVAR-213)."""
    copies, end = 0, -1
    for p in sorted(positions):
        if p >= end:
            copies, end = copies + 1, p + length
    return copies


def find_clones(segments: Sequence[Segment], thresholds: dict[str, int]) -> Clones:
    """Clone groups within `segments` and each segment's fingerprints.

    `thresholds` holds the minimum units of a clone per method ("tokens", "lines")."""
    # One array of every segment's values, a unique negative sentinel before and after each,
    # so no comparison runs across a segment's ends.
    vals = array("q", [-1])
    literal = bytearray(1)  # parallel to vals: 1 for a unit of literal data, 0 at sentinels
    starts: list[int] = []
    buckets: dict[int, list[int]] = {}
    fingerprints: list[str] = []
    for n, seg in enumerate(segments):
        start = len(vals)
        starts.append(start)
        vals.extend(seg.values)
        vals.append(-2 - n)
        literal.extend(seg.literal if len(seg.literal) == len(seg.values)
                       else bytes(len(seg.values)))
        literal.append(0)
        gram, window = window_sizes(thresholds[seg.method])
        hashes = gram_hashes(seg.values, gram)
        entries = []
        for i in winnow(hashes, window):
            h = hashes[i]
            buckets.setdefault(h, []).append(start + i)
            first, last = seg.lines[i], seg.lines[i + gram - 1]
            entries.append(f"{h:x}:{first}" if first == last else f"{h:x}:{first}-{last}")
        fingerprints.append(" ".join(entries))

    pairs = sorted((ps[0], q) for ps in buckets.values() if len(ps) > 1 for q in ps[1:])
    by_delta: dict[int, int] = {}  # offset between the places -> end of the last match
    # The matches found so far, by where their second place starts: (b0, end of the second
    # place, end of the first). Every match starts its first place at or before x (pairs come
    # in x order), so (x, y) is inside one when its first place still holds x and its second
    # holds y. A lookup checks the few nearest by start, never every match: thousands of
    # copies of one block would otherwise compare each pair with every earlier match. A
    # match found at the end of the scan is dropped once x is past it (`ends`, a heap).
    b_starts: list[int] = []
    b_spans: list[tuple[int, int]] = []
    ends: list[int] = []
    expired = 0
    groups: dict[tuple[int, bytes], set[int]] = {}
    for x, y in pairs:
        delta = y - x
        if by_delta.get(delta, -1) > x:
            continue  # inside a clone already found at this offset
        while ends and ends[0] <= x:
            heapq.heappop(ends)
            expired += 1
        if expired > LOOKBACK and 2 * expired > len(b_starts):
            live = [(b, s) for b, s in zip(b_starts, b_spans, strict=True) if s[1] > x]
            b_starts, b_spans = [b for b, _ in live], [s for _, s in live]
            expired = 0
        k = bisect.bisect_right(b_starts, y)
        if any(y < b1 and a1 > x for b1, a1 in b_spans[max(0, k - LOOKBACK):k]):
            continue  # inside a clone already found at another offset (a repeated pattern)
        back = _backward(vals, x, y)
        length = back + _forward(vals, x, y)
        a0, b0 = x - back, y - back
        by_delta[delta] = a0 + length
        k = bisect.bisect_right(b_starts, b0)
        b_starts.insert(k, b0)
        b_spans.insert(k, (b0 + length, a0 + length))
        heapq.heappush(ends, a0 + length)
        seg = bisect.bisect_right(starts, a0) - 1
        if length < thresholds[segments[seg].method]:
            continue
        # Literal data is a table, not code to consolidate (UNVAR-213): tables at the ends
        # are trimmed off, so a function copied with a table is still reported.
        span = code_span(literal, a0, length, thresholds[segments[seg].method])
        if span is None:
            continue
        off, n = span
        key = (n, hashlib.blake2b(vals[a0 + off:a0 + off + n].tobytes(),
                                  digest_size=16).digest())
        groups.setdefault(key, set()).update((a0 + off, b0 + off))

    out: list[CloneGroup] = []
    duplicated: dict[int, set[int]] = {}
    for (length, _), positions in groups.items():
        places = []
        cited: set[tuple[str, int | None, int, int]] = set()
        for p in sorted(positions):
            n = bisect.bisect_right(starts, p) - 1
            seg = segments[n]
            i = p - starts[n]
            place = Place(n, seg.lines[i], seg.lines[i + length - 1])
            duplicated.setdefault(n, set()).update(seg.lines[i:i + length])
            # A repeat inside one line (or two inline scripts on one line) matches itself
            # shifted: both places cite one range, so it is listed once (UNVAR-169).
            key = (seg.path, seg.cell, place.line_start, place.line_end)
            if key not in cited:
                cited.add(key)
                places.append(place)
        n0 = places[0].segment
        out.append(CloneGroup(units=length, places=places, method=segments[n0].method,
                              copies=separate_copies(positions, length)))
    out.sort(key=lambda g: (-g.span, -len(g.places), g.places[0].segment,
                            g.places[0].line_start))
    return Clones(groups=out, duplicated_lines=sum(len(s) for s in duplicated.values()),
                  lines=sum(s.code_lines for s in segments), fingerprints=fingerprints)


# --- across tools: a join of the persisted fingerprints ---------------------------------------

def _ranges(text: str) -> list[tuple[int, int]]:
    """`<line>` or `<first>-<last>` items, space-separated, as (first, last)."""
    out = []
    for item in text.split():
        first, _, last = item.partition("-")
        out.append((int(first), int(last or first)))
    return out


Entries = list[tuple[int, list[tuple[int, int, int]], list[tuple[int, int]]]]


def _entries(inv: DuplicationInventory) -> Entries:
    """Each file's lines compared, its fingerprints as (hash, first line, last line) and the
    lines without code between them."""
    out = []
    for f in inv.files:
        fps = []
        for entry in f.fingerprints.split():
            digest, _, span = entry.partition(":")
            first, last = _ranges(span)[0]
            fps.append((int(digest, 16), first, last))
        out.append((f.lines, fps, _ranges(f.gaps)))
    return out


def _covered(entries: Entries, other: set[int]) -> int:
    """Lines of code of these files under a fingerprint `other` holds too: the lines the
    shared fingerprints span, less the lines without code among them."""
    total = 0
    for lines, fps, gaps in entries:
        spans: list[list[int]] = []
        for a, b in sorted((a, b) for h, a, b in fps if h in other):
            if spans and a <= spans[-1][1] + 1:
                spans[-1][1] = max(spans[-1][1], b)
            else:
                spans.append([a, b])
        count = sum(b - a + 1 for a, b in spans)
        g = 0
        for a, b in spans:  # both sorted and disjoint: one pass
            while g < len(gaps) and gaps[g][1] < a:
                g += 1
            k = g
            while k < len(gaps) and gaps[k][0] <= b:
                count -= min(b, gaps[k][1]) - max(a, gaps[k][0]) + 1
                k += 1
        total += min(count, lines)
    return total


def shared_code(invs: Sequence[DuplicationInventory]) -> list[SharedCode]:
    """Every pair of tools, in the order given: the lines of the smaller tool (fewer lines
    compared; the first on a tie) whose fingerprints the other tool holds too, and their
    share of its lines. Two sets made with different thresholds are not comparable."""
    entries = [_entries(inv) for inv in invs]
    sets = [{h for _, fps, _ in e for h, _, _ in fps} for e in entries]
    out: list[SharedCode] = []
    for i, a in enumerate(invs):
        for j in range(i + 1, len(invs)):
            b = invs[j]
            small, big = (i, j) if a.lines <= b.lines else (j, i)
            row = SharedCode(tools=[a.tool, b.tool], smaller=invs[small].tool)
            if (a.min_tokens, a.min_lines) == (b.min_tokens, b.min_lines):
                row.lines = _covered(entries[small], sets[big])
                row.share = row.lines / invs[small].lines if invs[small].lines else 0.0
            out.append(row)
    return out
