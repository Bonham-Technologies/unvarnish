from __future__ import annotations

import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MAX_PARSE_BYTES = 5_000_000

# Our language ids -> tree-sitter-language-pack names where they differ.
PACK_NAMES = {"c_sharp": "csharp"}
# Census languages the pack has no grammar for: never looked up, never reported missing.
# VBA has none (the pack's `vb` is VB.NET, which parses VBA procedures as errors): a macro
# workbook is measured by lines and split one unit per module (UNVAR-181).
NO_GRAMMAR = frozenset({"jupyter", "text", "vba"})
FETCH_HINT = "run `unvarnish grammars fetch` where GitHub is reachable, then rerun"
# The pack's default cache root; `grammars fetch --dir` sets it for the fetch (UNVAR-203).
CACHE_DIR_VAR = "TREE_SITTER_LANGUAGE_PACK_CACHE_DIR"

FUNCTION_NODE_TYPES: dict[str, set[str]] = {
    "python": {"function_definition"},
    "javascript": {"function_declaration", "method_definition", "arrow_function",
                   "function_expression", "generator_function_declaration"},
    "typescript": {"function_declaration", "method_definition", "arrow_function",
                   "function_expression", "generator_function_declaration"},
    "tsx": {"function_declaration", "method_definition", "arrow_function",
            "function_expression", "generator_function_declaration"},
    "go": {"function_declaration", "method_declaration", "func_literal"},
    "rust": {"function_item", "closure_expression"},
    "java": {"method_declaration", "constructor_declaration", "lambda_expression"},
    "c_sharp": {"method_declaration", "constructor_declaration", "local_function_statement"},
    "kotlin": {"function_declaration"},
    "ruby": {"method", "singleton_method"},
    "php": {"function_definition", "method_declaration"},
    "c": {"function_definition"},
    "cpp": {"function_definition"},
    "swift": {"function_declaration"},
    "scala": {"function_definition"},
    "lua": {"function_declaration", "function_definition"},
    "bash": {"function_definition"},
}

NESTING_NODE_TYPES = {
    "block", "statement_block", "compound_statement", "class_body", "function_body",
    "if_statement", "for_statement", "for_in_statement", "for_of_statement", "while_statement",
    "do_statement", "try_statement", "switch_statement", "match_statement", "with_statement",
    "elif_clause", "else_clause", "except_clause", "case_clause",
}
COMMENT_NODE_TYPES = {"comment", "line_comment", "block_comment", "doc_comment"}

# Callbacks passed straight to these are test-suite structure, not functions worth measuring.
TEST_RUNNER_CALLEES = {"describe", "it", "test", "suite", "context", "bench", "beforeEach",
                       "afterEach", "beforeAll", "afterAll", "before", "after"}
CALLBACK_NODE_TYPES = {"arrow_function", "function_expression", "function"}


def _callee_root(node: Any, source: bytes) -> str | None:
    """Root identifier of a call's callee: `describe`, `it.skip`, `test.each(...)(...)`."""
    while node is not None and node.type in {"member_expression", "call_expression",
                                             "subscript_expression"}:
        node = node.child_by_field_name("object") or node.child_by_field_name("function")
    if node is not None and node.type == "identifier":
        return source[node.start_byte:node.end_byte].decode("utf-8", "replace")
    return None


def _is_test_runner_callback(node: Any, source: bytes) -> bool:
    if node.type not in CALLBACK_NODE_TYPES:
        return False
    args = node.parent
    if args is None or args.type != "arguments":
        return False
    call = args.parent
    if call is None or call.type != "call_expression":
        return False
    return _callee_root(call.child_by_field_name("function"), source) in TEST_RUNNER_CALLEES


def pack_name(language: str) -> str:
    return PACK_NAMES.get(language, language)


@cache
def grammar_languages() -> list[str]:
    """The pack grammars Unvarnish loads, one for each language the census detects.

    The pack (2.x) ships no grammars: it downloads them from GitHub on first use. This is the
    list `unvarnish grammars fetch` downloads ahead of time, for CI, the image and laptops."""
    from unvarnish.analysis.languages import EXTENSION_MAP, FILENAME_MAP, SHEBANG_MAP

    ids = set(EXTENSION_MAP.values()) | set(FILENAME_MAP.values()) | set(SHEBANG_MAP.values())
    return sorted({pack_name(i) for i in ids - NO_GRAMMAR})


def _default_pack() -> Any:
    """A pack on the default cache root (`TREE_SITTER_LANGUAGE_PACK_CACHE_DIR`, else
    `~/.cache`), read when it is built.

    A new one per call: 2.x's Python `Pack` is unsendable, and using one from another thread
    raises pyo3's PanicException, a BaseException that `except Exception` misses. Building one
    costs microseconds; the per-thread parsers stay cached in `get_parser` (UNVAR-203)."""
    import tree_sitter_language_pack as tslp

    return tslp.Pack.default()


def _loads_from_cache(pack: Any, name: str) -> bool:
    """Whether `name`'s grammar loads from the cache past the pack's digest check.

    Never downloads; removes a grammar file that fails its digest (the pack's
    `language_cache_only` does so when the cache is writable)."""
    try:
        pack.language_cache_only(name)
        return True
    except Exception:
        return False


def grammar_status() -> tuple[str, list[str], int]:
    """(the pack's cache folder, grammars that don't load from it, grammars Unvarnish uses).

    Each grammar counts only if it loads from the cache: never downloads; removes a grammar
    file that fails its digest."""
    pack = _default_pack()
    names = grammar_languages()
    missing = [n for n in names if not _loads_from_cache(pack, n)]
    return str(pack.cache_dir()), missing, len(names)


# Grammars that failed to load in this process: our language id -> why. Shared by the threads
# of a parallel run, so each missing grammar is warned about once.
_unavailable: dict[str, str] = {}
_unavailable_lock = threading.Lock()


def grammar_unavailable(language: str) -> str | None:
    """Why `language`'s grammar failed to load in this process, or None if it never did."""
    return _unavailable.get(language)


def grammar_cached(language: str) -> bool:
    """Whether `language`'s grammar loads from the pack's cache. Never downloads; removes a
    grammar file that fails its digest."""
    try:
        return _loads_from_cache(_default_pack(), pack_name(language))
    except Exception:
        return False


def _note_unavailable(language: str, exc: Exception) -> None:
    reason = f"{type(exc).__name__}: {exc}"[:300]
    with _unavailable_lock:
        if language in _unavailable:
            return
        _unavailable[language] = reason
    log.warning("No tree-sitter grammar for %s (%s): its files are measured by line counts, "
                "without functions or structural units; %s.", language, reason, FETCH_HINT)


_parsers: dict[tuple[int, str], Any | None] = {}
_parsers_lock = threading.Lock()


def get_parser(language: str) -> Any | None:
    """A parser for `language`, or None when it has no grammar or the grammar can't be loaded.

    Each thread gets its own parser and reuses it: tools run in parallel threads, and a
    tree-sitter parser can't serve two at once (0.27 raises "the parser is already in use").
    A grammar not yet in the pack's cache is downloaded here; when that fails (no network, a
    GitHub outage) the failure is logged once and recorded for the census note (UNVAR-45)."""
    key = (threading.get_ident(), language)
    with _parsers_lock:
        if key in _parsers:
            return _parsers[key]
    parser = _load_parser(language)
    with _parsers_lock:
        return _parsers.setdefault(key, parser)


def _clear_parsers() -> None:
    with _parsers_lock:
        _parsers.clear()


get_parser.cache_clear = _clear_parsers  # type: ignore[attr-defined]


def _load_parser(language: str) -> Any | None:
    name = pack_name(language)
    if language in NO_GRAMMAR or name not in grammar_languages():
        return None
    # Failed once in this process: no other thread downloads it again, so every tool in a
    # parallel run measures the language the same way its census note says (UNVAR-45).
    if grammar_unavailable(language) is not None:
        return None
    try:
        from tree_sitter import Parser

        return Parser(_default_pack().language(name))
    except Exception as exc:
        _note_unavailable(language, exc)
        return None


class GrammarFetchError(RuntimeError):
    pass


def fetch_grammars(cache_dir: str | Path | None = None, attempts: int = 4,
                   backoff: float = 5.0,
                   sleep: Callable[[float], None] = time.sleep) -> tuple[str, list[str]]:
    """Download every grammar in `grammar_languages()` into the pack's cache, retrying with
    exponential backoff. Returns the cache directory and the grammars still missing, counted
    as `grammar_status` counts them: a grammar is there only if it loads.

    `cache_dir` is the base directory (the pack's TREE_SITTER_LANGUAGE_PACK_CACHE_DIR): the
    variable is set to it for the fetch and restored after, so the grammars land where a run
    that sets the variable loads them from. Grammars that load are not downloaded again; a
    file that does not load is replaced, and put back when the download fails (UNVAR-219)."""
    if cache_dir is None:
        return _fetch(attempts, backoff, sleep)
    before = os.environ.get(CACHE_DIR_VAR)
    os.environ[CACHE_DIR_VAR] = str(cache_dir)
    try:
        return _fetch(attempts, backoff, sleep)
    finally:
        if before is None:
            os.environ.pop(CACHE_DIR_VAR, None)
        else:
            os.environ[CACHE_DIR_VAR] = before


def _library_files(cache: Path, names: Iterable[str]) -> dict[str, Path]:
    """The library file in `cache` of each grammar in `names`.

    The file is not always named after the grammar (`python` is `..._python_orchard`) and the
    pack's Python API has no lookup, so this asks the pack which grammar it lists for an empty
    file of the same name in a scratch cache."""
    import tree_sitter_language_pack as tslp

    wanted = set(names)
    files: dict[str, Path] = {}
    with tempfile.TemporaryDirectory() as tmp:
        scratch = tslp.pack_with_config(tslp.PackConfig(cache_dir=tmp))
        libs = Path(scratch.cache_dir())
        libs.mkdir(parents=True)
        for file in cache.iterdir():
            empty = libs / file.name
            empty.touch()
            for name in wanted.intersection(scratch.downloaded_languages()):
                files[name] = file
            empty.unlink()
    return files


@contextmanager
def _unloadable_set_aside(pack: Any) -> Iterator[None]:
    """Move grammar files that don't load out of the pack's way, so it downloads them again.

    The pack removes a file that fails its digest, but takes any other file with a digest
    beside it as downloaded, loadable or not, and never replaces it. On the way out a file with
    no fresh copy is put back, so a failed download leaves the cache as it was."""
    missing = [n for n in grammar_languages() if not _loads_from_cache(pack, n)]
    stuck = sorted(set(missing) & set(pack.downloaded_languages()))
    if stuck:
        try:
            pack.prefetch([])  # downloads nothing; raises when the pack refuses the whole cache
        except Exception:
            stuck = []  # no file is at fault: the download reports the refusal
    libraries = _library_files(Path(pack.cache_dir()), stuck) if stuck else {}
    moved: list[tuple[Path, list[tuple[Path, Path]]]] = []
    try:
        for name, library in libraries.items():
            log.warning("the %s grammar in the cache does not load: downloading it again", name)
            pairs: list[tuple[Path, Path]] = []
            moved.append((library, pairs))
            for file in (library, library.with_name(library.name + ".sha256")):
                aside = file.with_name(file.name + ".unloadable")
                try:
                    file.replace(aside)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise GrammarFetchError(
                        f"the {name} grammar does not load and cannot be replaced: {exc}"
                    ) from exc
                pairs.append((file, aside))
        yield
    finally:
        for library, pairs in moved:
            fresh = library.exists()
            for file, aside in reversed(pairs):
                try:
                    if fresh:
                        aside.unlink()
                    else:
                        aside.replace(file)
                except OSError as exc:
                    log.warning("could not tidy up %s: %s", aside, exc)


def _fetch(attempts: int, backoff: float,
           sleep: Callable[[float], None]) -> tuple[str, list[str]]:
    pack = _default_pack()
    with _unloadable_set_aside(pack):
        _prefetch(pack, attempts, backoff, sleep)
    where, missing, _ = grammar_status()
    return where, missing


def _prefetch(pack: Any, attempts: int, backoff: float, sleep: Callable[[float], None]) -> None:
    names = grammar_languages()
    for attempt in range(1, attempts + 1):
        try:
            pack.prefetch(names)
            return
        except Exception as exc:
            if attempt >= attempts:
                raise GrammarFetchError(
                    f"gave up after {attempts} attempts: {type(exc).__name__}: {exc}") from exc
            delay = backoff * 2 ** (attempt - 1)
            log.warning("grammar download failed (attempt %d of %d, retrying in %gs): %s",
                        attempt, attempts, delay, exc)
            sleep(delay)


def _node_name(node: Any, source: bytes) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return source[name_node.start_byte:name_node.end_byte].decode("utf-8", "replace")
    # arrow functions / closures assigned to a variable: look at the parent declarator
    parent = node.parent
    if parent is not None and parent.type in {"variable_declarator", "assignment", "pair",
                                              "assignment_expression", "let_declaration"}:
        for child in parent.children:
            if child.type in {"identifier", "property_identifier",
                              "shorthand_property_identifier"}:
                return source[child.start_byte:child.end_byte].decode("utf-8", "replace")
    return "<anonymous>"


@dataclass(frozen=True)
class TreeMetrics:
    """What inventory measures in one parse tree."""

    spans: list[tuple[str, int, int]]  # each function's name, first and last line, in order
    max_nesting: int
    comment_lines: int


@cache
def _kind_ids(grammar: Any, language: str) -> tuple[frozenset[int], ...]:
    """The kind ids of `grammar` named as function, nesting and comment node types.

    Comparing a node's integer `kind_id` saves building its `type` string on every node. Every
    id whose name matches is included, so aliased kinds count exactly as matching on `type` did."""
    names = [grammar.node_kind_for_id(i) for i in range(grammar.node_kind_count)]

    def ids(wanted: set[str]) -> frozenset[int]:
        return frozenset(i for i, name in enumerate(names) if name in wanted)

    return (ids(FUNCTION_NODE_TYPES.get(language, set())), ids(NESTING_NODE_TYPES),
            ids(COMMENT_NODE_TYPES))


def _walk(root: Any, source: bytes, function_kinds: frozenset[int],
          nesting_kinds: frozenset[int], comment_kinds: frozenset[int]) -> TreeMetrics:
    """The one pre-order walk of a tree that inventory makes (UNVAR-54).

    A tree cursor visits each node once without building a list of children per node. Inventory
    used to walk every tree three times (functions, nesting, comments); on a 600,000-line tool
    the tree-sitter metrics were 201 s of a 205 s inventory."""
    spans: list[tuple[str, int, int]] = []
    best = comments = 0
    cursor = root.walk()
    nesting = [0]  # nesting depth of each ancestor of the cursor's node, its parent last
    while True:
        node = cursor.node
        kind = node.kind_id
        here = nesting[-1] + (kind in nesting_kinds)
        if here > best:
            best = here
        if kind in comment_kinds:
            comments += node.end_point.row - node.start_point.row + 1
        if kind in function_kinds and not _is_test_runner_callback(node, source):
            spans.append(
                (_node_name(node, source), node.start_point.row + 1, node.end_point.row + 1)
            )
        if cursor.goto_first_child():
            nesting.append(here)
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return TreeMetrics(spans=spans, max_nesting=best, comment_lines=comments)
            nesting.pop()


def tree_metrics(tree: Any, language: str, source: bytes) -> TreeMetrics:
    """Functions (minus test-runner callbacks), deepest nesting and comment lines of `tree`."""
    return _walk(tree.root_node, source, *_kind_ids(tree.language, language))
