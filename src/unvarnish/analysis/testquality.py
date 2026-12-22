"""How much a tool's tests check (UNVAR-180), read from the source alone.

Three measures, none of which runs a test, starts a process or asks a model:

- `count_test_lines`: the census lines of live test files in a programming language (fixture
  JSON, YAML and the like, and docs, left out), against the tool's source lines.
- `measure_test_functions`: test functions found with tree-sitter in Python, JavaScript,
  TypeScript, Go, Java, C# and Rust, each marked as asserting something (directly, through a
  same-file helper, or by declaration such as `@Test(expected=...)` or `#[should_panic]`) and
  as skipped. Rust's tests are `#[test]` functions (`#[tokio::test]` and the like), found in
  test files and in the `#[cfg(test)]` modules of its source files, and its assertions are the
  `assert*!` macros (UNVAR-227). Other languages are named as not measured; a supported
  language whose grammar is not on disk is named "grammar not installed", and is never
  downloaded.
- `find_test_runners`: CI files and package scripts that run the suite. Every file read is
  chosen from live census records, never by globbing or opening a path under the root.

Names here never start with `test`, or pytest would collect them.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from unvarnish.analysis.languages import CONFIG_LANGS, DOC_LANGS, Classification
from unvarnish.analysis.treesitter import (
    MAX_PARSE_BYTES,
    _callee_root,
    get_parser,
    grammar_cached,
)
from unvarnish.analysis.workbooks import is_workbook, read_file_bytes
from unvarnish.schemas.inventory import Census, FileRecord

MEASURED = ("python", "javascript", "typescript", "tsx", "go", "java", "c_sharp", "rust")
# Languages whose tests also live in source files: Rust's `#[cfg(test)] mod tests`.
INLINE_TEST_LANGS = frozenset({"rust"})
NOT_INSTALLED = "grammar not installed"

# --- test functions -----------------------------------------------------------------------

# A call whose last name starts with one of these verbs, ending there or going on with `_`, a
# digit or a capital, asserts something: `assert_called`, `assertEqual`, `check_output` (it
# raises when the command fails), never `checkout` or `expected_value`.
ASSERT_NAME_RE = re.compile(
    r"^_?(?:[Aa]ssert|[Ee]xpect|[Vv]erify|[Cc]heck|[Ee]nsure|[Ss]hould)(?=$|[_A-Z0-9])")
PY_NOT_ASSERT_NAMES = {"ensure_future"}  # asyncio's, which schedules a coroutine
PY_ASSERT_NAMES = {"raises", "warns", "fail", "deprecated_call"}
PY_SKIP_DECORATOR_RE = re.compile(
    r"^@\s*(?:pytest\s*\.\s*mark\s*\.\s*skip(?:if)?|(?:unittest\s*\.\s*)?skip(?:If|Unless)?)\b")
JS_TEST_ROOTS = {"it", "test", "specify", "xit", "xtest"}
JS_SKIPPED_ROOTS = {"xit", "xtest"}
JS_SKIP_PROPS = {"skip", "todo", "fixme"}
# `test.describe(...)`, `test.beforeEach(...)`, `test.step(...)`: suite structure, not a test.
JS_NOT_TEST_PROPS = {"describe", "beforeEach", "afterEach", "beforeAll", "afterAll", "step",
                     "use", "extend"}
JS_SUITE_ROOTS = {"describe", "context", "suite"}
JS_SKIPPED_SUITE_ROOTS = {"xdescribe", "xcontext", "xsuite"}
JS_ASSERT_ROOTS = {"expect", "assert", "should"}
# AVA's and tap's assertions on the test's own `t`: `t.is(a, b)`, `t.deepEqual(a, b)`.
JS_T_ASSERTS = {"is", "not", "true", "false", "truthy", "falsy", "deepEqual", "notDeepEqual",
                "like", "throws", "throwsAsync", "notThrows", "notThrowsAsync", "regex",
                "notRegex", "snapshot", "pass", "fail", "ok", "notOk", "equal", "notEqual",
                "same", "notSame", "strictSame", "strictNotSame", "match", "notMatch", "has",
                "hasStrict", "error", "rejects", "resolves", "resolveMatch", "matchSnapshot"}
JS_CALLBACKS = {"arrow_function", "function_expression", "function"}
GO_TEST_NAME_RE = re.compile(r"^Test(?![a-z])")
GO_T_ASSERT_RE = re.compile(r"^(Error|Fatal|Fail)")
GO_T_SKIP = {"Skip", "Skipf", "SkipNow"}
GO_TESTING_TYPE_RE = re.compile(r"^\*?\s*testing\s*\.\s*(T|B|F|TB)$")
JAVA_TEST_ANNOTATIONS = {"Test", "ParameterizedTest", "RepeatedTest", "TestFactory",
                         "TestTemplate"}
JAVA_SKIP_ANNOTATIONS = {"Ignore", "Disabled"}
JAVA_ASSERT_RE = re.compile(r"^(assert|fail$|verify|expect|andExpect)")  # andExpect: MockMvc
# REST-assured checks the response in a `then()` chain: `.then().statusCode(200)`.
JAVA_THEN_ASSERTS = {"statusCode", "body", "assertThat", "contentType", "header", "headers",
                     "cookie", "cookies", "statusLine", "time", "spec", "rootPath"}
JAVA_CHAIN_HOPS = 50  # how far back along a call chain `then()` is looked for
CS_TEST_ATTRIBUTES = {"Test", "TestCase", "TestCaseSource", "Fact", "Theory", "TestMethod",
                      "DataTestMethod"}
CS_SKIP_RE = re.compile(r"^\s*Skip\s*=")
# An attribute is matched by its path's last segment, never its arguments: `#[test]`,
# `#[tokio::test]`, `#[sqlx::test]` are tests; `#[cfg(test)]` is not, nor does
# `#[cfg_attr(windows, ignore)]` skip one.
RUST_TEST_ATTRIBUTES = {"test", "rstest", "test_case", "wasm_bindgen_test"}
# A source file is parsed only when its bytes hold such an attribute; bounded and linear.
RUST_TEST_ATTRIBUTE_RE = re.compile(
    rb"#\s*\[\s*(?:[A-Za-z_]\w*\s*::\s*)*(?:test|rstest|test_case|wasm_bindgen_test)\s*[\](]")
RUST_MACRO_PREFIX_RE = re.compile(r"^(?:debug_|prop_)")  # debug_assert!, prop_assert_eq!
# `Option::expect` and `Result::expect` unwrap; mockall's `expect_get()` still asserts.
RUST_NOT_ASSERT_NAMES = {"expect"}


@dataclass
class SuiteFunction:
    """One test function: where it is, and whether it asserts anything or is skipped."""

    path: str
    language: str
    name: str
    line_start: int
    line_end: int
    asserts: bool = False
    skipped: bool = False


@dataclass
class SuiteMeasure:
    functions: list[SuiteFunction] = field(default_factory=list)
    measured: list[str] = field(default_factory=list)  # languages whose tests were parsed
    # Languages of test code not parsed, by name: "rust", "java (grammar not installed)".
    not_measured: list[str] = field(default_factory=list)

    @property
    def assertion_free(self) -> list[SuiteFunction]:
        """Tests that assert nothing; a skipped test is never one of them."""
        return [f for f in self.functions if not f.asserts and not f.skipped]

    @property
    def skipped(self) -> int:
        return sum(1 for f in self.functions if f.skipped)


@dataclass
class _Frame:
    """A function open during the walk: a test, or a helper a test may call."""

    name: str  # "" when no call can name it (a JavaScript test's description)
    end: int
    test: SuiteFunction | None = None
    asserts: bool = False
    calls: set[str] = field(default_factory=set)  # names it calls itself, not nested frames'
    skips: bool = False  # it, or a function nested in it, skips at run time
    parent: _Frame | None = None  # the frame it is nested in


def _text(node: Any, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _field_text(node: Any, name: str, src: bytes) -> str:
    child = node.child_by_field_name(name)
    return _text(child, src) if child is not None else ""


def _last_segment(name: str) -> str:
    return name.rsplit(".", 1)[-1].strip()


class _File:
    """The state of one file's walk, and the language rules that feed it."""

    def __init__(self, path: str, language: str, src: bytes) -> None:
        self.path, self.language, self.src = path, language, src
        self.stack: list[_Frame] = []
        self.frames: list[_Frame] = []
        self.skip_until: list[int] = []  # ends of skipped JS suites (describe.skip)
        self.testing_names = {"t"}  # Go: parameters of type *testing.T and the like
        # The ancestors of the node being visited, outermost first: `node.parent` costs time
        # in the depth of the tree, so handlers look up here instead.
        self.ancestors: list[Any] = []
        self.class_skips: dict[tuple[int, int], bool] = {}  # enclosing_class's memo
        # The classes among those ancestors, outermost first, kept by the walk so a method
        # finds its enclosing class without scanning a deep nest of non-class ancestors
        # (Java anonymous classes, C# local functions).
        self.classes: list[Any] = []

    def enclosing_class(self, skips: Callable[[Any], bool]) -> tuple[Any, bool]:
        """The innermost enclosing class_declaration, or None, and whether `skips` holds for
        it or for any class around it. Memoised per class and read from the walk's own list
        of enclosing classes, so each class is looked at once however deep the nest."""
        anc = self.classes
        fresh: list[Any] = []  # classes not yet in the memo, innermost first
        known = False
        for i in range(len(anc) - 1, -1, -1):
            a = anc[i]
            key = (a.start_byte, a.end_byte)
            if key in self.class_skips:
                known = self.class_skips[key]
                if not fresh:
                    return a, known
                break
            fresh.append(a)
        for a in reversed(fresh):  # outermost first, each inheriting the one around it
            known = known or skips(a)
            self.class_skips[(a.start_byte, a.end_byte)] = known
        return (fresh[0], known) if fresh else (None, False)

    def up(self, n: int = 1) -> Any:
        """The nth ancestor of the node being visited (1: its parent), or None."""
        return self.ancestors[-n] if len(self.ancestors) >= n else None

    def close_before(self, start: int) -> None:
        while self.stack and self.stack[-1].end <= start:
            self.stack.pop()
        while self.skip_until and self.skip_until[-1] <= start:
            self.skip_until.pop()

    def push(self, node: Any, name: str, test_name: str | None = None, *,
             skipped: bool = False, asserts: bool = False) -> None:
        test = None
        if test_name is not None:
            test = SuiteFunction(path=self.path, language=self.language, name=test_name,
                                 line_start=node.start_point.row + 1,
                                 line_end=node.end_point.row + 1,
                                 skipped=skipped or bool(self.skip_until))
        frame = _Frame(name=name, end=node.end_byte, test=test, asserts=asserts,
                       parent=self.stack[-1] if self.stack else None)
        self.frames.append(frame)
        self.stack.append(frame)

    def call(self, name: str, asserts: bool, skips: bool = False) -> None:
        """Recorded on the innermost frame only; `finish` carries it to the frames around it,
        so a call costs the same however deep it is nested."""
        if not self.stack:
            return
        frame = self.stack[-1]
        if name:
            frame.calls.add(name)
        frame.asserts = frame.asserts or asserts
        frame.skips = frame.skips or skips

    def assertion(self) -> None:
        if self.stack:
            self.stack[-1].asserts = True

    def finish(self) -> list[SuiteFunction]:
        """A frame asserts when it, a frame nested in it, or a same-file helper it calls
        asserts, through any number of helpers in between: one worklist pass over a
        reverse call index, linear in frames and calls. A skip reaches the tests around it."""
        callers: dict[str, list[_Frame]] = {}
        for f in self.frames:
            for name in f.calls:
                callers.setdefault(name, []).append(f)
        work = [f for f in self.frames if f.asserts]
        done: set[str] = set()  # names whose callers are already marked
        while work:
            f = work.pop()
            nxt = [f.parent] if f.parent is not None else []
            if f.name and f.name not in done:
                done.add(f.name)
                nxt += callers.get(f.name, [])
            for g in nxt:
                if not g.asserts:
                    g.asserts = True
                    work.append(g)
        for f in reversed(self.frames):  # children come after their parent: inside out
            if f.skips and f.parent is not None:
                f.parent.skips = True
        out = []
        for f in self.frames:
            if f.test is not None:
                f.test.asserts = f.asserts
                f.test.skipped = f.test.skipped or f.skips
                out.append(f.test)
        return out


# --- Python ---

def _py_decorators(parent: Any, src: bytes) -> list[str]:
    """The decorators on a definition, given its parent node."""
    if parent is None or parent.type != "decorated_definition":
        return []
    return [_text(c, src) for c in parent.children if c.type == "decorator"]


def _py_function(node: Any, st: _File) -> None:
    src = st.src
    name = _field_text(node, "name", src)
    parent = st.up(1)
    decorators = _py_decorators(parent, src)
    k = 2 if parent is not None and parent.type == "decorated_definition" else 1
    outer = st.up(k)  # the block or module the definition is in
    cls = None
    if outer is not None and outer.type == "block" and (c := st.up(k + 1)) is not None \
            and c.type == "class_definition":
        cls = c
    is_test = name.startswith("test") and outer is not None and (
        outer.type == "module" or cls is not None)
    skipped = any(PY_SKIP_DECORATOR_RE.match(d) for d in decorators)
    if cls is not None:
        skipped = skipped or any(PY_SKIP_DECORATOR_RE.match(d)
                                 for d in _py_decorators(st.up(k + 2), src))
    st.push(node, name, name if is_test else None, skipped=skipped)


def _py_call(node: Any, st: _File) -> None:
    func = node.child_by_field_name("function")
    if func is None:
        return
    obj = ""
    if func.type == "attribute":
        last = _field_text(func, "attribute", st.src)
        obj = _field_text(func, "object", st.src)
    else:
        last = _text(func, st.src) if func.type == "identifier" else ""
    asserts = (bool(ASSERT_NAME_RE.match(last)) and last not in PY_NOT_ASSERT_NAMES) \
        or last in PY_ASSERT_NAMES
    skips = (last == "skip" and obj == "pytest") or last == "skipTest"
    st.call(last, asserts, skips)


# --- JavaScript, TypeScript ---

def _js_chain(node: Any, src: bytes) -> list[str]:
    """The property names along a callee's member chain: `it.each(...)` -> ["each"]."""
    props: list[str] = []
    while node is not None and node.type in {"member_expression", "call_expression",
                                             "subscript_expression"}:
        if node.type == "member_expression":
            props.append(_field_text(node, "property", src))
            node = node.child_by_field_name("object")
        elif node.type == "call_expression":
            node = node.child_by_field_name("function")
        else:
            node = node.child_by_field_name("object")
    return props


def _js_name(args: Any, src: bytes) -> str:
    for child in args.named_children:
        if child.type in {"string", "template_string"}:
            text = _text(child, src)
            return text[1:-1] if len(text) >= 2 else text
        break
    return "<unnamed>"


def _js_call(node: Any, st: _File) -> None:
    src = st.src
    func = node.child_by_field_name("function")
    if func is None:
        return
    root = _callee_root(func, src) or ""
    props = _js_chain(func, src)
    last = props[0] if props else (root if func.type == "identifier" else "")
    asserts = root in JS_ASSERT_ROOTS or any(
        p.startswith("assert") or p in {"expect", "should"} for p in props) or (
        root == "t" and len(props) == 1 and props[0] in JS_T_ASSERTS)
    st.call(last, asserts)
    args = node.child_by_field_name("arguments")
    if (root in JS_SKIPPED_SUITE_ROOTS
            or ((root in JS_SUITE_ROOTS or "describe" in props) and "skip" in props)):
        st.skip_until.append(node.end_byte)
        return
    if root not in JS_TEST_ROOTS or set(props) & JS_NOT_TEST_PROPS or args is None:
        return
    has_callback = any(c.type in JS_CALLBACKS for c in args.named_children)
    if not has_callback and "todo" not in props:
        return
    skipped = root in JS_SKIPPED_ROOTS or bool(set(props) & JS_SKIP_PROPS)
    st.push(node, "", _js_name(args, src), skipped=skipped)


JS_NAMING_PARENTS = {"variable_declarator", "assignment", "pair", "assignment_expression"}
JS_NAME_KINDS = {"identifier", "property_identifier", "shorthand_property_identifier"}


def _js_function(node: Any, st: _File) -> None:
    """A named function, or an arrow function or closure assigned to a name (as
    `treesitter._node_name` reads it, with the parent from the walk's ancestors)."""
    src = st.src
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        st.push(node, _text(name_node, src))
        return
    parent = st.up(1)
    if parent is not None and parent.type in JS_NAMING_PARENTS:
        for child in parent.children:
            if child.type in JS_NAME_KINDS:
                st.push(node, _text(child, src))
                return


# --- Go ---

def _go_function(node: Any, st: _File) -> None:
    src = st.src
    params = node.child_by_field_name("parameters")
    for p in params.named_children if params is not None else []:
        if p.type == "parameter_declaration" and \
                GO_TESTING_TYPE_RE.match(_field_text(p, "type", src)):
            st.testing_names.update(_text(c, src) for c in p.children_by_field_name("name"))
    if node.type == "func_literal":
        return
    name = _field_text(node, "name", src)
    is_test = (node.type == "function_declaration" and st.path.endswith("_test.go")
               and bool(GO_TEST_NAME_RE.match(name)) and name != "TestMain")
    st.push(node, name, name if is_test else None)


def _go_call(node: Any, st: _File) -> None:
    src = st.src
    func = node.child_by_field_name("function")
    if func is None:
        return
    operand = ""
    if func.type == "selector_expression":
        last = _field_text(func, "field", src)
        op = func.child_by_field_name("operand")
        operand = _text(op, src) if op is not None and op.type == "identifier" else ""
    else:
        last = _text(func, src) if func.type == "identifier" else ""
    on_t = operand in st.testing_names
    asserts = ((on_t and bool(GO_T_ASSERT_RE.match(last))) or operand in {"assert", "require"}
               or last in {"Expect", "Ω"}
               or (func.type == "selector_expression" and last in {"Require", "Assert"}))
    st.call(last, asserts, skips=on_t and last in GO_T_SKIP)


# --- Java ---

def _java_annotations(node: Any, src: bytes) -> list[tuple[str, Any]]:
    out = []
    for child in node.children:
        if child.type == "modifiers":
            for a in child.children:
                if a.type in {"marker_annotation", "annotation"}:
                    out.append((_last_segment(_field_text(a, "name", src)), a))
    return out


def _java_method(node: Any, st: _File) -> None:
    src = st.src
    name = _field_text(node, "name", src)
    annotations = _java_annotations(node, src)
    names = {n for n, _ in annotations}
    cls, class_skipped = st.enclosing_class(lambda c: any(
        n in JAVA_SKIP_ANNOTATIONS for n, _ in _java_annotations(c, src)))
    junit3 = cls is not None and name.startswith("test") and _field_text(
        cls, "superclass", src).endswith("TestCase")
    is_test = bool(names & JAVA_TEST_ANNOTATIONS) or junit3
    skipped = bool(names & JAVA_SKIP_ANNOTATIONS) or class_skipped
    expected = any(n == "Test" and a.type == "annotation"
                   and re.search(r"\bexpected\s*=", _field_text(a, "arguments", src))
                   for n, a in annotations)
    st.push(node, name, name if is_test else None, skipped=skipped, asserts=expected)


def _java_then(node: Any, src: bytes) -> bool:
    """The call is chained on a `then()` within JAVA_CHAIN_HOPS calls (bounded, so a long
    chain costs linear time)."""
    obj = node.child_by_field_name("object")
    for _ in range(JAVA_CHAIN_HOPS):
        if obj is None or obj.type != "method_invocation":
            return False
        if _field_text(obj, "name", src) == "then":
            return True
        obj = obj.child_by_field_name("object")
    return False


def _java_call(node: Any, st: _File) -> None:
    name = _field_text(node, "name", st.src)
    asserts = bool(JAVA_ASSERT_RE.match(name)) or (
        name in JAVA_THEN_ASSERTS and _java_then(node, st.src))
    st.call(name, asserts)


# --- C# ---

def _cs_attributes(node: Any, src: bytes) -> list[tuple[str, Any]]:
    out = []
    for child in node.children:
        if child.type == "attribute_list":
            for a in child.named_children:
                if a.type == "attribute":
                    n = _last_segment(_field_text(a, "name", src))
                    out.append((n.removesuffix("Attribute") or n, a))
    return out


def _cs_method(node: Any, st: _File) -> None:
    src = st.src
    name = _field_text(node, "name", src)
    attrs = _cs_attributes(node, src)
    names = {n for n, _ in attrs}
    skipped = "Ignore" in names or any(
        n in {"Fact", "Theory"} and any(
            arg.type == "attribute_argument" and CS_SKIP_RE.match(_text(arg, src))
            for lst in a.named_children if lst.type == "attribute_argument_list"
            for arg in lst.named_children)
        for n, a in attrs)
    skipped = skipped or st.enclosing_class(lambda c: "Ignore" in {
        n for n, _ in _cs_attributes(c, src)})[1]
    is_test = node.type == "method_declaration" and bool(names & CS_TEST_ATTRIBUTES)
    st.push(node, name, name if is_test else None, skipped=skipped,
            asserts="ExpectedException" in names)


def _cs_call(node: Any, st: _File) -> None:
    src = st.src
    func = node.child_by_field_name("function")
    if func is None:
        return
    receiver = ""
    target = func
    if func.type == "member_access_expression":
        receiver = _last_segment(_field_text(func, "expression", src))
        target = func.child_by_field_name("name")
    if target is not None and target.type == "generic_name":
        target = next((c for c in target.named_children if c.type == "identifier"), None)
    last = _text(target, src) if target is not None and target.type == "identifier" else ""
    asserts = receiver.endswith("Assert") or last.startswith(("Should", "Verify"))
    st.call(last, asserts)


# --- Rust ---

def _rust_path_last(node: Any, src: bytes) -> str:
    """The last segment of a path: `tokio::test` -> "test", `assert_eq` -> "assert_eq"."""
    if node is None:
        return ""
    if node.type == "scoped_identifier":
        return _field_text(node, "name", src)
    return _text(node, src) if node.type == "identifier" else ""


def _rust_attributes(node: Any, src: bytes) -> set[str]:
    """The last path segment of each outer attribute on an item; the pack's grammar puts them
    in an `attributes` child of the item. Arguments are never read."""
    out: set[str] = set()
    for child in node.children:
        if child.type != "attributes":
            continue
        for item in child.named_children:
            if item.type != "attribute_item":
                continue
            for attr in item.named_children:
                if attr.type == "attribute" and attr.named_children:
                    out.add(_rust_path_last(attr.named_children[0], src))
    return out


def _rust_function(node: Any, st: _File) -> None:
    name = _field_text(node, "name", st.src)
    attrs = _rust_attributes(node, st.src)
    is_test = bool(attrs & RUST_TEST_ATTRIBUTES)
    st.push(node, name, name if is_test else None, skipped=is_test and "ignore" in attrs,
            asserts=is_test and "should_panic" in attrs)


def _rust_macro(node: Any, st: _File) -> None:
    last = RUST_MACRO_PREFIX_RE.sub("", _rust_path_last(node.child_by_field_name("macro"),
                                                        st.src))
    st.call("", bool(ASSERT_NAME_RE.match(last)))


def _rust_call(node: Any, st: _File) -> None:
    func = node.child_by_field_name("function")
    if func is not None and func.type == "generic_function":
        func = func.child_by_field_name("function")
    if func is None:
        return
    if func.type == "field_expression":
        last = _field_text(func, "field", st.src)
    else:
        last = _rust_path_last(func, st.src)
    st.call(last, bool(ASSERT_NAME_RE.match(last)) and last not in RUST_NOT_ASSERT_NAMES)


Handler = Callable[[Any, _File], None]
_JS: dict[str, Handler] = {
    "call_expression": _js_call,
    **{k: _js_function for k in ("function_declaration", "function_expression",
                                 "arrow_function", "function", "method_definition",
                                 "generator_function_declaration")},
}
HANDLERS: dict[str, dict[str, Handler]] = {
    "python": {"function_definition": _py_function, "call": _py_call,
               "assert_statement": lambda n, st: st.assertion()},
    "javascript": _JS, "typescript": _JS, "tsx": _JS,
    "go": {"function_declaration": _go_function, "method_declaration": _go_function,
           "func_literal": _go_function, "call_expression": _go_call},
    "java": {"method_declaration": _java_method, "method_invocation": _java_call,
             "assert_statement": lambda n, st: st.assertion()},
    "c_sharp": {"method_declaration": _cs_method, "local_function_statement": _cs_method,
                "invocation_expression": _cs_call},
    "rust": {"function_item": _rust_function, "macro_invocation": _rust_macro,
             "call_expression": _rust_call},
}


@cache
def _kinds(grammar: Any, language: str) -> dict[int, Handler]:
    """Kind id -> handler for `language`, so the walk compares integers (as inventory does)."""
    wanted = HANDLERS[language]
    out: dict[int, Handler] = {}
    for i in range(grammar.node_kind_count):
        name = grammar.node_kind_for_id(i)
        if name in wanted:
            out[i] = wanted[name]
    return out


def _walk(tree: Any, st: _File) -> list[SuiteFunction]:
    """One cursor walk of the tree; comments are never visited as code, so a commented-out
    assertion counts for nothing."""
    kinds = _kinds(tree.language, st.language)
    cursor = tree.root_node.walk()
    path, classes = st.ancestors, st.classes
    while True:
        node = cursor.node
        handler = kinds.get(node.kind_id)
        if handler is not None:
            st.close_before(node.start_byte)
            handler(node, st)
        if cursor.goto_first_child():
            path.append(node)
            if node.type == "class_declaration":
                classes.append(node)
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return st.finish()
            if path.pop().type == "class_declaration":
                classes.pop()


def _live_tests(census: Census) -> Iterator[FileRecord]:
    for rec in sorted(census.files, key=lambda r: r.path):
        if not rec.excluded and rec.classification == Classification.test:
            yield rec


def _code_language(rec: FileRecord) -> bool:
    return rec.language is not None and rec.language not in CONFIG_LANGS | DOC_LANGS


def _suite_files(census: Census) -> Iterator[tuple[FileRecord, bool]]:
    """Live test files in a programming language, and live source files of a language whose
    tests can sit inline (Rust), each with whether it is such a source file, by path."""
    for rec in sorted(census.files, key=lambda r: r.path):
        if rec.excluded or not _code_language(rec):
            continue
        if rec.classification == Classification.test:
            yield rec, False
        elif rec.classification == Classification.source and rec.language in INLINE_TEST_LANGS:
            yield rec, True


def _read_suite_file(root: Path, rel: str) -> bytes | None:
    """The file's bytes (a workbook's macros, never its cells), or None when it is over
    MAX_PARSE_BYTES or unreadable."""
    try:
        path = root / rel
        if path.stat().st_size > MAX_PARSE_BYTES:
            return None
        return read_file_bytes(path)
    except OSError:
        return None


def measure_test_functions(census: Census, root: Path) -> SuiteMeasure:
    """The test functions of every live test file in a measured language, and of every live
    Rust source file holding a test attribute, from grammars already on disk (never
    downloaded). A source file without one is read but never parsed."""
    unavailable = set(census.grammars_unavailable)
    cached: dict[str, bool] = {}
    out = SuiteMeasure()
    measured: set[str] = set()
    not_measured: set[str] = set()
    for rec, inline in _suite_files(census):
        lang: str = rec.language  # type: ignore[assignment]
        if lang not in MEASURED:
            not_measured.add(lang)
            continue
        src: bytes | None = None
        if inline:
            src = _read_suite_file(root, rec.path)
            if src is None or not RUST_TEST_ATTRIBUTE_RE.search(src):
                continue
        if lang not in cached:
            cached[lang] = lang not in unavailable and grammar_cached(lang)
        parser = get_parser(lang) if cached[lang] else None
        if parser is None:
            not_measured.add(f"{lang} ({NOT_INSTALLED})")
            continue
        if src is None:
            src = _read_suite_file(root, rec.path)
            if src is None:
                continue
        measured.add(lang)
        out.functions += _walk(parser.parse(src), _File(rec.path, lang, src))
    out.measured = sorted(measured)
    out.not_measured = sorted(not_measured)
    return out


def lines_ratio(test_lines: int, source_lines: int) -> str:
    """Test lines per source line as the documents show it: "0.42", or "—" without source."""
    return f"{test_lines / source_lines:.2f}" if source_lines else "—"


def count_test_lines(census: Census) -> tuple[int, int]:
    """(files, lines) of live test files in a programming language: fixture data, config
    and docs under a test folder are not test code."""
    files = [r for r in _live_tests(census) if _code_language(r)]
    return len(files), sum(r.lines for r in files)


# --- runners --------------------------------------------------------------------------------

CI_PREFIXES = (".github/workflows/", ".circleci/")
CI_NAMES = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml",
            ".travis.yml", "cloudbuild.yaml"}
SCRIPT_FILES = {"package.json", "Makefile", "makefile", "GNUmakefile", "tox.ini", "noxfile.py",
                "pyproject.toml", "composer.json", "justfile", "Justfile", ".justfile",
                "Taskfile.yml", "Taskfile.yaml"}
MAX_RUNNER_FILES = 200
MAX_RUNNER_FILE_BYTES = 1_000_000
# One alternation, bounded repeats only: linear on any line.
RUNNER_RE = re.compile(
    r"(?<![\w.-])(?:pytest|-m\s+(?:pytest|unittest)|tox|nox|go\s+test|gotestsum|pest"
    r"|cargo\s+test|(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?test|npm\s+t|jest|vitest|mocha|ava"
    r"|karma|playwright\s+test|cypress\s+run|dotnet\s+test"
    r"|mvnw?\b[^\n]{0,200}?\b(?:test|verify|install|package)"
    r"|gradlew?\b[^\n]{0,200}?\b(?:test|check|build)"
    r"|make\b[^\n]{0,200}?\b(?:test|check)"
    r"|rspec|rake\s+(?:test|spec)|phpunit|ctest|swift\s+test|mix\s+test|deno\s+test)(?![\w.-])")
NPM_PLACEHOLDER = "no test specified"
# A command that installs or adds a package names a runner without running it:
# `pip install pytest`, `npm i -D jest`, `uv pip install tox`, `composer require phpunit`.
INSTALL_RE = re.compile(
    r"(?<![\w.-])(?:pip[\d.]*|pipx|uv|poetry|pdm|rye|hatch|conda|mamba|micromamba|npm|yarn"
    r"|pnpm|bun|deno|gem|bundle|cargo|go|composer|dotnet|nuget|apt(?:-get)?|apk|brew|choco"
    r"|dnf|yum|pipenv)(?:\s+(?:tool|global|-\S+))*\s+(?:install|add|i|get|require)(?![\w.-])")
# A line that only labels or lists: a step's `name:`, a task's `desc:`, tox's `deps =`.
LABEL_RE = re.compile(r"^\s*(?:-\s*)?(?:name|description|desc|summary|title|label|deps"
                      r"|requires|dependencies)\s*[:=]")
SEPARATOR_RE = re.compile(r"&&|\|\||[;|]")
# A bare `test` argument runs a project's tests in most tools (`python manage.py test`,
# `pnpm -r test`, `bazel test //...`, `ng test`), as `--test` (`node --test`) and `nextest`
# do. It does not when the command is a shell builtin or a file, container or VCS command
# (`test -f x`, `cd test`, `docker build -t test .`), when it is an option's value, or when
# the line is a YAML key (`stage: test`) or a list item naming a stage or branch (`- test`).
TEST_ARGS = {"test", "--test", "nextest"}
LEAD_WORDS = {"run:", "script:", "command:", "cmd:", "sh", "bash", "zsh", "bat", "pwsh",
              "powershell", "if", "then", "do", "else", "elif", "while", "until", "!", "time",
              "sudo", "env", "exec", "nohup"}
NOT_RUNNERS = {"test", "[", "[[", "echo", "printf", "cat", "ls", "cd", "pushd", "mkdir", "rm",
               "rmdir", "cp", "mv", "ln", "touch", "chmod", "chown", "grep", "find", "sed",
               "awk", "tee", "export", "set", "unset", "source", ".", "which", "git", "docker",
               "docker-compose", "podman", "kubectl", "helm", "stage", "curl", "wget", "tar",
               "zip", "unzip", "aws", "gcloud", "az", "terraform"}
VALUE_OPTIONS = {"-t", "--tag", "--name", "--target", "-o", "--output", "-e", "--env",
                 "--environment", "-f", "--file", "-b", "--branch"}
COMMENT_RE = re.compile(r"(?:^|\s)(?:#|//).*$")
# Where a command starts on a line: the line itself, a YAML key or list item, a shell
# separator, a Jenkins `sh`, or an interpreter running a script.
COMMAND_START = {"", "-", "run:", "script:", "command:", "cmd:", "sh", "bash", "zsh", "pwsh",
                 "powershell", "node", "python", "python3", "deno", "bun", "ruby", "php",
                 "&&", "||", ";", "|", "then", "do", "exec", "call"}
SCRIPT_EXTS = (".sh", ".bash", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd",
               ".rb", ".pl")
TOKEN_RE = re.compile(r"&&|\|\||[;|]|[^\s;&|'\"`()]+")
NPM_RUN_RE = re.compile(r"(?:npm|pnpm|bun)\s+run\s+([\w:.-]+)|yarn\s+(?:run\s+)?([\w:.-]+)")
MAKE_RUN_RE = re.compile(r"(?:\bmake|\$\(MAKE\)|\$\{MAKE\})((?:\s+-\S+)*(?:\s+[\w.-]+)+)")
MAKE_TARGET_RE = re.compile(r"^([\w.-]+(?:\s+[\w.-]+)*)\s*:(?!=)")


@dataclass
class RunnerScan:
    runners: list[str] = field(default_factory=list)  # files that run the suite
    read: list[str] = field(default_factory=list)  # every file read
    skipped: list[str] = field(default_factory=list)  # over the size cap or unreadable
    capped: bool = False  # more candidate files than MAX_RUNNER_FILES


def _is_ci(path: str) -> bool:
    return path.startswith(CI_PREFIXES) or path in CI_NAMES


def _candidates(census: Census) -> list[str]:
    # a macro workbook is never a runner file, wherever it sits: its cells are not read
    # (UNVAR-181)
    paths = [r.path for r in census.files
             if not r.excluded and r.classification != Classification.test
             and (_is_ci(r.path) or r.path.rsplit("/", 1)[-1] in SCRIPT_FILES)
             and not is_workbook(r.path)]
    return sorted(set(paths), key=lambda p: (not _is_ci(p), p))


def _read(root: Path, rel: str) -> bytes | None:
    """The file's bytes; None when it is not a regular file inside the root (a symlink, or a
    path through a symlinked folder), which is never opened. Raises OverflowError over
    MAX_RUNNER_FILE_BYTES and OSError when unreadable."""
    path = root / rel
    if not stat.S_ISREG(os.lstat(path).st_mode):
        return None
    if not path.resolve().is_relative_to(root.resolve()):
        return None
    with open(path, "rb") as fh:
        data = fh.read(MAX_RUNNER_FILE_BYTES + 1)
    if len(data) > MAX_RUNNER_FILE_BYTES:
        raise OverflowError(rel)
    return data


def _strip(line: str) -> str:
    return COMMENT_RE.sub("", line)


def _test_script(line: str) -> bool:
    """A command on the line runs a script named for tests (`./scripts/test.sh`,
    `bash run_tests.sh`): only a token in command position counts, so `ls tests/` does not."""
    prev = ""
    for m in TOKEN_RE.finditer(line):
        tok = m.group(0)
        if prev in COMMAND_START:
            base = tok.rstrip("/").rsplit("/", 1)[-1].lower()
            if "test" in base and (base.endswith(SCRIPT_EXTS) or "/" in tok) \
                    and not tok.endswith("/"):
                return True
        prev = tok
    return False


def _test_arg(command: str) -> bool:
    """The command passes a bare `test` (or `--test`, `nextest`) to a tool that runs tests."""
    first = None
    prev = ""
    for m in TOKEN_RE.finditer(command):
        tok = m.group(0)
        if first is None:
            if tok in LEAD_WORDS or tok.startswith("-") or ("=" in tok and tok[0] != "="):
                continue
            first = tok.lstrip("@+").rsplit("/", 1)[-1]
            if first.endswith(":") or first in NOT_RUNNERS:
                return False
        elif tok in TEST_ARGS and prev not in VALUE_OPTIONS:
            return True
        prev = tok
    return False


def _runs_tests(text: str) -> bool:
    """A command on the line invokes a runner or a test script; a command that installs a
    package (`pip install pytest && pytest` runs it once, through its second command) and a
    line that only labels or lists (`- name: Run pytest`, `deps = pytest`) do not."""
    if NPM_PLACEHOLDER in text or LABEL_RE.match(text):
        return False
    return any(not INSTALL_RE.search(cmd)
               and (bool(RUNNER_RE.search(cmd)) or _test_script(cmd) or _test_arg(cmd))
               for cmd in SEPARATOR_RE.split(text))


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)


def _toml_tasks(data: Any) -> Iterator[str]:
    """String values under any `scripts` or `tasks` table of pyproject.toml's [tool]."""
    if not isinstance(data, dict):
        return
    for key, value in data.items():
        if key in {"scripts", "tasks"} and isinstance(value, dict):
            yield from _strings(value)
        elif isinstance(value, dict):
            yield from _toml_tasks(value)


def _ini_commands(lines: list[str]) -> list[str]:
    """tox.ini's `commands` values (`commands_pre` and `commands_post` too), with their
    indented continuation lines: `deps` and `requires` name packages, they run nothing."""
    out: list[str] = []
    on = False
    for line in lines:
        if line[:1] in {" ", "\t"}:
            if on:
                out.append(_strip(line))
            continue
        key, eq, value = line.partition("=")
        on = bool(eq) and key.strip().startswith("commands")
        if on:
            out.append(_strip(value))
    return out


def _make_targets(lines: list[str]) -> dict[str, list[str]]:
    """Each Makefile target's recipe lines, comments stripped."""
    targets: dict[str, list[str]] = {}
    current: list[str] = []
    for line in lines:
        if line.startswith("\t"):
            for name in current:
                targets[name].append(_strip(line))
            continue
        m = MAKE_TARGET_RE.match(line)
        if m and not line.startswith(".PHONY"):
            current = m.group(1).split()
            for name in current:
                targets.setdefault(name, [])
        elif line.strip() and not line.startswith(" "):
            current = []
    return targets


def find_test_runners(census: Census, root: Path) -> RunnerScan:
    """CI files and package scripts that run the suite, read from live census records only:
    CI files first, then scripts, at most MAX_RUNNER_FILES, each a regular file inside the
    root of at most MAX_RUNNER_FILE_BYTES. A build tool's convention alone is no runner; a
    CI step invoking it is."""
    out = RunnerScan()
    paths = _candidates(census)
    out.capped = len(paths) > MAX_RUNNER_FILES
    scripts: dict[str, list[str]] = {}  # npm script name -> commands, every package.json
    targets: dict[str, list[str]] = {}  # make target -> recipe lines, every Makefile
    ci_lines: dict[str, list[str]] = {}
    runners: set[str] = set()
    for rel in paths[:MAX_RUNNER_FILES]:
        try:
            data = _read(root, rel)
        except (OSError, OverflowError):  # unreadable, or over the size cap
            out.skipped.append(rel)
            continue
        if data is None:
            continue
        out.read.append(rel)
        text = data.decode("utf-8", errors="replace")
        lines = text.split("\n")
        name = rel.rsplit("/", 1)[-1]
        found: list[str] = []
        if _is_ci(rel):
            ci_lines[rel] = [s for line in lines if (s := _strip(line)).strip()]
            found = ci_lines[rel]
        elif name in {"package.json", "composer.json"}:
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            raw = obj.get("scripts") if isinstance(obj, dict) else None
            if isinstance(raw, dict):
                for key, value in raw.items():
                    cmds = list(_strings(value))
                    if name == "package.json":
                        scripts.setdefault(str(key), []).extend(cmds)
                    found += cmds
        elif name == "pyproject.toml":
            try:
                found = list(_toml_tasks(tomllib.loads(text).get("tool", {})))
            except (tomllib.TOMLDecodeError, AttributeError):
                found = []
        elif name in {"Makefile", "makefile", "GNUmakefile"}:
            for target, recipe in _make_targets(lines).items():
                targets.setdefault(target, []).extend(recipe)
                found += recipe
        elif name == "noxfile.py":
            found = [s for line in lines if "session.run" in (s := _strip(line))]
        elif name == "tox.ini":
            found = _ini_commands(lines)
        else:  # justfile, Taskfile
            found = [_strip(line) for line in lines]
        if any(_runs_tests(s) for s in found):
            runners.add(rel)

    runs: dict[str, bool] = {}  # command -> whether it runs tests itself
    reach: dict[tuple[str, str, int], bool] = {}  # (table, name, depth) -> reaches a runner

    def runs_itself(command: str) -> bool:
        if command not in runs:
            runs[command] = _runs_tests(command)
        return runs[command]

    def name_reaches(table: str, name: str, depth: int) -> bool:
        """Script or target `name` reaches a runner within `depth` more levels; computed
        once per name and depth, so a script that calls itself costs no more."""
        key = (table, name, depth)
        if key not in reach:
            commands = (scripts if table == "npm" else targets).get(name, [])
            reach[key] = any(resolves(c, depth) for c in commands)
        return reach[key]

    def resolves(command: str, depth: int) -> bool:
        """`npm run X` or `make X` reaches a runner through scripts and targets."""
        if runs_itself(command):
            return True
        if depth == 0:
            return False
        names = dict.fromkeys(a or b for a, b in NPM_RUN_RE.findall(command))
        if any(name_reaches("npm", n, depth - 1) for n in names):
            return True
        goals = dict.fromkeys(g for m in MAKE_RUN_RE.findall(command) for g in m.split()
                              if not g.startswith("-"))
        return any(name_reaches("make", g, depth - 1) for g in goals)

    for rel, lines in ci_lines.items():
        if rel not in runners and any(resolves(line, 2) for line in lines):
            runners.add(rel)
    out.runners = [p for p in paths if p in runners]
    return out
