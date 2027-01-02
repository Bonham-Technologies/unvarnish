from __future__ import annotations

import os
import re
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path, PurePosixPath

import pathspec

from unvarnish.artifacts import walk_files


class Classification(StrEnum):
    source = "source"
    config = "config"
    test = "test"
    docs = "docs"
    generated = "generated"
    vendored = "vendored"
    data = "data"
    binary = "binary"


EXTENSION_MAP: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".rb": "ruby", ".php": "php", ".cs": "c_sharp", ".swift": "swift", ".scala": "scala",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".m": "objc",
    ".lua": "lua", ".r": "r", ".R": "r", ".dart": "dart", ".ex": "elixir", ".exs": "elixir",
    ".html": "html", ".htm": "html", ".vue": "vue", ".svelte": "svelte",
    ".css": "css", ".scss": "scss", ".less": "css",
    ".sql": "sql", ".sh": "bash", ".bash": "bash", ".zsh": "bash", ".ps1": "powershell",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml", ".xml": "xml",
    ".ini": "ini", ".cfg": "ini", ".env": "dotenv",
    ".md": "markdown", ".rst": "rst", ".txt": "text",
    ".tf": "hcl", ".hcl": "hcl", ".proto": "proto", ".graphql": "graphql",
    ".ipynb": "jupyter",
}

FILENAME_MAP: dict[str, str] = {
    "Dockerfile": "dockerfile", "Makefile": "make", "Jenkinsfile": "groovy",
    "Gemfile": "ruby", "Rakefile": "ruby", ".env": "dotenv",
}

SHEBANG_MAP: dict[str, str] = {
    "python": "python", "python3": "python", "node": "javascript", "bash": "bash",
    "sh": "bash", "zsh": "bash", "ruby": "ruby", "perl": "perl",
}

CONFIG_LANGS = {"yaml", "json", "toml", "xml", "ini", "dotenv", "hcl"}
DOC_LANGS = {"markdown", "rst", "text"}
# Data and model files: records, exports, databases and serialised objects. None of these has
# a language, so the class of a text file stays what it was; the sensitive_data scanner lists
# them by these suffixes, whatever their class (UNVAR-231).
DATA_EXTS = {".csv", ".tsv", ".parquet", ".sqlite", ".sqlite3", ".db", ".db3", ".xlsx", ".xls",
             ".pkl", ".pickle", ".pt", ".joblib", ".npy", ".npz", ".jsonl", ".ndjson", ".avro",
             ".feather", ".h5", ".hdf5"}
# Code in languages the pipeline has no grammar for, and server templates (UNVAR-280): named so
# that every phase reads the file as source, but measured by lines and split into fixed-size
# windows. A suffix two languages share gets the likelier one here (`.cls` is VBA, not LaTeX;
# `.pl` is Perl, not Prolog).
WINDOWED_BY_EXTENSION: dict[str, str] = {
    ".bat": "batch", ".cmd": "batch", ".vbs": "vbscript", ".wsf": "vbscript", ".hta": "hta",
    ".vb": "visual_basic", ".vba": "vba", ".bas": "vba", ".cls": "vba", ".frm": "vba",
    ".ahk": "autohotkey", ".au3": "autoit", ".applescript": "applescript",
    ".gs": "apps_script", ".tcl": "tcl", ".awk": "awk", ".ksh": "ksh", ".csh": "csh",
    ".fish": "fish", ".jl": "julia", ".sas": "sas", ".do": "stata", ".ado": "stata",
    ".sps": "spss", ".rmd": "r_markdown", ".qmd": "quarto", ".pq": "power_query",
    ".cob": "cobol", ".cbl": "cobol", ".f": "fortran", ".for": "fortran", ".f90": "fortran",
    ".f95": "fortran", ".pas": "pascal", ".dpr": "pascal", ".hs": "haskell",
    ".clj": "clojure", ".cljs": "clojure", ".erl": "erlang", ".fs": "fsharp",
    ".fsx": "fsharp", ".ml": "ocaml", ".lisp": "lisp", ".scm": "scheme", ".nim": "nim",
    ".zig": "zig", ".sol": "solidity", ".coffee": "coffeescript", ".sass": "sass",
    ".astro": "astro", ".asp": "asp", ".aspx": "asp_net", ".ascx": "asp_net",
    ".cshtml": "razor", ".razor": "razor", ".jsp": "jsp", ".cfm": "coldfusion",
    ".pks": "plsql", ".pkb": "plsql", ".abap": "abap",
    ".erb": "erb", ".ejs": "ejs", ".j2": "jinja", ".jinja": "jinja", ".jinja2": "jinja",
    ".hbs": "handlebars", ".handlebars": "handlebars", ".twig": "twig",
}
WINDOWED_LANGUAGES = frozenset(WINDOWED_BY_EXTENSION.values())
# Languages with markup that a server fills in: a `/path` in them is a URL, as in HTML.
TEMPLATE_LANGUAGES = frozenset({"hta", "astro", "asp", "asp_net", "razor", "jsp", "coldfusion",
                                "erb", "ejs", "jinja", "handlebars", "twig"})
# Every suffix EXTENSION_MAP left out: the windowed ones, and other suffixes of languages the
# census already names, which are read with the grammar that language already has.
NAMED_BY_EXTENSION: dict[str, str] = WINDOWED_BY_EXTENSION | {
    ".psm1": "powershell", ".pl": "perl", ".pm": "perl", ".groovy": "groovy",
    ".gradle": "groovy", ".cxx": "cpp", ".hh": "cpp", ".hxx": "cpp", ".mm": "objc",
}
MANIFEST_NAMES = {
    "package.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt",
    "Pipfile", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
    "composer.json", "Gemfile", "tsconfig.json", ".editorconfig", ".prettierrc",
}

VENDORED_DIRS = {"node_modules", "vendor", "venv", ".venv", "site-packages",
                 "bower_components", "third_party", "Pods", ".tox"}
BUILD_DIRS = {"dist", "build", "target", "out", ".next", "__pycache__", ".pytest_cache",
              ".mypy_cache", ".ruff_cache", "obj", ".gradle", "coverage"}
# Not "bin": in Go, Ruby, and shell projects it holds source scripts; compiled files in it are
# already classified as binary.
# Build output and tool reports that are often committed by mistake: dist variants
# (dist-headless, dist_prod), test and coverage reports, framework caches.
BUILD_DIR_RE = re.compile(
    r"^(?:dist[-_.]\w[\w.-]*|playwright-report[\w.-]*|test-results|storybook-static|htmlcov"
    r"|\.turbo|\.vercel|\.svelte-kit|\.nuxt|\.output|\.parcel-cache|\.angular|\.docusaurus)$")
# Tool caches: metadata a tool derived from the source and tests (pytest node ids, type
# stubs, compiler caches), never shipped. A subset of the build directories above; unlike
# dist/ or .next/, which are shipped code, a credential in a cache is a copy of one elsewhere.
TOOL_CACHE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".gradle",
                   ".parcel-cache", ".angular"}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "bun.lock", "bun.lockb", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum",
             "Gemfile.lock", "composer.lock", "Pipfile.lock", "flake.lock", "packages.lock.json"}
# NuGet's lockfile, `packages.<project>.lock.json` where a folder holds several projects.
NUGET_LOCK_RE = re.compile(r"(?i)packages(?:\..{1,200})?\.lock\.json")

TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing"}

# Documentation (UNVAR-184): prose that describes intent (design specs, plans, decision
# records, changelogs) rather than shipped behaviour. A file is documentation when it is in a
# documentation format and either sits under one of these folders or has one of these names;
# never by its extension alone, so a prompt template (src/prompts/system.md) stays what it is.
DOC_FORMAT_EXTS = {".md", ".markdown", ".mdx", ".rst", ".adoc", ".txt"}
DOC_DIRS = {"docs", "doc", "documentation", "spec", "specs", "plan", "plans", "rfc", "rfcs",
            "adr", "adrs", "design", "designs", "changelog.d"}
# README, CHANGELOG, CONTRIBUTING and ROADMAP name documentation wherever they are; the
# generic stems only at the tool's root (under a docs-like folder DOC_DIRS already holds), so
# a shipped prompt such as src/prompts/plan.md is not documentation.
DOC_NAMES = {"readme", "changelog", "contributing", "roadmap"}
ROOT_DOC_NAMES = {"changes", "history", "design", "plan", "news"}

# A build directory name that is also a common name for a source folder (a Vite plugin's
# src/build/, a CLI's lib/build/ command): below a source root it is build output only when
# what it holds says so (UNVAR-173). Every other BUILD_DIRS name stays decided by its name.
AMBIGUOUS_BUILD_DIRS = {"build"}
SOURCE_ROOT_DIRS = {"src", "lib", "app", "source", "sources"}
# What marks a directory as compiled or bundled output rather than the project's own code.
COMPILED_EXTS = {".class", ".jar", ".dex", ".o", ".so", ".dll", ".pyc", ".wasm", ".apk",
                 ".aar"}
BUILD_MARKER_EXTS = {".map", ".tsbuildinfo"}
BUILD_MARKER_SUBDIRS = {"intermediates", "generated", "classes", "static", "reports",
                        "outputs", "tmp"}
# The source-map comment a bundler writes as a file's last line (`//# ...` in JS, `/*# ... */`
# in CSS, where minified output appends it to the last rule). Anywhere else, such as a test
# asserting on it or a regex that strips it, it is ordinary build-tooling source. The URL is
# one run with no quote, space or backslash, so a last line that quotes the comment
# (`const MARK = '//# sourceMappingURL=';`) is source too (UNVAR-182).
SOURCE_MAP_COMMENT_RE = re.compile(
    rb"(?://|/\*)[#@]\s?sourceMappingURL=[^\s'\"`\\]+(?:\s*\*/)?\s*\Z")
# The bytes that end the comment's URL: a match starts at most 3 bytes before the last of them
# (its `\s?`), so the search starts there and a run of repeated markers stays linear.
SOURCE_MAP_URL_STOPS = tuple(bytes([c]) for c in b" \t\n\r\x0b\x0c'\"`\\")
# A file's leading comment: what precedes its first code (a BOM, a shebang, blank lines, and
# `#`, `//`, `--`, `/* */` and `<!-- -->` comments). A generated marker counts only there, so
# a codegen helper that names the banner it writes is source (UNVAR-182).
LEADING_COMMENT_RE = re.compile(
    rb"(?:\xef\xbb\xbf)?(?:\s++|#[^\n]*+|//[^\n]*+|--[^\n]*+|/\*.*?(?:\*/|\Z)"
    rb"|<!--.*?(?:-->|\Z))*+", re.S)
# plain tsc output: typings beside the JavaScript they describe, with no TypeScript source
# (`x.d.ts` and `x.js`, no `x.ts` or `x.tsx`) (UNVAR-182)
TSC_TYPINGS = ((".d.ts", ".js", (".ts", ".tsx")), (".d.mts", ".mjs", (".mts",)),
               (".d.cts", ".cjs", (".cts",)))
MARKER_BYTES = 1024  # a file's head and tail read for generated markers
SAMPLE_BYTES = 8192  # as the inventory reads to tell binary from text


def is_dependency_or_build_dir(rel: PurePosixPath) -> bool:
    """True when the inventory excludes everything under the directory `rel` (relative to the
    source root) as vendored code or build output: the rule `reason` applies, per directory,
    by name alone. A `build/` under a source root that holds source (UNVAR-173) is decided by
    its contents in the census, not here: ingest skips only untracked directories."""
    parts = rel.parts
    if not parts:
        return False
    if parts[-1] in VENDORED_DIRS:
        return True
    if any(part in TEST_DIRS for part in parts[:-1]):
        return False  # tests/build/ holds fixtures, not build output
    return parts[-1] in BUILD_DIRS or bool(BUILD_DIR_RE.match(parts[-1]))


TEST_FILE_RE = re.compile(
    r"(^test_.*\.py$)|(_test\.(py|go|rs|rb|ts|js)$)|(\.(test|spec)\.(ts|tsx|js|jsx|mjs)$)"
    r"|(Tests?\.(java|kt|cs|swift|scala)$)|(_spec\.rb$)|(^conftest\.py$)"
)
GENERATED_MARKERS = (b"@generated", b"DO NOT EDIT", b"Code generated by", b"auto-generated",
                     b"Autogenerated", b"automatically generated")
GENERATED_NAME_RE = re.compile(r"(\.min\.(js|css)$)|(\.pb\.go$)|(_pb2(_grpc)?\.py$)|(\.g\.dart$)")


def is_documentation_path(path: str, language: str | None = None) -> bool:
    """True when the file at `path` (POSIX, relative to the tool) is documentation
    (UNVAR-184): a doc-format file (DOC_FORMAT_EXTS, or a markdown/rst/text `language`) under
    a docs-like folder (DOC_DIRS) or with a doc name (DOC_NAMES: README, CHANGELOG ...
    anywhere; ROOT_DOC_NAMES: PLAN, DESIGN ... at the root only), and no manifest such as
    requirements.txt. `.` (the tool as a whole) is not documentation."""
    rel = PurePosixPath(path)
    if not rel.name or rel.name in (".", ".."):
        return False
    name = rel.name
    if name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
        return False
    if rel.suffix.lower() not in DOC_FORMAT_EXTS and language not in DOC_LANGS:
        return False
    if any(part.lower() in DOC_DIRS for part in rel.parts[:-1]):
        return True
    stem = name.split(".", 1)[0].lower()
    return stem in DOC_NAMES or (len(rel.parts) == 1 and stem in ROOT_DOC_NAMES)


def is_binary(sample: bytes) -> bool:
    return b"\0" in sample[:8000]


def is_xml_config(relpath: PurePosixPath, sample: bytes) -> bool:
    """A .NET configuration file (`web.config`, `App.config`, `NuGet.Config`): XML, unlike what
    other tools call `.config` (UNVAR-286)."""
    return (relpath.suffix.lower() == ".config"
            and sample.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<"))


def detect_language(relpath: PurePosixPath, sample: bytes) -> str | None:
    name = relpath.name
    if name in FILENAME_MAP:
        return FILENAME_MAP[name]
    suffix = relpath.suffix.lower()
    lang = (EXTENSION_MAP.get(relpath.suffix) or EXTENSION_MAP.get(suffix)
            or NAMED_BY_EXTENSION.get(suffix))
    if lang and not (lang in TEMPLATE_LANGUAGES and sample.startswith(b"#!")):
        return lang  # `deploy.sh.j2` is the script its first line names
    if is_xml_config(relpath, sample):
        return "xml"
    if sample.startswith(b"#!"):
        first = sample.split(b"\n", 1)[0].decode("utf-8", errors="replace")
        token = first.split()[-1].rsplit("/", 1)[-1] if first.split() else ""
        return SHEBANG_MAP.get(token) or lang
    return None


def classify(relpath: PurePosixPath, language: str | None, sample: bytes) -> Classification:
    parts = relpath.parts
    name = relpath.name
    if is_binary(sample):
        return Classification.binary
    if any(p in VENDORED_DIRS for p in parts[:-1]):
        return Classification.vendored
    if GENERATED_NAME_RE.search(name) or any(m in sample[:1024] for m in GENERATED_MARKERS):
        return Classification.generated
    if is_documentation_path(relpath.as_posix(), language):
        return Classification.docs  # before tests: docs/superpowers/specs/ is not a test
    if any(p in TEST_DIRS for p in parts[:-1]) or TEST_FILE_RE.search(name):
        return Classification.test
    if name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
        return Classification.config
    if language in DOC_LANGS or "docs" in parts[:-1] or "doc" in parts[:-1]:
        return Classification.docs
    if language in CONFIG_LANGS or name.startswith("."):
        return Classification.config
    if relpath.suffix.lower() in DATA_EXTS:
        return Classification.data
    if language is not None:
        return Classification.source
    return Classification.data


def is_unread_code(path: str, classification: Classification) -> bool:
    """True for a file that a census written before UNVAR-280 classed as data only because it
    had no name for the file's language (NAMED_BY_EXTENSION, UNVAR-265)."""
    return (classification == Classification.data
            and PurePosixPath(path).suffix.lower() in NAMED_BY_EXTENSION)


def is_source_build_candidate(parts: tuple[str, ...], i: int) -> bool:
    """True when parts[i] is an ambiguous build name (AMBIGUOUS_BUILD_DIRS) with a source
    root (SOURCE_ROOT_DIRS) above it: src/build, lib/build, apps/x/src/build."""
    return (parts[i] in AMBIGUOUS_BUILD_DIRS
            and any(p in SOURCE_ROOT_DIRS for p in parts[:i]))


def has_source_build_dir(relpaths: list[str]) -> bool:
    """True when any of these file paths sits under a source-build candidate directory."""
    for rel in relpaths:
        parts = PurePosixPath(rel).parts[:-1]
        if any(is_source_build_candidate(parts, i) for i in range(len(parts))):
            return True
    return False


def build_output_dir(relpath: PurePosixPath,
                     source_build: Callable[[str], bool] | None = None) -> str | None:
    """The build-output or tool-cache directory (BUILD_DIRS, BUILD_DIR_RE) this file sits
    under, or None. A test directory above it wins: tests/build/fixture.py is a fixture.
    `source_build` decides a `build` directory under a source root (UNVAR-173) from its
    posix path: when it holds the project's own code, it and any `build` beneath it are
    spared, and only the unambiguous names below it (dist, out ...) still count."""
    parts = relpath.parts[:-1]
    spared = False
    for i, part in enumerate(parts):
        if part in TEST_DIRS:
            return None
        if part in AMBIGUOUS_BUILD_DIRS and (spared or (
                source_build is not None and is_source_build_candidate(parts, i)
                and source_build("/".join(parts[:i + 1])))):
            spared = True
            continue
        if part in BUILD_DIRS or BUILD_DIR_RE.match(part):
            return part
    return None


def _head_and_tail(path: Path) -> tuple[bytes, bytes]:
    """A file's first SAMPLE_BYTES and its last MARKER_BYTES; a file that fits in its head is
    its own tail, so an inline `data:` source map up to that size is seen (UNVAR-182)."""
    with path.open("rb") as fh:
        head = fh.read(SAMPLE_BYTES)
        size = fh.seek(0, os.SEEK_END)
        if size <= SAMPLE_BYTES:
            return head, head
        fh.seek(size - MARKER_BYTES)
        return head, fh.read(MARKER_BYTES)


def _ends_with_source_map(tail: bytes) -> bool:
    """SOURCE_MAP_COMMENT_RE.search(tail), searched only from just before the URL's run: the
    URL holds no stop byte and runs to the end, less an optional `*/` closer and whitespace,
    so the comment cannot start earlier. Searching all of an 8 KB tail made each of a run of
    markers rescan to the end, quadratic (UNVAR-182)."""
    end = tail.rstrip()
    if end.endswith(b"*/"):
        end = end[:-2].rstrip()  # a URL that holds the `*/` starts later still: covered
    stop = max(end.rfind(b) for b in SOURCE_MAP_URL_STOPS)
    return SOURCE_MAP_COMMENT_RE.search(tail, max(0, stop - 3)) is not None


def _build_marker(rel: PurePosixPath, head: bytes, tail: bytes) -> bool:
    """True when this file (relative to its build directory) says the directory is output."""
    if any(p in BUILD_MARKER_SUBDIRS for p in rel.parts[:-1]):
        return True
    suffix = rel.suffix.lower()
    if suffix in COMPILED_EXTS or suffix in BUILD_MARKER_EXTS:
        return True
    if GENERATED_NAME_RE.search(rel.name):
        return True
    if _ends_with_source_map(tail):
        return True
    leading = LEADING_COMMENT_RE.match(head[:MARKER_BYTES])
    return leading is not None and any(m in leading.group(0) for m in GENERATED_MARKERS)


def _tsc_output(rels: set[str]) -> bool:
    """True when these file paths (relative to one directory) hold plain tsc output: typings
    beside their JavaScript with no TypeScript source of the same stem (TSC_TYPINGS)."""
    for rel in rels:
        for typings, js, sources in TSC_TYPINGS:
            if rel.endswith(typings):
                stem = rel[:-len(typings)]
                if stem + js in rels and not any(stem + src in rels for src in sources):
                    return True
    return False


def tool_cache_dir(relpath: PurePosixPath) -> str | None:
    """The tool cache (TOOL_CACHE_DIRS) this file sits under, or None. Unlike build output, a
    test directory above it does not matter: tests/.pytest_cache is still pytest's cache."""
    return next((p for p in relpath.parts[:-1] if p in TOOL_CACHE_DIRS), None)


class Excluder:
    """Decides whether a file is excluded from analysis, and why.

    `tracked` holds the paths (posix, relative to `source_root`) in the tool's git index, or
    is None when there is no index to consult (a --files pile). Git never ignores a tracked
    file, so a .gitignore rule never excludes one (UNVAR-28)."""

    def __init__(self, source_root: Path, tracked: set[str] | None = None) -> None:
        self._root = source_root
        self._tracked = tracked or set()
        self._source_build: dict[str, bool] = {}
        # Every .gitignore applies to its own directory and below, as git applies them.
        self._specs: list[tuple[str, pathspec.GitIgnoreSpec]] = []
        if source_root.exists():
            for dirpath, dirnames, filenames in os.walk(source_root):
                dirnames[:] = sorted(d for d in dirnames
                                     if d != ".git" and d not in VENDORED_DIRS)
                if ".gitignore" not in filenames:
                    continue
                path = Path(dirpath) / ".gitignore"
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                base = Path(dirpath).relative_to(source_root).as_posix()
                self._specs.append(("" if base == "." else base + "/",
                                    pathspec.GitIgnoreSpec.from_lines(lines)))

    def _ignored(self, rel: str) -> bool:
        return any(rel.startswith(base) and spec.match_file(rel[len(base):])
                   for base, spec in self._specs)

    def _excluded_by_gitignore(self, rel: str) -> bool:
        return rel not in self._tracked and self._ignored(rel)

    def is_source_build_dir(self, dir_rel: str) -> bool:
        """True when the `build` directory `dir_rel` holds the project's own code (UNVAR-173):
        among the files the gitignore test in `reason` leaves in, at least one source or test
        file and no build marker. Symlinks are never followed. Cached per directory."""
        if dir_rel not in self._source_build:
            self._source_build[dir_rel] = self._holds_source(dir_rel)
        return self._source_build[dir_rel]

    def _holds_source(self, dir_rel: str) -> bool:
        base = self._root
        for part in PurePosixPath(dir_rel).parts:
            base = base / part
            if base.is_symlink():  # os.walk would follow its top: never leave the root
                return False
        found = False
        weighed: set[str] = set()
        for path, rel in walk_files(base)[0]:
            full = PurePosixPath(dir_rel, rel)
            if self._excluded_by_gitignore(full.as_posix()):
                continue
            weighed.add(rel)
            try:
                head, tail = _head_and_tail(path)
            except OSError:
                continue
            if _build_marker(PurePosixPath(rel), head, tail):
                return False
            language = None if is_binary(head) else detect_language(full, head)
            if classify(full, language, head) in (Classification.source, Classification.test):
                found = True
        return found and not _tsc_output(weighed)

    def tracked_despite_gitignore(self, relpath: PurePosixPath) -> bool:
        rel = relpath.as_posix()
        return rel in self._tracked and self._ignored(rel)

    def reason(self, relpath: PurePosixPath) -> str | None:
        rel = relpath.as_posix()
        if self._excluded_by_gitignore(rel):
            return "gitignore"
        for part in relpath.parts[:-1]:
            if part in VENDORED_DIRS:
                return f"vendored:{part}"
        build = build_output_dir(relpath, self.is_source_build_dir)
        if build:
            return f"build_output:{build}"
        if relpath.name in LOCKFILES or NUGET_LOCK_RE.fullmatch(relpath.name):
            return "lockfile"
        return None
