from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from unvarnish.analysis.languages import Classification
from unvarnish.analysis.notebooks import Notebook, is_notebook, load_notebook
from unvarnish.analysis.testquality import (
    SuiteMeasure,
    count_test_lines,
    find_test_runners,
    measure_test_functions,
)
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.runtime import TITLES, RuntimePass
from unvarnish.scanners.secrets import mask_key_blocks, redact_text
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.schemas.scan import SuiteQuality
from unvarnish.util.plural import plural

log = logging.getLogger(__name__)

CI_PATHS = [".github/workflows", ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml",
            ".circleci", "bitbucket-pipelines.yml", ".travis.yml", "cloudbuild.yaml"]
LINTER_CONFIGS = ["ruff.toml", ".ruff.toml", ".flake8", "setup.cfg", "tox.ini", ".pylintrc",
                  ".eslintrc", ".eslintrc.js", ".eslintrc.json", ".eslintrc.cjs",
                  "eslint.config.js", "eslint.config.mjs", "biome.json", ".prettierrc",
                  ".golangci.yml", ".golangci.yaml", "rustfmt.toml", ".rustfmt.toml",
                  "clippy.toml", "checkstyle.xml", ".editorconfig", ".stylelintrc", "phpcs.xml",
                  ".rubocop.yml"]
README_NAMES = {"readme", "readme.md", "readme.rst", "readme.txt"}
LICENSE_NAMES = {"license", "license.md", "license.txt", "licence", "licence.md", "copying"}
TODO_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
TODO_PER_KLOC_THRESHOLD = 5
MAX_EVIDENCE = 20  # TODO and swallowed-error evidence; assertion_free has `max_evidence`
NAME_CHARS = 80  # a test's name as cited in an assertion_free note
UNNAMED = "<unnamed>"  # a test whose name is empty, such as `it("", ...)`
EXCERPT_CHARS = 120
# A bearer token on a TODO or handler line (`# HACK Authorization: Bearer ...`), which no
# secrets rule knows by its shape (UNVAR-202). A letters-only word under 20 characters after
# "bearer", less any full stops after it, is prose ("bearer authentication."), not a token,
# and is kept.
BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
BEARER_WORD_CHARS = 20
BEARER_MASK = "…[redacted]"

EMPTY_HANDLER_PATTERNS: dict[str, re.Pattern[str]] = {
    "python": re.compile(r"^\s*except(?:\s+[\w.(), ]+)?\s*:\s*\n\s*pass\b", re.MULTILINE),
    "javascript": re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"),
    "typescript": re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"),
    "tsx": re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"),
    "java": re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}"),
    "c_sharp": re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"),
    "go": re.compile(r"if\s+err\s*!=\s*nil\s*\{\s*\}"),
}


def _pyproject_has_linter(ctx: ScanContext) -> bool:
    p = ctx.source_root / "pyproject.toml"
    if not p.exists():
        return False
    text = read_file_text(p)
    return any(k in text for k in ("[tool.ruff", "[tool.black", "[tool.flake8",
                                   "[tool.pylint", "[tool.mypy"))



def _mask_bearer(m: re.Match[str]) -> str:
    word = m.group(2).rstrip(".")  # a full stop ends a sentence ("Bearer authentication.")
    if word.isalpha() and len(word) < BEARER_WORD_CHARS:
        return m.group(0)
    return m.group(1) + BEARER_MASK


def mask_bearer_tokens(text: str) -> str:
    """`text` with each bearer token shown as `…[redacted]`, prose after "bearer" kept
    (UNVAR-202); also used for imported SARIF text (UNVAR-236)."""
    return BEARER_RE.sub(_mask_bearer, text)


def _excerpt(text: str) -> str:
    """A stored excerpt: redacted as a scanner excerpt is, bearer tokens masked, then cut
    (UNVAR-198, UNVAR-202). A TODO line can hold the credential it asks to rotate."""
    return mask_bearer_tokens(redact_text(text.strip()))[:EXCERPT_CHARS]


def todo_lines(text: str) -> list[tuple[int, str]]:
    """(line number, line) for TODO/FIXME/HACK lines. Lines split on newlines only, so form
    feeds and Unicode line separators do not shift numbers away from the editor's. Private
    key material is masked first, from each header through its END line or to the end of
    the text (UNVAR-202): a base64 body line can match a marker by chance (`/XXX+`), and is
    never a TODO."""
    return [(n, line) for n, line in enumerate(mask_key_blocks(text).split("\n"), start=1)
            if TODO_RE.search(line)]


@dataclass(frozen=True)
class HygieneRule:
    """A rule as `scanners list` shows it, with the title of its finding (UNVAR-253)."""
    id: str
    family: str
    severity: Severity
    title: str


RULES: dict[str, HygieneRule] = {r.id: r for r in (
    HygieneRule("no_tests", "repository", Severity.medium, "No automated tests"),
    HygieneRule("no_ci", "repository", Severity.medium,
                "No continuous integration configuration"),
    HygieneRule("no_readme", "repository", Severity.low, "No README"),
    HygieneRule("no_license", "repository", Severity.low, "No license file"),
    HygieneRule("no_linter", "repository", Severity.low,
                "No linter or formatter configuration"),
    HygieneRule("todo_density", "code", Severity.low, "High density of TODO/FIXME/HACK markers"),
    HygieneRule("swallowed_errors", "code", Severity.medium, "Swallowed errors"),
    HygieneRule("assertion_free", "tests", Severity.low, "Tests that assert nothing"),
    HygieneRule("tests_not_run", "tests", Severity.medium,
                "Tests not run by any pipeline or script"),
    HygieneRule("undocumented_env", "running it", Severity.low, TITLES["undocumented_env"]),
    HygieneRule("no_error_tracking", "running it", Severity.low, TITLES["no_error_tracking"]),
)}


class HygieneScanner:
    name = "hygiene"
    category = Category.process
    rules = RULES

    def __init__(self) -> None:
        self.notes: list[str] = []
        # What the tests check (UNVAR-180), for findings.md and the comparison; None when the
        # step did not run or failed, which the documents show as "not checked".
        self.test_quality: SuiteQuality | None = None

    def _presence(self, ctx: ScanContext, rule: str, title: str, severity: Severity,
                  category: Category, summary: str, impact: str, remediation: str) -> Finding:
        return Finding(tool=ctx.tool, category=category, severity=severity, title=title,
                       summary=summary, impact=impact, remediation=remediation,
                       evidence=[Evidence(path=".", note="repository root")],
                       source=Source.scanner, scanner=self.name,
                       **rule_effort(ctx, self.name, rule))

    def run(self, ctx: ScanContext) -> list[Finding]:
        """Every finding but those of the rules `ignore_rules` names. The measures (test
        quality, the running-it inventory) are taken whatever it says (UNVAR-253)."""
        ignored = [str(r) for r in (ctx.options.get("ignore_rules") or [])]
        unknown = [r for r in ignored if r not in RULES]
        if unknown:
            raise ValueError(f"scanners.{self.name}.ignore_rules: unknown rule {unknown[0]!r}; "
                             "rules: " + ", ".join(RULES))
        titles = {RULES[r].title for r in ignored}
        return [f for f in self._run(ctx) if f.title not in titles]

    def _run(self, ctx: ScanContext) -> list[Finding]:
        self.test_quality = None
        self.notes = []
        max_evidence = int(ctx.options.get("max_evidence", 25))
        if max_evidence < 1:
            raise ValueError(f"scanners.{self.name}.max_evidence must be at least 1")
        root = ctx.source_root
        files = [f for f in ctx.census.files if not f.excluded]
        names_lower = {f.path.lower() for f in files}
        findings: list[Finding] = []

        # The test functions are measured once, first, in their own guard (UNVAR-227): a
        # Rust crate whose only tests are `#[cfg(test)]` modules in its source files has
        # tests. When the measure fails, no test file decides, as before.
        try:
            measure: SuiteMeasure | None = measure_test_functions(ctx.census, root)
        except Exception as exc:
            measure = None
            log.warning("hygiene: test quality not checked for %s: %r", ctx.tool, exc)
        no_tests = not any(f.classification == Classification.test for f in files) and not (
            measure is not None and measure.functions)
        if no_tests:
            findings.append(self._presence(
                ctx, "no_tests", "No automated tests", Severity.medium, Category.process,
                "The tool has no test files of any kind.",
                "Every change is verified by hand or not at all; regressions reach users.",
                "Add a test runner and cover the main paths before any further change.",
            ))
        if not any((root / p).exists() for p in CI_PATHS):
            findings.append(self._presence(
                ctx, "no_ci", "No continuous integration configuration", Severity.medium,
                Category.process,
                "No CI pipeline definition was found.",
                "Nothing runs tests, linting, or builds automatically; quality depends on "
                "individual discipline.",
                "Add a pipeline that runs tests and linting on every push.",
            ))
        if not any(n in names_lower for n in README_NAMES):
            findings.append(self._presence(
                ctx, "no_readme", "No README", Severity.low, Category.process,
                "No README describes what the tool is or how to run it.",
                "Knowledge lives only in the author's head.",
                "Write a README covering purpose, setup, and operation.",
            ))
        if not any(n in names_lower for n in LICENSE_NAMES):
            findings.append(self._presence(
                ctx, "no_license", "No license file", Severity.low, Category.compliance,
                "No license or ownership statement is present.",
                "Ownership and permitted use of the code are undefined, which matters once it "
                "is shared or handed over.",
                "Add an internal-use license or ownership notice agreed with legal.",
            ))
        linter_names = set(LINTER_CONFIGS)
        has_linter = any(f.path.rsplit("/", 1)[-1] in linter_names for f in files)
        if not has_linter and not _pyproject_has_linter(ctx):
            findings.append(self._presence(
                ctx, "no_linter", "No linter or formatter configuration", Severity.low,
                Category.maintainability,
                "No linting or formatting configuration was found.",
                "Style and common defects are not checked automatically.",
                "Adopt the standard linter for the language and run it in CI.",
            ))

        # TODO density and swallowed errors over source files
        source_files = [
            f for f in files
            if f.classification in (Classification.source, Classification.test) and f.language
        ]
        total_lines = sum(f.lines for f in source_files) or 1
        todo_evidence: list[Evidence] = []
        handler_evidence: list[Evidence] = []
        todo_count = 0
        for f in source_files:
            # A notebook is read cell by cell, in its kernel's language (UNVAR-133).
            nb = load_notebook(root / f.path) if is_notebook(f.path) else None
            text = nb.view if nb is not None else \
                read_file_text(root / f.path)

            def place(lineno: int, excerpt: str, path: str = f.path,
                      nb: Notebook | None = nb) -> Evidence:
                if nb is not None:
                    return nb.evidence(path, lineno, excerpt=excerpt)
                return Evidence(path=path, line_start=lineno, excerpt=excerpt)

            for lineno, line in todo_lines(text):
                todo_count += 1
                if len(todo_evidence) < MAX_EVIDENCE:
                    todo_evidence.append(place(lineno, _excerpt(line)))
            pattern = EMPTY_HANDLER_PATTERNS.get((nb.language if nb else f.language) or "")
            if pattern:
                for m in pattern.finditer(text):
                    if len(handler_evidence) >= MAX_EVIDENCE:
                        break
                    lineno = text.count("\n", 0, m.start()) + 1
                    handler_evidence.append(place(lineno, _excerpt(m.group(0))))

        if todo_evidence and (todo_count * 1000 / total_lines) > TODO_PER_KLOC_THRESHOLD:
            findings.append(Finding(
                tool=ctx.tool, category=Category.maintainability, severity=Severity.low,
                title="High density of TODO/FIXME/HACK markers",
                summary=f"{todo_count} unresolved markers across {total_lines:,} source lines.",
                impact="Known gaps are documented only as comments and will be forgotten.",
                remediation="Convert markers into tracked issues or resolve them.",
                evidence=todo_evidence, source=Source.scanner, scanner=self.name,
                tags=["group:todo_density", f"count:{todo_count}"],
                **rule_effort(ctx, self.name, "todo_density"),
            ))
        if handler_evidence:
            findings.append(Finding(
                tool=ctx.tool, category=Category.reliability, severity=Severity.medium,
                title="Swallowed errors",
                summary=(f"{len(handler_evidence)} empty exception or error handlers discard "
                         f"failures silently."),
                impact="Failures go unnoticed; data may be lost or corrupted without any signal.",
                remediation=("Log and surface errors, or handle them explicitly with a "
                             "documented reason."),
                evidence=handler_evidence, source=Source.scanner, scanner=self.name,
                tags=["group:swallowed_errors", f"count:{len(handler_evidence)}"],
                **rule_effort(ctx, self.name, "swallowed_errors"),
            ))
        # What the tests check (UNVAR-180), in its own guard: a failure costs these two
        # rules and leaves test_quality None, never the findings above.
        try:
            if measure is not None:
                findings += self._test_quality(ctx, no_tests, max_evidence, measure)
        except Exception as exc:
            self.test_quality = None
            log.warning("hygiene: test quality not checked for %s: %r", ctx.tool, exc)
        # What it takes to run the tool (UNVAR-253), in its own guard too: a failure is noted
        # and leaves no inventory, which the documents show as "not checked".
        running = RuntimePass()
        try:
            runtime_findings, ctx.inventory = running.run(ctx, max_evidence)
        except Exception as exc:
            self.notes.append(f"{self.name}: what it takes to run the tool was not read "
                              f"({type(exc).__name__})")
        else:
            findings += runtime_findings
            self.notes += running.notes
        return findings

    def _test_quality(self, ctx: ScanContext, no_tests: bool, max_evidence: int,
                      measure: SuiteMeasure) -> list[Finding]:
        test_files, test_lines = count_test_lines(ctx.census)
        runners = find_test_runners(ctx.census, ctx.source_root)
        free = sorted(measure.assertion_free, key=lambda f: (f.path, f.line_start, f.name))
        quality = SuiteQuality(
            test_files=test_files, test_lines=test_lines, functions=len(measure.functions),
            assertion_free=len(free), skipped=measure.skipped,
            measured_languages=measure.measured, not_measured=measure.not_measured,
            runners=runners.runners)
        findings: list[Finding] = []
        if not no_tests and free:
            summary = (f"{len(free)} of {plural(len(measure.functions), 'test function')} "
                       "assert nothing: no assertion, no assertion helper in the same file, "
                       "and not skipped.")
            if measure.not_measured:
                summary += (" Test functions in " + ", ".join(measure.not_measured)
                            + " were not measured.")
            if len(free) > max_evidence:
                summary += f" The first {max_evidence} are listed."
            findings.append(Finding(
                tool=ctx.tool, category=Category.process, severity=Severity.low,
                title="Tests that assert nothing", summary=summary,
                impact=("A test without an assertion passes whatever the code does, so the "
                        "suite reports checks it does not make."),
                remediation="Add an assertion to each of these tests, or delete it.",
                evidence=[Evidence(path=f.path, line_start=f.line_start,
                                   line_end=f.line_end,
                                   note=(f"{code_span(f.name[:NAME_CHARS] or UNNAMED)} "
                                         "has no assertion"))
                          for f in free[:max_evidence]],
                source=Source.scanner, scanner=self.name,
                tags=["group:assertion_free", f"count:{len(free)}"],
                **rule_effort(ctx, self.name, "assertion_free"),
            ))
        if not no_tests and test_lines and not runners.runners:
            summary = (f"{test_lines:,} lines of test code in {plural(test_files, 'file')}. "
                       "No CI file or package script was found that runs them; ")
            if runners.read:
                summary += "read: " + ", ".join(code_span(p) for p in runners.read) + "."
            else:
                summary += ("there is no CI file, package.json, Makefile, tox.ini, "
                            "noxfile.py, pyproject.toml, composer.json, justfile or Taskfile "
                            "to read.")
            if runners.skipped:
                summary += (" Not read (over 1 MB or unreadable): "
                            + ", ".join(code_span(p) for p in runners.skipped) + ".")
            if runners.capped:
                summary += f" Only the first {len(runners.read)} candidate files were read."
            findings.append(Finding(
                tool=ctx.tool, category=Category.process, severity=Severity.medium,
                title="Tests not run by any pipeline or script", summary=summary,
                impact=("Tests nobody runs drift out of date and stop catching regressions; "
                        "a failing test goes unnoticed."),
                remediation=("Run the test suite in the CI pipeline, or at least from a "
                             "package script, on every change."),
                evidence=[Evidence(path=".", note="repository root")],
                source=Source.scanner, scanner=self.name,
                **rule_effort(ctx, self.name, "tests_not_run"),
            ))
        self.test_quality = quality
        return findings
