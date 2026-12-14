import os
from pathlib import Path

from tests.conftest import _commit, _git
from unvarnish.artifacts import read_artifact
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners import builtin_scanners
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.scan import ScannerFindings

DEPENDENCY_TITLE = "Dependency or build directories in the source"
CACHE_TITLE = "Interpreter caches in the source"


def _findings(engagement, origin: str, kind: str):
    ingest_tool(engagement, "t", origin, kind)
    ctx = build_context(engagement, "t")
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    return read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings


def test_synthetic_repo_reports_vendor_dir_and_bulk_commit(engagement, synthetic_repo):
    findings = _findings(engagement, str(synthetic_repo), "repo")
    vendored = next(f for f in findings if f.scanner == "vendored_bulk")
    assert vendored.title == "Dependency or build directories in the source"
    assert vendored.severity == Severity.medium
    assert [e.path for e in vendored.evidence] == ["node_modules"]
    assert "versioned" in vendored.impact  # git tracks the synthetic repo's node_modules
    bulk = next(f for f in findings if f.scanner == "generated_bulk")
    assert bulk.title == "Bulk commits" and "2,000" in bulk.summary
    assert "Claude" in bulk.summary  # the generation commit carried an AI co-author trailer
    assert "generate processing" in bulk.evidence[0].note


def _text(f) -> str:
    return " ".join((f.title, f.summary, f.impact, f.remediation)).lower()


def _pycache_pile(root: Path) -> Path:
    """A loose Python tool whose interpreter left its caches next to the code (UNVAR-195)."""
    for pkg in ("app", "app/core", "scripts"):
        (root / pkg / "__pycache__").mkdir(parents=True)
        (root / pkg / "__pycache__" / "mod.cpython-313.pyc").write_bytes(b"\xf3\r\r\n\0\0")
        (root / pkg / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (root / ".pytest_cache" / "v" / "cache").mkdir(parents=True)
    (root / ".pytest_cache" / "v" / "cache" / "nodeids").write_text("[]\n", encoding="utf-8")
    return root


def test_interpreter_caches_without_git_are_low_and_not_called_versioned(engagement,
                                                                          tmp_path: Path):
    """UNVAR-195: a --link --files pile of Python with __pycache__ folders and no git was
    reported as third-party code versioned with the tool."""
    src = _pycache_pile(tmp_path / "pile")
    findings = [f for f in _findings(engagement, str(src), "link")
                if f.scanner == "vendored_bulk"]
    assert not any(f.title == DEPENDENCY_TITLE for f in findings)
    cache = next(f for f in findings if f.title == CACHE_TITLE)
    assert cache.severity == Severity.low
    assert sorted(e.path for e in cache.evidence) == [
        ".pytest_cache", "app/__pycache__", "app/core/__pycache__", "scripts/__pycache__"]
    text = _text(cache)
    assert "versioned" not in text and "third-party" not in text
    assert "cache output" in cache.impact


def test_tracked_interpreter_caches_are_called_versioned(engagement, tmp_path: Path):
    src = _pycache_pile(tmp_path / "repo")
    _git(src, "init", "-q", "-b", "main")
    _commit(src, "add the tool with its caches", "A", "a@example.com",
            "2026-01-01T00:00:00+00:00")
    findings = _findings(engagement, str(src), "repo")
    cache = next(f for f in findings if f.title == CACHE_TITLE)
    assert cache.severity == Severity.low
    assert "versioned" in cache.impact and "third-party" not in _text(cache)


def test_only_the_tracked_caches_are_named_as_versioned(engagement, tmp_path: Path):
    src = tmp_path / "pile"
    (src / "app" / "__pycache__").mkdir(parents=True)
    (src / "app" / "__pycache__" / "m.cpython-313.pyc").write_bytes(b"\xf3\r\r\n\0\0")
    (src / "app" / "m.py").write_text("x = 1\n", encoding="utf-8")
    _git(src, "init", "-q", "-b", "main")
    _commit(src, "add the tool", "A", "a@example.com", "2026-01-01T00:00:00+00:00")
    (src / ".mypy_cache").mkdir()
    (src / ".mypy_cache" / "CACHEDIR.TAG").write_text("x\n", encoding="utf-8")
    findings = _findings(engagement, str(src), "files")  # the copy keeps its .git
    cache = next(f for f in findings if f.title == CACHE_TITLE)
    assert cache.impact.endswith("Git tracks 1 of the 2: `app/__pycache__`.")


def test_vendored_dependencies_without_git_keep_their_rating(engagement, tmp_path: Path):
    src = _pycache_pile(tmp_path / "pile")
    (src / "node_modules" / "x").mkdir(parents=True)
    (src / "node_modules" / "x" / "index.js").write_text("module.exports = 1;\n",
                                                          encoding="utf-8")
    (src / "lib" / "site-packages" / "y").mkdir(parents=True)
    (src / "lib" / "site-packages" / "y" / "__init__.py").write_text("y = 1\n",
                                                                     encoding="utf-8")
    findings = [f for f in _findings(engagement, str(src), "files")
                if f.scanner == "vendored_bulk"]
    vendored = next(f for f in findings if f.title == DEPENDENCY_TITLE)
    assert vendored.severity == Severity.medium
    assert sorted(e.path for e in vendored.evidence) == ["lib/site-packages", "node_modules"]
    assert "third-party" in vendored.impact.lower() and "versioned" not in _text(vendored)
    cache = next(f for f in findings if f.title == CACHE_TITLE)
    assert cache.severity == Severity.low and len(cache.evidence) == 4


def test_gitignored_vendor_dir_is_not_reported(engagement, tmp_path: Path):
    src = tmp_path / "pile"
    (src / "node_modules" / "x").mkdir(parents=True)
    (src / "node_modules" / "x" / "index.js").write_text("module.exports = 1;\n")
    (src / ".gitignore").write_text("node_modules/\n")
    (src / "app.js").write_text("console.log(1);\n")
    findings = _findings(engagement, str(src), "files")
    assert not any(f.scanner == "vendored_bulk" for f in findings)
    assert not any(f.scanner == "generated_bulk" for f in findings)  # no git history


def test_large_binaries_over_the_threshold(engagement, tmp_path: Path):
    src = tmp_path / "pile"
    src.mkdir()
    (src / "model.bin").write_bytes(os.urandom(2_000_000))
    (src / "tiny.bin").write_bytes(b"\x00\x01" * 10)
    (src / "app.py").write_text("print(1)\n")
    findings = _findings(engagement, str(src), "files")
    big = next(f for f in findings if f.title == "Large binary files in the source")
    assert [e.path for e in big.evidence] == ["model.bin"] and "2.0 MB" in big.evidence[0].note


def test_registered():
    names = {s.name for s in builtin_scanners()}
    assert {"vendored_bulk", "generated_bulk"} <= names
