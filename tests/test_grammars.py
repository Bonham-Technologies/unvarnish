"""UNVAR-45: tree-sitter grammars are fetched ahead of time, and a missing one is reported."""
from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path

import pytest
import tree_sitter_language_pack as pack
from typer.testing import CliRunner

from unvarnish.analysis import treesitter
from unvarnish.analysis.languages import EXTENSION_MAP, FILENAME_MAP, SHEBANG_MAP
from unvarnish.artifacts import read_artifact
from unvarnish.cli import app
from unvarnish.engagement import Engagement
from unvarnish.phases.base import build_context, is_fresh
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.schemas.inventory import Census, Metrics


class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def no_download(monkeypatch: pytest.MonkeyPatch):
    """The pack's loader fails as it does when GitHub is unreachable; state starts clean."""
    calls: list[str] = []

    def failing(self, name: str):
        calls.append(name)
        raise pack.DownloadError("Download error: Failed to fetch manifest: 504 Gateway Timeout")

    monkeypatch.setattr(pack.Pack, "language", failing)
    monkeypatch.setattr(treesitter, "_unavailable", {})
    monkeypatch.setattr(treesitter, "grammar_cached", lambda language: False)
    treesitter.get_parser.cache_clear()
    handler = _Records()
    treesitter.log.addHandler(handler)
    yield calls, handler
    treesitter.log.removeHandler(handler)
    treesitter.get_parser.cache_clear()


CACHE_VAR = "TREE_SITTER_LANGUAGE_PACK_CACHE_DIR"


def _refuse(*a, **k):
    raise AssertionError("must not be called")


def _cache_only(have: list[str]):
    """`Pack.language_cache_only` for a cache holding exactly `have`, all trusted."""

    def load(self, name: str):
        if name not in have:
            raise pack.CacheMissError(f"Cache miss: language '{name}' is not present")
        return object()

    return load


def test_grammar_languages_cover_every_census_language():
    names = treesitter.grammar_languages()
    detected = set(EXTENSION_MAP.values()) | set(FILENAME_MAP.values()) | set(SHEBANG_MAP.values())
    for language in detected - treesitter.NO_GRAMMAR:
        assert treesitter.PACK_NAMES.get(language, language) in names, language
    assert "csharp" in names and "c_sharp" not in names
    assert "javascript" in names  # html script blocks are measured with it
    assert "text" not in names and "jupyter" not in names
    assert names == sorted(set(names))


def test_language_without_a_grammar_never_downloads(no_download):
    calls, handler = no_download
    assert treesitter.get_parser("text") is None
    assert treesitter.get_parser("not-a-language") is None
    assert calls == [] and handler.records == []


def test_download_error_warns_once_and_is_recorded(no_download):
    calls, handler = no_download
    assert treesitter.get_parser("python") is None
    assert treesitter.get_parser("python") is None
    treesitter.get_parser.cache_clear()  # a second phase in the same process
    assert treesitter.get_parser("python") is None
    warnings = [r for r in handler.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    assert "python" in warnings[0].getMessage()
    assert "unvarnish grammars fetch" in warnings[0].getMessage()
    reason = treesitter.grammar_unavailable("python")
    assert reason is not None and "DownloadError" in reason and "504" in reason
    assert treesitter.grammar_unavailable("go") is None  # never asked for


def test_a_failed_grammar_is_not_downloaded_again_by_another_thread(no_download):
    # Parsers are cached per thread, but a grammar that failed to load stays unavailable for
    # the whole process: another tool's thread neither waits on the download again nor
    # measures with a grammar the census already reports as missing (UNVAR-45).
    import threading

    calls, _ = no_download
    assert treesitter.get_parser("python") is None
    seen: list[object] = ["unset"]
    worker = threading.Thread(target=lambda: seen.__setitem__(0, treesitter.get_parser("python")))
    worker.start()
    worker.join()
    assert seen == [None]
    assert calls == ["python"]


def _pile(engagement: Engagement, tmp_path: Path) -> str:
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (pile / "b.py").write_text("def g():\n    return 2\n", encoding="utf-8")
    (pile / "page.html").write_text("<script>function h() { return 3; }</script>\n",
                                    encoding="utf-8")
    (pile / "README.md").write_text("# notes\n", encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    return "pile"


def test_inventory_notes_a_missing_grammar_once(no_download, engagement: Engagement,
                                                tmp_path: Path):
    _, handler = no_download
    name = _pile(engagement, tmp_path)
    ctx = build_context(engagement, name)
    result = InventoryPhase().run(ctx)
    census = read_artifact(ctx.paths.census, Census).data
    metrics = read_artifact(ctx.paths.metrics, Metrics).data
    assert all(m.metrics_method == "lines" for m in metrics.files)
    assert census.grammars_unavailable == ["javascript", "python"]
    assert len(census.notes) == 2, census.notes
    py = next(n for n in census.notes if "python" in n)
    assert "2 files" in py and "line counts" in py and "unvarnish grammars fetch" in py
    js = next(n for n in census.notes if "javascript" in n)
    assert "1 file" in js
    assert "no tree-sitter grammar" in (result.message or "")
    warnings = [r for r in handler.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2  # one per language, not one per file


def test_missing_grammar_reaches_the_findings_document(no_download, engagement: Engagement,
                                                       tmp_path: Path):
    from tests.test_render import _render

    name = _pile(engagement, tmp_path)
    doc, _ = _render(engagement, name)
    section = doc.split("## Not analysed", 1)[1].split("\n## ", 1)[0]
    assert section.count("No tree-sitter grammar for python") == 1, section
    assert "No tree-sitter grammar for javascript" in section


def test_inventory_reruns_once_the_grammar_arrives(no_download, engagement: Engagement,
                                                   tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch):
    name = _pile(engagement, tmp_path)
    ctx = build_context(engagement, name)
    phase = InventoryPhase()
    phase.run(ctx)
    assert is_fresh(phase, ctx)  # still missing: nothing to redo
    monkeypatch.setattr(treesitter, "grammar_cached", lambda language: language == "python")
    assert not is_fresh(phase, ctx)  # `unvarnish grammars fetch` ran: measure again


def test_inventory_hash_unchanged_when_nothing_was_missing(engagement: Engagement,
                                                           tmp_path: Path):
    """No grammar gap adds nothing to the hash, so existing engagements stay fresh."""
    from unvarnish.artifacts import hash_inputs

    name = _pile(engagement, tmp_path)
    ctx = build_context(engagement, name)
    phase = InventoryPhase()
    assert phase.inputs_hash(ctx) == phase._hash(ctx, [])
    assert phase._hash(ctx, []) != hash_inputs([])


def test_fetch_retries_with_backoff_then_succeeds(monkeypatch: pytest.MonkeyPatch):
    attempts: list[list[str]] = []
    sleeps: list[float] = []

    def flaky(self, languages: list[str]) -> None:
        attempts.append(list(languages))
        if len(attempts) < 3:
            raise pack.DownloadError("Download error: HTTP 504")

    monkeypatch.setattr(pack.Pack, "prefetch", flaky)
    monkeypatch.setattr(pack.Pack, "downloaded_languages",
                        lambda self: treesitter.grammar_languages())
    cache, missing = treesitter.fetch_grammars(attempts=4, backoff=1.5, sleep=sleeps.append)
    assert len(attempts) == 3 and attempts[0] == treesitter.grammar_languages()
    assert sleeps == [1.5, 3.0]
    assert missing == [] and cache


def test_fetch_gives_up_after_the_last_attempt(monkeypatch: pytest.MonkeyPatch):
    sleeps: list[float] = []

    def down(self, languages: list[str]) -> None:
        raise pack.DownloadError("Download error: HTTP 504")

    monkeypatch.setattr(pack.Pack, "prefetch", down)
    with pytest.raises(treesitter.GrammarFetchError, match="3 attempts.*504"):
        treesitter.fetch_grammars(attempts=3, backoff=1, sleep=sleeps.append)
    assert sleeps == [1, 2]


def test_fetch_into_a_chosen_directory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    # `--dir` points the pack's default root at the directory for the fetch alone (UNVAR-203):
    # runs load from that root through the same variable, so fetch and load agree.
    seen: list[str | None] = []
    monkeypatch.setenv(CACHE_VAR, str(tmp_path / "elsewhere"))
    monkeypatch.setattr(pack.Pack, "prefetch",
                        lambda self, languages: seen.append(os.environ.get(CACHE_VAR)))
    monkeypatch.setattr(pack.Pack, "downloaded_languages", lambda self: ["python"])
    where, missing = treesitter.fetch_grammars(tmp_path / "ts", sleep=lambda s: None)
    assert seen == [str(tmp_path / "ts")]
    assert where.startswith(str(tmp_path / "ts"))
    assert "python" not in missing and "go" in missing
    assert os.environ[CACHE_VAR] == str(tmp_path / "elsewhere")  # restored


def test_fetch_into_a_chosen_directory_restores_an_unset_variable_on_failure(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    seen: list[str | None] = []

    def down(self, languages: list[str]) -> None:
        seen.append(os.environ.get(CACHE_VAR))
        raise pack.DownloadError("Download error: HTTP 504")

    monkeypatch.delenv(CACHE_VAR, raising=False)
    monkeypatch.setattr(pack.Pack, "prefetch", down)
    with pytest.raises(treesitter.GrammarFetchError):
        treesitter.fetch_grammars(tmp_path / "ts", attempts=2, sleep=lambda s: None)
    assert seen == [str(tmp_path / "ts")] * 2
    assert CACHE_VAR not in os.environ


def test_cli_grammars_fetch(monkeypatch: pytest.MonkeyPatch):
    seen: dict = {}

    def fake_fetch(cache_dir=None, attempts=4, **_):
        seen.update(cache_dir=cache_dir, attempts=attempts)
        return "/opt/tree-sitter/libs", []

    monkeypatch.setattr(treesitter, "fetch_grammars", fake_fetch)
    out = CliRunner().invoke(app, ["grammars", "fetch", "--attempts", "2"])
    assert out.exit_code == 0, out.output
    assert seen == {"cache_dir": None, "attempts": 2}
    assert "/opt/tree-sitter/libs" in out.output


def test_cli_grammars_fetch_failure_exits_nonzero(monkeypatch: pytest.MonkeyPatch):
    def broken(cache_dir=None, attempts=4, **_):
        raise treesitter.GrammarFetchError("gave up after 4 attempts: HTTP 504")

    monkeypatch.setattr(treesitter, "fetch_grammars", broken)
    out = CliRunner().invoke(app, ["grammars", "fetch"])
    assert out.exit_code == 1
    assert "HTTP 504" in out.output


def test_cli_grammars_status(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(pack.Pack, "language_cache_only",
                        _cache_only(treesitter.grammar_languages()))
    out = CliRunner().invoke(app, ["grammars", "status"])
    assert out.exit_code == 0, out.output
    assert f"{len(treesitter.grammar_languages())} of" in out.output
    monkeypatch.setattr(pack.Pack, "language_cache_only", _cache_only(["python"]))
    out = CliRunner().invoke(app, ["grammars", "status"])
    assert out.exit_code == 1
    assert "missing" in out.output and "go" in out.output


def test_each_thread_gets_its_own_parser():
    # A tree-sitter parser can't serve two threads at once: 0.27 raises "the parser is already
    # in use", and tools run in parallel threads. One thread reuses its own parser.
    import threading

    treesitter.get_parser.cache_clear()
    here = treesitter.get_parser("python")
    assert here is not None and treesitter.get_parser("python") is here
    seen: list[object] = []
    worker = threading.Thread(target=lambda: seen.append(treesitter.get_parser("python")))
    worker.start()
    worker.join()
    assert seen and seen[0] is not None and seen[0] is not here
    treesitter.get_parser.cache_clear()


def _plant_untrusted(name: str) -> Path:
    """A file where the pack keeps `name`'s grammar that is not a grammar the pack trusts."""
    libs = Path(str(pack.Pack.default().cache_dir()))
    libs.mkdir(parents=True, exist_ok=True)
    suffix = ".dylib" if sys.platform == "darwin" else ".so"
    planted = libs / f"libtree_sitter_{name}{suffix}"
    planted.write_bytes(b"not a grammar")
    assert name in pack.Pack.default().downloaded_languages()  # 2.x lists it as on disk
    return planted


def test_an_untrusted_grammar_file_counts_as_missing(monkeypatch: pytest.MonkeyPatch,
                                                     tmp_path: Path):
    # UNVAR-203: status and the freshness check count a grammar only when it loads from the
    # cache past the pack's digest check, and neither ever downloads.
    monkeypatch.setenv(CACHE_VAR, str(tmp_path))
    for name in ("language", "parser", "download", "download_all", "download_group",
                 "prefetch"):
        assert hasattr(pack.Pack, name), name
        monkeypatch.setattr(pack.Pack, name, _refuse)
    _plant_untrusted("go")
    assert treesitter.grammar_cached("go") is False
    _plant_untrusted("go")
    where, missing, total = treesitter.grammar_status()
    assert where == str(pack.Pack.default().cache_dir())
    assert "go" in missing and len(missing) == total


def test_real_grammar_is_a_py_tree_sitter_parser():
    # The inventory and split walks use py-tree-sitter's Tree, Node and kind ids (UNVAR-203).
    import tree_sitter

    treesitter.get_parser.cache_clear()
    parser = treesitter.get_parser("python")
    assert isinstance(parser, tree_sitter.Parser)
    tree = parser.parse(b"def f():\n    return 1\n")
    assert isinstance(tree, tree_sitter.Tree)
    assert tree.language.node_kind_count > 0
    assert tree.root_node.children[0].type == "function_definition"
    treesitter.get_parser.cache_clear()


def test_parsers_load_in_parallel_threads():
    # 2.x's Python `Pack` is unsendable: one shared across threads raises pyo3's PanicException
    # (a BaseException) and a parallel run loses its parsers (UNVAR-203).
    languages = ["python", "javascript", "go", "rust", "java", "ruby", "c", "bash"]
    treesitter.get_parser.cache_clear()
    treesitter.get_parser("python")  # one built on this thread first
    seen: dict[str, object] = {}
    workers = [threading.Thread(target=lambda lang=lang: seen.__setitem__(
        lang, treesitter.get_parser(lang))) for lang in languages]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    treesitter.get_parser.cache_clear()
    assert sorted(seen) == sorted(languages)
    assert all(seen[lang] is not None for lang in languages), seen
    assert all(treesitter.grammar_unavailable(lang) is None for lang in languages)
