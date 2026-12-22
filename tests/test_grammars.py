"""UNVAR-45: tree-sitter grammars are fetched ahead of time, and a missing one is reported."""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import platform
import sys
import tarfile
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


def test_fetch_retries_with_backoff_then_succeeds(monkeypatch: pytest.MonkeyPatch,
                                                  tmp_path: Path):
    attempts: list[list[str]] = []
    sleeps: list[float] = []

    def flaky(self, languages: list[str]) -> None:
        attempts.append(list(languages))
        if len(attempts) < 3:
            raise pack.DownloadError("Download error: HTTP 504")

    monkeypatch.setenv(CACHE_VAR, str(tmp_path))
    monkeypatch.setattr(pack.Pack, "prefetch", flaky)
    monkeypatch.setattr(pack.Pack, "language_cache_only",
                        _cache_only(treesitter.grammar_languages()))
    cache, missing = treesitter.fetch_grammars(attempts=4, backoff=1.5, sleep=sleeps.append)
    assert len(attempts) == 3 and attempts[0] == treesitter.grammar_languages()
    assert sleeps == [1.5, 3.0]
    assert missing == [] and cache


def test_fetch_gives_up_after_the_last_attempt(monkeypatch: pytest.MonkeyPatch,
                                               tmp_path: Path):
    sleeps: list[float] = []
    monkeypatch.setenv(CACHE_VAR, str(tmp_path))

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
    monkeypatch.setattr(pack.Pack, "language_cache_only", _cache_only(["python"]))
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


def test_fetch_counts_a_grammar_file_that_does_not_load_as_status_does(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    # UNVAR-219: 2.x lists any file with a grammar's name as downloaded; fetch used that list.
    monkeypatch.setenv(CACHE_VAR, str(tmp_path))
    monkeypatch.setattr(pack.Pack, "prefetch",
                        lambda self, languages: _plant_untrusted("go") and None)
    _, missing = treesitter.fetch_grammars(sleep=lambda s: None)
    assert "go" in missing
    assert missing == treesitter.grammar_status()[1]


def _zstd(data: bytes) -> bytes:
    """`data` as a zstd frame of raw blocks: Python 3.13 has no zstd module."""
    size = 100_000
    blocks = [data[i:i + size] for i in range(0, len(data), size)]
    frame = b"\x28\xb5\x2f\xfd" + b"\xa0" + len(data).to_bytes(4, "little")
    for i, block in enumerate(blocks):
        last = i == len(blocks) - 1
        frame += (len(block) << 3 | last).to_bytes(3, "little") + block
    return frame


class _Mirror:
    """A temporary pack cache holding the real `go` and `python` grammars, and a release on
    disk the pack downloads them from, so these tests use no network and no real cache."""

    def __init__(self, tmp: Path, files: dict[str, bytes]) -> None:
        self.files = files  # library file name -> bytes
        self.release = tmp / "release"
        self.release.mkdir()
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        bundle = _zstd(tar.getvalue())
        (self.release / "bundle.tar.zst").write_bytes(bundle)
        system = "macos" if sys.platform == "darwin" else "linux"
        entry = {"url": f"file://{self.release / 'bundle.tar.zst'}", "size": len(bundle),
                 "sha256": hashlib.sha256(bundle).hexdigest()}
        (self.release / "parsers.json").write_text(json.dumps({
            "version": pack.__version__, "groups": {},
            "platforms": {f"{system}-{platform.machine()}": entry},
            "languages": {n: {"group": "all", "size": 1} for n in ("go", "python")},
        }), encoding="utf-8")
        self.libs = Path(str(pack.Pack.default().cache_dir()))

    def path(self, language: str) -> Path:
        # `python` is kept as libtree_sitter_python_orchard: the names differ.
        return self.libs / next(n for n in self.files if f"tree_sitter_{language}" in n)

    def go_offline(self) -> None:
        """No release to reach, and no bundle or manifest kept from the last fetch."""
        for file in [*self.release.iterdir(), *(self.libs.parent / "bundles").iterdir(),
                     self.libs.parent / "manifest.json"]:
            file.unlink()

    def corrupt(self, language: str, how: str) -> None:
        library = self.path(language)
        digest = library.with_name(library.name + ".sha256")
        whole = library.read_bytes()
        bad = {"truncated": whole[: len(whole) // 2], "digest matches": b"not a grammar",
               "digest unreadable": whole}[how]
        library.write_bytes(bad)
        if how == "digest matches":
            digest.write_text(hashlib.sha256(bad).hexdigest() + "\n", encoding="utf-8")
        elif how == "digest unreadable":
            digest.write_bytes(b"\xff\xfe\x00")

    def snapshot(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.libs.iterdir()}


@pytest.fixture
def mirror(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _Mirror:
    files: dict[str, bytes] = {}
    for name in ("go", "python"):
        real = pack.Pack.default()
        real.language(name)
        found = [p for p in Path(str(real.cache_dir())).glob(f"*tree_sitter_{name}*")
                 if p.suffix in {".so", ".dylib"}]
        assert len(found) == 1, found
        files[found[0].name] = found[0].read_bytes()
    monkeypatch.setenv(CACHE_VAR, str(tmp_path / "cache"))
    made = _Mirror(tmp_path, files)
    monkeypatch.setenv("TREE_SITTER_LANGUAGE_PACK_MANIFEST_URL",
                       f"file://{made.release / 'parsers.json'}")
    monkeypatch.setattr(treesitter, "grammar_languages", lambda: ["go", "python"])
    # `download` does not load what it installs. The pack keeps a loaded library for the life of
    # the process, by path, so one loaded here would hide the corrupt file that replaces it.
    pack.Pack.default().download(["go", "python"])
    assert set(files) < set(made.snapshot())
    return made


@pytest.mark.parametrize("how", ["truncated", "digest matches", "digest unreadable"])
def test_fetch_downloads_a_corrupt_grammar_again(mirror: _Mirror, how: str):
    # UNVAR-219: the pack downloads again only a file it has removed itself, one that fails its
    # digest. One that passes and does not load (a cache from another CPU), or whose digest file
    # is unreadable, stayed: every fetch failed on it.
    good = mirror.snapshot()
    mirror.corrupt("python", how)
    where, missing = treesitter.fetch_grammars(attempts=1)
    assert missing == [] and treesitter.grammar_status() == (where, [], 2)
    assert mirror.snapshot() == good  # the good file is back, and nothing is left beside it


@pytest.mark.parametrize("how", ["truncated", "digest matches", "digest unreadable"])
def test_status_then_fetch_agree_on_a_corrupt_grammar(mirror: _Mirror, how: str):
    mirror.corrupt("python", how)
    assert treesitter.grammar_status()[1] == ["python"]
    assert treesitter.fetch_grammars(attempts=1)[1] == treesitter.grammar_status()[1] == []


@pytest.mark.parametrize("how", ["digest matches", "digest unreadable"])
def test_offline_fetch_leaves_the_cache_as_it_was(mirror: _Mirror, how: str):
    # Air-gapped: the fetch says why it failed, and the cache is as it was.
    mirror.corrupt("python", how)
    mirror.go_offline()
    before = mirror.snapshot()
    with pytest.raises(treesitter.GrammarFetchError, match="2 attempts.*read manifest"):
        treesitter.fetch_grammars(attempts=2, sleep=lambda s: None)
    assert mirror.snapshot() == before
    assert treesitter.grammar_status()[1] == ["python"]


def test_fetch_replaces_only_the_grammar_that_does_not_load(mirror: _Mirror):
    go = mirror.path("go").stat().st_ino
    mirror.corrupt("python", "digest matches")
    assert treesitter.fetch_grammars(attempts=1)[1] == []
    assert mirror.path("go").stat().st_ino == go
    mirror.go_offline()  # everything loads now: another fetch downloads nothing
    assert treesitter.fetch_grammars(attempts=1)[1] == []


def test_fetch_stopped_between_a_library_and_its_digest_is_repaired_by_the_next(
        mirror: _Mirror, monkeypatch: pytest.MonkeyPatch):
    good = mirror.snapshot()
    mirror.corrupt("python", "digest matches")
    moves: list[Path] = []
    replace = Path.replace

    def stop_after_one(self: Path, target: Path) -> Path:
        if moves:
            raise KeyboardInterrupt
        moves.append(target)
        return replace(self, target)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", stop_after_one)
        with pytest.raises(KeyboardInterrupt):
            treesitter.fetch_grammars(attempts=1)
    assert set(mirror.snapshot()) == set(good)  # no scratch folder left behind
    assert treesitter.fetch_grammars(attempts=1)[1] == []
    assert mirror.snapshot() == good


def test_offline_fetch_keeps_the_grammars_that_work(mirror: _Mirror):
    mirror.corrupt("python", "truncated")  # the pack removes this one: it fails its digest
    mirror.go_offline()
    with pytest.raises(treesitter.GrammarFetchError, match="1 attempts.*read manifest"):
        treesitter.fetch_grammars(attempts=1)
    assert treesitter.grammar_status()[1] == ["python"]


def test_fetch_that_cannot_replace_a_corrupt_grammar_says_so(mirror: _Mirror,
                                                            monkeypatch: pytest.MonkeyPatch):
    mirror.corrupt("python", "digest matches")
    before = mirror.snapshot()

    def refuse(self: Path, target: Path) -> None:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "replace", refuse)
    with pytest.raises(treesitter.GrammarFetchError, match="python.*Permission denied"):
        treesitter.fetch_grammars(attempts=4, sleep=_refuse)
    assert mirror.snapshot() == before


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_fetch_replaces_nothing_when_the_pack_refuses_the_whole_cache(
        mirror: _Mirror, monkeypatch: pytest.MonkeyPatch):
    # A group-writable cache: every grammar fails to load, and none of the files is at fault.
    mirror.libs.chmod(0o770)
    monkeypatch.setattr(Path, "replace", _refuse)
    with pytest.raises(treesitter.GrammarFetchError, match="writable"):
        treesitter.fetch_grammars(attempts=1)
    mirror.libs.chmod(0o700)
    assert treesitter.grammar_status()[1] == []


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
