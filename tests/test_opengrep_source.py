"""docker/opengrep-source.sh (UNVAR-274): Opengrep's source with its submodules, for the site kit.
Local git repositories stand in for GitHub, so nothing is downloaded."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docker" / "opengrep-source.sh"
pytestmark = pytest.mark.skipif(not SCRIPT.exists(), reason="needs the repository checkout")
GITHUB = "https://github.com/"


def _git(repo: Path, *args: str) -> str:
    command = ["git", "-c", "user.name=t", "-c", "user.email=t", "-C", str(repo), *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def _repo(path: Path, files: dict[str, str], links: dict[str, str] | None = None) -> str:
    """A repository with one commit: `files`, and a submodule link at each path of `links`."""
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text, encoding="utf-8")
    _git(path, "add", ".")
    for name, commit in (links or {}).items():
        _git(path, "update-index", "--add", "--cacheinfo", f"160000,{commit},{name}")
    _git(path, "commit", "-q", "-m", "x")
    return _git(path, "rev-parse", "HEAD")


class Upstream:
    """Opengrep 1.2.3 with a grammar and the rules submodule the script leaves out."""

    def __init__(self, tmp_path: Path, nested: bool = False) -> None:
        self.tmp, hub = tmp_path, tmp_path / "hub"
        grammar = _repo(hub / "opengrep/semgrep-go", {"lib/parser.c": "int go;\n"},
                        {"deep": "1" * 40} if nested else None)
        rules = _repo(hub / "semgrep/semgrep-rules", {"rule.yaml": "rules: []\n"})
        paths = {"languages/go/semgrep-go": ("opengrep/semgrep-go", grammar),
                 "tests/semgrep-rules": ("semgrep/semgrep-rules.git", rules)}
        (hub / "semgrep/semgrep-rules.git").symlink_to(hub / "semgrep/semgrep-rules")
        # As upstream, a submodule's name is not its path.
        modules = "".join(f'[submodule "OSS/{path}"]\npath = {path}\nurl = {GITHUB}{url}\n'
                          for path, (url, _) in paths.items())
        self.commit = _repo(hub / "opengrep/opengrep",
                            {".gitmodules": modules, "src/main.ml": "let () = ()\n"},
                            {path: commit for path, (_, commit) in paths.items()})
        self.repo = hub / "opengrep/opengrep"
        _git(self.repo, "tag", "v1.2.3")
        (tmp_path / "docker").mkdir()
        shutil.copy(SCRIPT, tmp_path / "docker")
        self.dest = tmp_path / "out" / "source.tar.gz"
        self.dest.parent.mkdir()

    def command(self, sha256: str, version: str = "1.2.3", **env: str) -> dict:
        (self.tmp / "docker/opengrep.txt").write_text(
            f"# pins\nversion 1.2.3\namd64 x y\nsource {version} {self.commit} {sha256}\n",
            encoding="utf-8")
        local = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_VALUE_0": GITHUB,
                 "GIT_CONFIG_KEY_0": f"url.file://{self.tmp}/hub/.insteadOf"}
        return {"args": ["sh", str(self.tmp / "docker/opengrep-source.sh"), str(self.dest)],
                "env": {**os.environ, **local, **env}}

    def run(self, sha256: str = "0" * 64, version: str = "1.2.3", **env: str
            ) -> subprocess.CompletedProcess:
        return subprocess.run(**self.command(sha256, version, **env), capture_output=True,
                              text=True, timeout=60)

    def gzip(self, script: str) -> str:
        """A PATH on which gzip is `script`."""
        (self.tmp / "bin").mkdir()
        (self.tmp / "bin/gzip").write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
        (self.tmp / "bin/gzip").chmod(0o755)
        return f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}"

    def sha256(self) -> str:
        """The checksum the script reports for this source, as someone bumping the pin reads it."""
        done = self.run()
        assert done.returncode == 1 and "has SHA-256" in done.stderr, done.stderr
        return done.stderr.split("has SHA-256 ")[1][:64]

    def written(self) -> list[Path]:
        return list(self.dest.parent.iterdir())


def test_the_archive_holds_the_submodules_and_not_the_rules(tmp_path: Path):
    upstream = Upstream(tmp_path)
    done = upstream.run(upstream.sha256())
    assert done.returncode == 0, done.stderr
    assert upstream.written() == [upstream.dest]
    with tarfile.open(upstream.dest) as tar:
        files = {m.name for m in tar.getmembers() if m.isfile()}
        parser = tar.extractfile("opengrep-1.2.3/languages/go/semgrep-go/lib/parser.c")
        assert parser and parser.read() == b"int go;\n"
        # The release's date, not the build's: the same bytes on any day.
        released = int(_git(upstream.repo, "show", "-s", "--format=%ct", upstream.commit))
        assert {m.mtime for m in tar.getmembers()} == {released}
    assert files == {"opengrep-1.2.3/.gitmodules", "opengrep-1.2.3/src/main.ml",
                     "opengrep-1.2.3/languages/go/semgrep-go/lib/parser.c"}


def test_the_archive_does_not_depend_on_the_users_git_settings(tmp_path: Path):
    upstream = Upstream(tmp_path)
    settings = tmp_path / "gitconfig"
    settings.write_text("[core]\n\tautocrlf = true\n[tar]\n\tumask = 0077\n", encoding="utf-8")
    (tmp_path / "xdg/git").mkdir(parents=True)
    (tmp_path / "xdg/git/attributes").write_text("*.ml text eol=crlf\n", encoding="utf-8")
    done = upstream.run(upstream.sha256(), GIT_CONFIG_GLOBAL=str(settings), TZ="Asia/Tokyo",
                        XDG_CONFIG_HOME=str(tmp_path / "xdg"))
    assert done.returncode == 0, done.stderr


def test_a_source_that_does_not_match_its_checksum_is_refused(tmp_path: Path):
    upstream = Upstream(tmp_path)
    done = upstream.run("a" * 64)
    assert done.returncode == 1 and "SHA-256" in done.stderr
    assert upstream.written() == []


def test_a_moved_tag_is_refused(tmp_path: Path):
    upstream = Upstream(tmp_path)
    sha256 = upstream.sha256()
    (upstream.repo / "src/main.ml").write_text("changed\n", encoding="utf-8")
    _git(upstream.repo, "commit", "-q", "-a", "-m", "y")
    _git(upstream.repo, "tag", "-f", "v1.2.3")
    done = upstream.run(sha256)
    assert done.returncode == 1 and "tag v1.2.3" in done.stderr
    assert upstream.written() == []


def test_the_source_of_another_version_is_refused(tmp_path: Path):
    upstream = Upstream(tmp_path)
    done = upstream.run(version="1.2.4")
    assert done.returncode == 1 and "1.2.3 but the source of 1.2.4" in done.stderr
    assert upstream.written() == []


def test_a_submodule_with_submodules_is_refused(tmp_path: Path):
    upstream = Upstream(tmp_path, nested=True)
    done = upstream.run()
    assert done.returncode == 1 and "submodules of its own" in done.stderr
    assert upstream.written() == []


def test_a_submodule_that_cannot_be_fetched_is_refused(tmp_path: Path):
    upstream = Upstream(tmp_path)
    shutil.rmtree(tmp_path / "hub/opengrep/semgrep-go")
    done = upstream.run()
    assert done.returncode != 0 and "has SHA-256" not in done.stderr
    assert upstream.written() == []


def test_a_write_that_fails_leaves_nothing(tmp_path: Path):
    upstream = Upstream(tmp_path)
    sha256 = upstream.sha256()
    done = upstream.run(sha256, PATH=upstream.gzip("echo half; exit 1"))
    assert done.returncode == 1
    assert upstream.written() == []


def test_a_stopped_run_leaves_nothing(tmp_path: Path):
    """dash, Debian's sh, does not run an EXIT trap when a signal kills it."""
    upstream = Upstream(tmp_path)
    sha256 = upstream.sha256()
    (tmp_path / "work").mkdir()
    command = upstream.command(sha256, PATH=upstream.gzip("echo half; exec sleep 30"),
                               TMPDIR=str(tmp_path / "work"))
    process = subprocess.Popen(**command, start_new_session=True)
    try:
        deadline = time.monotonic() + 30
        while not any(p.stat().st_size for p in upstream.written()):
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
    finally:
        os.killpg(process.pid, signal.SIGTERM)
        code = process.wait(timeout=30)
    assert code == 1
    assert upstream.written() == [] and list((tmp_path / "work").iterdir()) == []
