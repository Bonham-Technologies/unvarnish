"""scripts/site-kit.sh under Docker and Podman (UNVAR-255), run in a scratch copy with stand-in
`docker` and `podman` commands that record their arguments: nothing is built."""
from __future__ import annotations

import gzip
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "9.9.9"
STUB = """#!/bin/bash
{ printf '%s' "${0##*/}"; printf '|%s' "$@"; printf '\\n--\\n'; } >> "$CALLS"
if [ "$1" = save ]; then echo "archive from ${0##*/}"; fi
"""
# Stands in for docker/opengrep-source.sh, which downloads (tests/test_opengrep_source.py).
SOURCE = """printf 'source|%s\\n--\\n' "$1" >> "$CALLS"
echo source > "$1"
"""
OPENGREP = "7.8.9"


def _site_kit(tmp_path: Path, *installed: str, source: str = SOURCE, **env: str
              ) -> tuple[subprocess.CompletedProcess, list[list[str]], Path]:
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    for rel in ("scripts/site-kit.sh", "docs/site-kit.md", "docs/faq.md", "docs/operations.md",
                "README.md", "NOTICE", "examples/engagement-onprem.yaml"):
        (repo / rel).parent.mkdir(exist_ok=True)
        shutil.copy(ROOT / rel, repo / rel)
    (repo / "docker").mkdir()
    (repo / "docker/opengrep.txt").write_text(
        f"# pins\nversion {OPENGREP}\nsource {OPENGREP} c0 d0\n", encoding="utf-8")
    (repo / "docker/opengrep-source.sh").write_text(source, encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # Only what the script uses, so a real docker or podman on this machine is out of reach.
    for name in ("bash", "dirname", "sed", "mkdir", "gzip", "cp", "find", "sort", "xargs",
                 "sha256sum", "ls", "sh"):
        (bindir / name).symlink_to(shutil.which(name))
    (bindir / "git").write_text("#!/bin/bash\necho abc1234\n", encoding="utf-8")
    (bindir / "git").chmod(0o755)
    for name in installed:
        (bindir / name).write_text(STUB, encoding="utf-8")
        (bindir / name).chmod(0o755)
    calls = tmp_path / "calls"
    base = {k: v for k, v in os.environ.items() if k != "CONTAINER"}
    result = subprocess.run(["/bin/bash", str(repo / "scripts/site-kit.sh"), VERSION],
                            env={**base, "PATH": str(bindir), "CALLS": str(calls), **env},
                            capture_output=True, text=True, timeout=60)
    text = calls.read_text(encoding="utf-8") if calls.exists() else ""
    return result, [c.split("|") for c in text.split("\n--\n") if c], repo / "dist"


def _build(command: str, image: str) -> list[str]:
    return [command, "build", "--build-arg",
            "OSV_ECOSYSTEMS=PyPI npm Go Maven crates.io NuGet RubyGems Packagist",
            "--build-arg", "EOL_DATA=fetch", "--build-arg", "EXPLOIT_DATA=fetch",
            "--label", f"org.opencontainers.image.version={VERSION}",
            "--label", "org.opencontainers.image.revision=abc1234", "-t", image, "."]


def _source() -> list[str]:
    return ["source", f"dist/site-kit-{VERSION}/opengrep-{OPENGREP}-source.tar.gz"]


@pytest.mark.parametrize("env", [{}, {"CONTAINER": ""}, {"CONTAINER": "docker"}])
def test_the_kit_is_built_with_docker_by_default(tmp_path: Path, env):
    result, calls, dist = _site_kit(tmp_path, "docker", "podman", **env)
    assert result.returncode == 0, result.stderr
    image = f"unvarnish:{VERSION}"
    source, build, check, save = calls
    assert source == _source()
    assert build == _build("docker", image)
    assert check[:8] == ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                         image]
    assert save == ["docker", "save", image]
    archive = dist / f"site-kit-{VERSION}" / f"unvarnish-{VERSION}.tar.gz"
    assert gzip.decompress(archive.read_bytes()) == b"archive from docker\n"


def test_the_kit_is_built_checked_and_saved_with_podman(tmp_path: Path):
    result, calls, dist = _site_kit(tmp_path, "docker", "podman", CONTAINER="podman")
    assert result.returncode == 0, result.stderr
    # Podman would save `unvarnish:<v>` as `localhost/unvarnish:<v>`, a name `docker run
    # unvarnish:<v>` does not find once the kit is loaded in Docker.
    image = f"docker.io/library/unvarnish:{VERSION}"
    source, build, check, save = calls
    assert source == _source()
    assert build == _build("podman", image)
    assert check[:8] == ["podman", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                         image]
    assert "unvarnish doctor" in check[-1]
    assert save == ["podman", "save", "--format", "docker-archive", image]
    archive = dist / f"site-kit-{VERSION}" / f"unvarnish-{VERSION}.tar.gz"
    assert gzip.decompress(archive.read_bytes()) == b"archive from podman\n"


@pytest.mark.parametrize("value", ["Podman", "nerdctl", "docker --debug", "/usr/bin/podman"])
def test_another_container_command_is_refused(tmp_path: Path, value: str):
    result, calls, dist = _site_kit(tmp_path, "docker", "podman", CONTAINER=value)
    assert result.returncode == 2
    assert f"CONTAINER must be docker or podman, not '{value}'" in result.stderr
    assert not calls and not dist.exists()


@pytest.mark.parametrize(("command", "other"), [("docker", "podman"), ("podman", "docker")])
def test_a_missing_container_command_is_a_clear_error(tmp_path: Path, command: str, other: str):
    result, calls, dist = _site_kit(tmp_path, other, CONTAINER=command)
    assert result.returncode == 1
    assert f"error: {command} is not on PATH" in result.stderr
    assert f"CONTAINER={other}" in result.stderr
    assert not calls and not dist.exists()


def test_the_kit_holds_the_pinned_opengreps_source_and_its_checksum(tmp_path: Path):
    """LGPL-2.1: the binary in the image goes out with its source (UNVAR-274)."""
    kit = tmp_path / "repo" / "dist" / f"site-kit-{VERSION}"
    kit.mkdir(parents=True)
    # An earlier build with another Opengrep: its source must not stay in the kit.
    (kit / "opengrep-1.0.0-source.tar.gz").write_text("old", encoding="utf-8")
    result, _, _ = _site_kit(tmp_path, "docker")
    assert result.returncode == 0, result.stderr
    name = f"opengrep-{OPENGREP}-source.tar.gz"
    assert [p.name for p in kit.glob("opengrep-*")] == [name]
    assert (kit / "NOTICE").read_bytes() == (ROOT / "NOTICE").read_bytes()
    sums = dict(reversed(ln.split(maxsplit=1)) for ln in
                (kit / "SHA256SUMS").read_text(encoding="utf-8").splitlines())
    assert sums[f"./{name}"] == hashlib.sha256((kit / name).read_bytes()).hexdigest()
    assert "./NOTICE" in sums and "./opengrep-1.0.0-source.tar.gz" not in sums


def test_a_source_that_does_not_match_its_pin_stops_the_kit(tmp_path: Path):
    result, calls, dist = _site_kit(tmp_path, "docker", source="echo mismatch >&2; exit 1\n")
    assert result.returncode == 1 and "mismatch" in result.stderr
    assert not calls and not (dist / f"site-kit-{VERSION}" / "SHA256SUMS").exists()
