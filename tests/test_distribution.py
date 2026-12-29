import hashlib
import os
import re
import subprocess
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.cli import app
from unvarnish.config import SUPPORTED_SCHEMA_VERSION, UnsupportedSchemaVersion, load_config
from unvarnish.engagement import Engagement

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]


def test_newer_schema_version_is_refused(tmp_path: Path):
    eng = Engagement.create(tmp_path / "e")
    text = eng.config_file.read_text().replace("schema_version: 1",
                                               f"schema_version: {SUPPORTED_SCHEMA_VERSION + 1}")
    eng.config_file.write_text(text)
    with pytest.raises(UnsupportedSchemaVersion, match="newer"):
        load_config(eng.config_file)
    out = runner.invoke(app, ["status", "-e", str(eng.root)])
    assert out.exit_code == 2 and "newer Unvarnish" in out.output


def test_dockerfile_bundles_the_export_toolchain():
    text = (ROOT / "Dockerfile").read_text()
    for pkg in ("pandoc", "graphviz", "weasyprint", "git"):
        assert pkg in text, pkg
    assert "python:3.13" in text and 'ENTRYPOINT ["unvarnish"]' in text
    assert "/engagement" in text
    ignore = (ROOT / ".dockerignore").read_text()
    assert ".venv" in ignore and ".git" in ignore


@pytest.mark.skipif(not (ROOT / "Dockerfile").exists(), reason="needs the repository checkout")
def test_dockerfile_installs_a_weasyprint_that_tags_pdfs():
    from unvarnish.export.tools import MIN_WEASYPRINT_TAGGED

    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    apt = re.search(r"apt-get install[^&]*", text).group(0)
    # Debian's weasyprint (62.3) hides every link in a PDF/UA file, so it comes from PyPI.
    assert not re.search(r"(?<![\w-])weasyprint(?![\w-])", apt), apt
    for lib in ("libpango-1.0-0", "libpangoft2-1.0-0", "libharfbuzz-subset0"):
        assert lib in apt, lib
    assert "COPY docker/weasyprint.txt /tmp/weasyprint.txt" in text
    assert "--require-hashes -r /tmp/weasyprint.txt" in text
    assert "/usr/local/bin/weasyprint" in text
    pins = (ROOT / "docker" / "weasyprint.txt").read_text(encoding="utf-8")
    m = re.search(r"^weasyprint==(\d+(?:\.\d+)*) \\$", pins, re.M)
    assert m, "weasyprint is not pinned in docker/weasyprint.txt"
    assert tuple(int(x) for x in m.group(1).split(".")) >= MIN_WEASYPRINT_TAGGED
    assert f"weasyprint=={m.group(1)}" in (ROOT / "docker" / "weasyprint.in").read_text(
        encoding="utf-8")
    for block in re.split(r"\n(?=\S)", pins):
        if not block.startswith("#"):
            assert "--hash=sha256:" in block, block.splitlines()[0]


def test_pyproject_metadata():
    text = (ROOT / "pyproject.toml").read_text()
    assert "[project.urls]" in text and "Bonham-Technologies/unvarnish" in text
    assert "Programming Language :: Python :: 3.13" in text
    assert re.search(r'^unv = "unvarnish.cli:app"$', text, re.M)


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs the repository")
def test_wheel_contains_export_assets(tmp_path: Path):
    subprocess.run(["uv", "build", "--wheel", "--out-dir", str(tmp_path)], cwd=ROOT, check=True,
                   capture_output=True, timeout=300)
    wheel = next(tmp_path.glob("unvarnish-*.whl"))
    names = zipfile.ZipFile(wheel).namelist()
    assert any(n.endswith("export/assets/report.css") for n in names)
    assert any(n.endswith("export/assets/reference.docx") for n in names)
    assert any(n.endswith("render/templates/findings.md.j2") for n in names)
    assert any(n.endswith("model/prompts/extract_system.md") for n in names)
    # The model selftest's fixture ships in the wheel: nothing is downloaded (UNVAR-103).
    assert any(n.endswith("model/selftest_fixture/refunds.py.txt") for n in names)
    # The bundled Opengrep rules ship in the wheel (UNVAR-254).
    rules = {p.name for p in (ROOT / "src/unvarnish/scanners/sast_rules").glob("*.yaml")}
    assert len(rules) == 6
    assert {f"unvarnish/scanners/sast_rules/{name}" for name in rules} <= set(names)


@pytest.mark.skipif(not (ROOT / "Dockerfile").exists(), reason="needs the repository checkout")
def test_dockerfile_bundles_the_scanners():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "zricethezav/gitleaks:v" in text and "ghcr.io/google/osv-scanner:v" in text
    assert "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/osv" in text
    assert "ARG OSV_ECOSYSTEMS" in text


PINS = ROOT / "docker" / "opengrep.txt"
needs_repo = pytest.mark.skipif(not PINS.exists(), reason="needs the repository checkout")


def _opengrep_pins() -> dict[str, list[str]]:
    """docker/opengrep.txt by its first word: `version`, one per architecture, and `source`."""
    lines = [ln.split() for ln in PINS.read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.startswith("#")]
    return {first: rest for first, *rest in lines}


@needs_repo
def test_opengrep_is_pinned_by_version_and_hash_for_both_architectures():
    pins = _opengrep_pins()
    assert set(pins) == {"version", "amd64", "arm64", "source"}
    assert re.fullmatch(r"\d+\.\d+\.\d+", pins["version"][0])
    for arch, asset in (("amd64", "opengrep_linux_x86"), ("arm64", "opengrep_linux_aarch64")):
        name, digest = pins[arch]
        assert name == asset and re.fullmatch(r"[0-9a-f]{64}", digest)


@needs_repo
def test_the_pinned_source_is_of_the_pinned_opengrep():
    """The kit's source archive must be the source of the binary beside it (UNVAR-274)."""
    pins = _opengrep_pins()
    version, commit, digest = pins["source"]
    assert version == pins["version"][0], "docker/opengrep.txt: source and binary differ"
    assert re.fullmatch(r"[0-9a-f]{40}", commit) and re.fullmatch(r"[0-9a-f]{64}", digest)


@needs_repo
def test_the_notice_and_the_runbook_name_the_source_archive():
    archive = f"opengrep-{_opengrep_pins()['version'][0]}-source.tar.gz"
    notice = " ".join((ROOT / "NOTICE").read_text(encoding="utf-8").split())
    assert archive in notice and "tests/semgrep-rules" in notice
    runbook = " ".join((ROOT / "docs" / "site-kit.md").read_text(encoding="utf-8").split())
    assert "`opengrep-<version>-source.tar.gz`" in runbook and "tests/semgrep-rules" in runbook
    for rel in ("docs/site-kit.md", "README.md", "docs/operations.md"):
        text = " ".join((ROOT / rel).read_text(encoding="utf-8").split())
        assert "not the image alone" in text, rel


@needs_repo
def test_the_image_ci_and_the_site_kit_install_the_pinned_opengrep():
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "install-opengrep.sh /usr/local/bin/opengrep" in docker
    assert "/usr/local/share/licenses/opengrep/LICENSE" in docker
    assert 'sh docker/install-opengrep.sh "$RUNNER_TEMP/opengrep/opengrep"' in ci
    assert "UNVARNISH_REQUIRE_OPENGREP=1" in ci
    for text in (docker, ci):  # one place holds the version and hashes
        assert _opengrep_pins()["version"][0] not in re.sub(r"(?m)^.*(?:uses|FROM).*$", "", text)
    assert "^src/unvarnish/scanners/sast_rules/" in ci  # a rule change rebuilds the image
    assert '"bundled sast rules"' in ci and "docker/opengrep.txt" in ci
    assert "opengrep --version" in (ROOT / "scripts/site-kit.sh").read_text(encoding="utf-8")


@needs_repo
def test_the_licence_notice_names_the_pinned_opengrep():
    version = _opengrep_pins()["version"][0]
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert notice.startswith("Unvarnish\n")
    assert "LGPL-2.1" in notice and "unmodified" in notice
    assert f"https://github.com/opengrep/opengrep/tree/v{version}" in notice
    licence = (ROOT / "docker" / "opengrep-LICENSE").read_text(encoding="utf-8")
    assert "GNU LESSER GENERAL PUBLIC LICENSE" in licence and "Version 2.1" in licence


def _install_opengrep(tmp_path: Path, content: str, arch: str = "amd64",
                      digest: str | None = None) -> tuple[subprocess.CompletedProcess, Path]:
    """docker/install-opengrep.sh with a stand-in download that writes `content`."""
    folder, tools = tmp_path / "docker", tmp_path / "tools"
    folder.mkdir()
    tools.mkdir()
    script = (ROOT / "docker" / "install-opengrep.sh").read_text(encoding="utf-8")
    (folder / "install-opengrep.sh").write_text(script, encoding="utf-8")
    pins = PINS.read_text(encoding="utf-8")
    if digest is not None:
        pins = pins.replace(_opengrep_pins()["amd64"][1], digest)
    (folder / "opengrep.txt").write_text(pins, encoding="utf-8")
    (tmp_path / "content").write_text(content, encoding="utf-8")
    for name, body in (("dpkg", f"echo {arch}"),
                       ("python3", f'echo "$3" > {tmp_path}/url; cp {tmp_path}/content "$4"')):
        (tools / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (tools / name).chmod(0o755)
    dest = tmp_path / "bin" / "opengrep"
    done = subprocess.run(["sh", str(folder / "install-opengrep.sh"), str(dest)],
                          env={"PATH": f"{tools}:/usr/bin:/bin"}, capture_output=True, text=True)
    return done, dest


@needs_repo
def test_the_installer_refuses_an_opengrep_that_does_not_match_its_pin(tmp_path: Path):
    done, dest = _install_opengrep(tmp_path, "#!/bin/sh\necho tampered\n")
    assert done.returncode != 0 and "tampered" not in done.stdout
    assert list(dest.parent.iterdir()) == []


@needs_repo
def test_the_installer_installs_a_file_that_matches_its_pin(tmp_path: Path):
    content = "#!/bin/sh\necho 9.9.9\n"
    digest = hashlib.sha256(content.encode()).hexdigest()
    done, dest = _install_opengrep(tmp_path, content, digest=digest)
    assert done.returncode == 0 and done.stdout.endswith("9.9.9\n"), done.stderr
    assert os.access(dest, os.X_OK) and [p.name for p in dest.parent.iterdir()] == ["opengrep"]
    version = _opengrep_pins()["version"][0]
    assert (tmp_path / "url").read_text(encoding="utf-8").strip() == (
        f"https://github.com/opengrep/opengrep/releases/download/v{version}/opengrep_linux_x86")


@needs_repo
def test_the_installer_refuses_an_architecture_without_a_pin(tmp_path: Path):
    done, dest = _install_opengrep(tmp_path, "", arch="riscv64")
    assert done.returncode != 0 and "riscv64" in done.stderr and not dest.exists()


def _dockerfile_images() -> tuple[list[str], list[str], set[str]]:
    """The Dockerfile's FROM images, its COPY --from sources, and its stage names."""
    froms: list[str] = []
    copies: list[str] = []
    stages: set[str] = set()
    for raw in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        m = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.IGNORECASE)
        if m:
            if m.group(1) not in stages and m.group(1).lower() != "scratch":
                froms.append(m.group(1))
            if m.group(2):
                stages.add(m.group(2))
            continue
        m = re.match(r"COPY\s+(?:--\S+\s+)*?--from=(\S+)", line, re.IGNORECASE)
        if m:
            copies.append(m.group(1))
    return froms, copies, stages


@pytest.mark.skipif(not (ROOT / "Dockerfile").exists(), reason="needs the repository checkout")
def test_dockerfile_images_are_digest_pinned():
    """Every FROM and COPY --from names an upstream image as tag@sha256:<digest> (UNVAR-19)."""
    froms, copies, stages = _dockerfile_images()
    refs = froms + [c for c in copies if c not in stages]
    assert len(refs) >= 4, refs
    unpinned = [r for r in refs if not re.search(r"@sha256:[0-9a-f]{64}$", r)]
    assert not unpinned, f"images not pinned by digest: {unpinned}"


@pytest.mark.skipif(not (ROOT / "Dockerfile").exists(), reason="needs the repository checkout")
def test_dockerfile_images_name_their_registry():
    """Podman resolves no short name such as `python:3.13` unless its registries.conf lists a
    registry to search, so every external image starts with a registry host (UNVAR-255)."""
    froms, _, _ = _dockerfile_images()
    short = [r for r in froms if "/" not in r or "." not in r.split("/", 1)[0]]
    assert froms and not short, f"images without a registry host: {short}"
    # Dependabot names the image without docker.io, so its `python` ignore rule still matches;
    # docker.io/library/python would be another dependency name.
    assert any(r.startswith("docker.io/python:") for r in froms), froms


@pytest.mark.skipif(not (ROOT / "Dockerfile").exists(), reason="needs the repository checkout")
def test_dockerfile_copies_only_from_named_stages():
    """Dependabot's docker updater reads only FROM lines, so a `COPY --from=<image>` pin would
    never be bumped. Each tool image is a named stage and COPY --from names the stage."""
    _, copies, stages = _dockerfile_images()
    assert copies, "expected COPY --from lines for the scanners and uv"
    assert not [c for c in copies if c not in stages], copies


def test_coverage_floor_is_enforced_by_plain_pytest():
    import tomllib

    cfg = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text("utf-8"))
    assert "--cov" in cfg["tool"]["pytest"]["ini_options"]["addopts"].split()
    assert cfg["tool"]["coverage"]["run"] == {"source": ["unvarnish"], "branch": True}
    floor = cfg["tool"]["coverage"]["report"]["fail_under"]
    # The floor only rises: lowering fail_under below the UNVAR-87 level fails here too.
    assert isinstance(floor, int) and 95 <= floor <= 100
    assert any(d.startswith("pytest-cov") for d in cfg["dependency-groups"]["dev"])


@pytest.mark.skipif(not (ROOT / ".github").exists(), reason="needs the repository checkout")
def test_ci_and_verify_install_from_the_lockfile():
    # UNVAR-20: without --locked, a pyproject.toml edit that skips uv.lock re-resolves silently
    # in CI, which then tests dependencies no release (Dockerfile --frozen, site kit) installs.
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "run: uv sync --locked --all-groups" in ci
    assert not re.search(r"uv sync(?![^\n]*--locked)", ci)
    verify = "uv sync --locked --all-groups && uv run ruff check . && uv run pytest -q && uv build"
    assert verify in (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert verify in (ROOT / "docs/operations.md").read_text(encoding="utf-8")



@pytest.mark.skipif(not (ROOT / ".github").exists(), reason="needs the repository checkout")
def test_ci_builds_the_image_and_runs_it_on_a_fixture():
    # UNVAR-80: CI checked the Dockerfile as text only, so a Dependabot bump of one of its
    # digest-pinned images could merge with an image that no longer builds or runs.
    import yaml

    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    jobs = ci["jobs"]
    assert "docker" in jobs, "ci.yml has no docker job"
    script = "\n".join(step.get("run", "") for step in jobs["docker"]["steps"])
    assert re.search(r"docker build\b.*-t unvarnish:ci", script)
    for command in ("--version", "init /engagement", "add smoke --files", " run\n",
                    "export --format html"):
        assert command in script, command
    assert "--network none" in script
    assert "--entrypoint gitleaks" in script and "--entrypoint osv-scanner" in script
    assert (ROOT / "tests/data/docker-smoke/app.py").is_file()
    # The flaw the bundled rules must find is kept as .txt and renamed in the copy (UNVAR-254).
    assert (ROOT / "tests/data/docker-smoke/owner.py.txt").is_file()
    assert 'mv "$E/fixture/owner.py.txt" "$E/fixture/owner.py"' in script
    # It builds on every push to main, and on a pull request that touches the image's inputs.
    triggers = ci.get("on", ci.get(True))  # PyYAML reads a bare `on` key as true
    assert triggers["push"]["branches"] == ["main"] and "pull_request" in triggers
    for path in ("Dockerfile", "docker/", "pyproject\\.toml", "uv\\.lock"):
        assert path in script, path
    # Only the steps skip when nothing relevant changed: a skipped job would pass the gate.
    assert "if" not in jobs["docker"]
    gated = [step for step in jobs["docker"]["steps"] if "docker build" in step.get("run", "")
             or "docker run" in step.get("run", "")]
    assert gated and all(step["if"] == "steps.image.outputs.build == 'true'" for step in gated)
    # The single required check waits for every other job, the image build included.
    needs = jobs["ci-status"]["needs"]
    assert set(needs) == set(jobs) - {"ci-status"}, needs

# ---------------------------------------------------------------- end-of-life bundle (UNVAR-44)


def _eol_run_step() -> str:
    """The Dockerfile's RUN step that builds the end-of-life bundle, continuations joined."""
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ")
    steps = [line for line in text.splitlines() if line.startswith("RUN ") and "EOL_DATA" in line]
    assert len(steps) == 1, steps
    return steps[0].removeprefix("RUN ")


def test_dockerfile_bundles_end_of_life_data():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG EOL_DATA=fetch" in text
    assert "ENV UNVARNISH_EOL_DIR=/opt/eol" in text
    step = _eol_run_step()
    assert 'unvarnish eol refresh --dir "$UNVARNISH_EOL_DIR"' in step
    # The refresh needs Unvarnish installed, so it runs after the project is synced.
    assert text.index("uv sync --frozen --no-dev --no-editable") < text.index("eol refresh")


def _run_eol_step(tmp_path: Path, eol_data: str, stub: str) -> tuple[subprocess.CompletedProcess,
                                                                      Path]:
    """Run the Dockerfile's step under sh with a stand-in `unvarnish` on PATH."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "unvarnish"
    fake.write_text(f"#!/bin/sh\n{stub}\n", encoding="utf-8")
    fake.chmod(0o755)
    data = tmp_path / "opt" / "eol"
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "EOL_DATA": eol_data,
           "UNVARNISH_EOL_DIR": str(data), "BUNDLE": str(ROOT / "tests/data/eol/endoflife.json")}
    result = subprocess.run(["sh", "-c", _eol_run_step()], env=env, capture_output=True,
                            text=True, timeout=30)
    return result, data


@pytest.mark.parametrize("eol_data", ["fetch", "skip", "Fetch", ""])
def test_dockerfile_eol_step_fetches_skips_or_fails(tmp_path: Path, eol_data: str):
    ok = 'mkdir -p "$4" && cp "$BUNDLE" "$4/endoflife.json"'  # eol refresh --dir <dir>
    result, data = _run_eol_step(tmp_path, eol_data, ok)
    if eol_data == "fetch":
        assert result.returncode == 0, result.stderr
        assert (data / "endoflife.json").read_bytes() == (
            ROOT / "tests/data/eol/endoflife.json").read_bytes()
    elif eol_data == "skip":
        assert result.returncode == 0, result.stderr
        assert data.is_dir() and not (data / "endoflife.json").exists()
    else:  # a typo never ships an image silently without the bundle
        assert result.returncode != 0
        assert "EOL_DATA must be fetch or skip" in result.stderr


def test_dockerfile_eol_step_fails_the_build_when_the_fetch_fails(tmp_path: Path):
    # `unvarnish eol refresh` exits 1 and writes nothing when any product fails (UNVAR-43).
    result, data = _run_eol_step(tmp_path, "fetch", "echo 'error: download failed' >&2; exit 1")
    assert result.returncode != 0
    assert not (data / "endoflife.json").exists()


def test_site_kit_bundles_and_checks_end_of_life_data():
    script = (ROOT / "scripts" / "site-kit.sh").read_text(encoding="utf-8")
    assert "--build-arg EOL_DATA=fetch" in script
    # The image check reads the bundle as the scanner does, offline, and prints its date.
    assert "bundle_date()" in script and "end-of-life data dated" in script
    runbook = (ROOT / "docs" / "site-kit.md").read_text(encoding="utf-8")
    assert "end-of-life" in runbook and "eol refresh" in runbook and "/opt/eol" in runbook


@pytest.mark.parametrize("doc", ["docs/site-kit.md", "docs/operations.md"])
def test_eol_refresh_instructions_create_the_mounted_folder_first(doc: str):
    # A missing bind-mount source is created by the Docker daemon as root, and the refresh,
    # run as the caller's --user, then cannot write its bundle there.
    text = (ROOT / doc).read_text(encoding="utf-8")
    assert '-v "$PWD/eol:/eol"' in text
    assert text.index("mkdir -p eol") < text.index('-v "$PWD/eol:/eol"')


# ---------------------------------------------------------------- exploit data bundle (UNVAR-101)


def _exploit_run_step() -> str:
    """The Dockerfile's RUN step that builds the exploit data bundle, continuations joined."""
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ")
    steps = [line for line in text.splitlines()
             if line.startswith("RUN ") and "EXPLOIT_DATA" in line]
    assert len(steps) == 1, steps
    return steps[0].removeprefix("RUN ")


def test_dockerfile_bundles_exploit_data_beside_the_end_of_life_data():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG EXPLOIT_DATA=fetch" in text
    step = _exploit_run_step()
    # Into the end-of-life folder, where a run looks when UNVARNISH_VULNDATA_DIR is unset.
    assert 'unvarnish vulndata refresh --dir "$UNVARNISH_EOL_DIR"' in step
    assert "ENV UNVARNISH_VULNDATA_DIR" not in text
    assert text.index("ENV UNVARNISH_EOL_DIR=/opt/eol") < text.index("vulndata refresh")


def _run_exploit_step(tmp_path: Path, exploit_data: str, stub: str
                      ) -> tuple[subprocess.CompletedProcess, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "unvarnish"
    fake.write_text(f"#!/bin/sh\n{stub}\n", encoding="utf-8")
    fake.chmod(0o755)
    data = tmp_path / "opt" / "eol"
    data.mkdir(parents=True)
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "EXPLOIT_DATA": exploit_data,
           "UNVARNISH_EOL_DIR": str(data)}
    result = subprocess.run(["sh", "-c", _exploit_run_step()], env=env, capture_output=True,
                            text=True, timeout=30)
    return result, data


@pytest.mark.parametrize("exploit_data", ["fetch", "skip", "Fetch", ""])
def test_dockerfile_exploit_step_fetches_skips_or_fails(tmp_path: Path, exploit_data: str):
    ok = 'mkdir -p "$4" && echo bundle > "$4/vulndata.gz"'  # vulndata refresh --dir <dir>
    result, data = _run_exploit_step(tmp_path, exploit_data, ok)
    if exploit_data == "fetch":
        assert result.returncode == 0, result.stderr
        assert (data / "vulndata.gz").is_file()
    elif exploit_data == "skip":
        assert result.returncode == 0, result.stderr
        assert not (data / "vulndata.gz").exists()
    else:  # a typo never ships an image silently without the bundle
        assert result.returncode != 0
        assert "EXPLOIT_DATA must be fetch or skip" in result.stderr


def test_dockerfile_exploit_step_fails_the_build_when_the_fetch_fails(tmp_path: Path):
    result, data = _run_exploit_step(tmp_path, "fetch", "echo 'error: KEV: 503' >&2; exit 1")
    assert result.returncode != 0
    assert not (data / "vulndata.gz").exists()


def test_ci_checks_the_bundles_and_builds_without_them():
    import yaml

    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = ci["jobs"]["docker"]["steps"]
    script = "\n".join(step.get("run", "") for step in steps)
    # The built image holds both bundles, and the job prints their dates.
    assert "unvarnish.analysis.vulndata import bundle_date" in script
    assert "exploit data dated" in script and "end-of-life data dated" in script
    assert "no exploit data bundle" in script  # the run's notes have no "not checked"
    # The skip build args still build, and that image has neither bundle.
    assert re.search(r"docker build\b.*--build-arg EOL_DATA=skip.*--build-arg "
                     r"EXPLOIT_DATA=skip", script)
    assert "unvarnish doctor --json" in script or " doctor --json" in script


def test_ci_runs_the_image_under_rootless_podman():
    # UNVAR-255: the saved image, loaded and run as a site with Podman instead of Docker would.
    import yaml

    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = [s for s in ci["jobs"]["docker"]["steps"] if "podman" in s.get("run", "")]
    assert len(steps) == 1, "the docker job has no single Podman step"
    step, script = steps[0], steps[0]["run"]
    assert step["if"] == "steps.image.outputs.build == 'true'"
    assert "continue-on-error" not in step and "sudo" not in script
    assert ".Host.Security.Rootless" in script
    assert "docker save unvarnish:ci" in script and "podman load" in script
    for option in ("--network none", "--userns=keep-id", '--user "$(id -u):$(id -g)"',
                   ":/engagement:Z"):
        assert option in script, option
    for command in ("p doctor", "p init /engagement", "p add smoke --files", "p run\n",
                    "p export --format html"):
        assert command in script, command
    assert '! -uid "$(id -u)"' in script  # every written file belongs to the caller
    assert script.count("doctor --json") == 2 and "diff " in script
    assert "jq -eS" in script  # an empty report from both runtimes is no match
    assert ci["permissions"] == {"contents": "read"}
    assert "permissions" not in ci["jobs"]["docker"]


def test_site_kit_bundles_exploit_data_and_prints_every_date():
    script = (ROOT / "scripts" / "site-kit.sh").read_text(encoding="utf-8")
    assert "--build-arg EXPLOIT_DATA=fetch" in script
    for line in ("advisory database dated", "end-of-life data dated", "exploit data dated"):
        assert line in script, line
    assert "unvarnish.analysis.vulndata import bundle_date" in script
    runbook = (ROOT / "docs" / "site-kit.md").read_text(encoding="utf-8")
    assert "vulndata refresh" in runbook and "unvarnish doctor" in runbook


def test_operations_has_a_before_you_travel_checklist():
    text = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    assert "## Before you travel" in text
    section = text.split("## Before you travel", 1)[1].split("\n## ", 1)[0]
    assert "unvarnish doctor" in section


# ---------------------------------------------------------------- docs in each release (UNVAR-165)


def _docs_sources() -> list[str]:
    """The Markdown files scripts/build_site_docs.py publishes on unvarnish.tech/docs/."""
    import importlib.util
    import sys

    path = ROOT / "scripts" / "build_site_docs.py"
    spec = importlib.util.spec_from_file_location("build_site_docs", path)
    assert spec and spec.loader, f"{path} is missing"
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_site_docs"] = module
    spec.loader.exec_module(module)
    return module.source_files()


def test_site_kit_copies_every_published_docs_source():
    # Air-gapped users cannot reach the site, so the kit carries the same Markdown it is built
    # from: README.md at the kit root and the rest under docs/, so README's links still work.
    script = (ROOT / "scripts" / "site-kit.sh").read_text(encoding="utf-8")
    copies = re.findall(r'^cp ((?:\S+ )+)"\$OUT/([^"]*)"$', script, re.M)
    copied: dict[str, str] = {}
    for sources, dest in copies:
        for src in sources.split():
            copied[src] = dest + Path(src).name if dest.endswith("/") or not dest else dest
    for source in _docs_sources():
        assert source in copied, f"site-kit.sh does not copy {source}"
        expected = "RUNBOOK.md" if source == "docs/site-kit.md" else source
        assert copied[source] == expected, (source, copied[source])
    runbook = (ROOT / "docs" / "site-kit.md").read_text(encoding="utf-8")
    table = runbook.split("\n## ", 1)[0]
    for name in ("`README.md`", "`docs/faq.md`", "`docs/operations.md`"):
        assert name in table, f"the runbook's file table does not list {name}"


def _checksum_function() -> str:
    script = (ROOT / "scripts" / "site-kit.sh").read_text(encoding="utf-8")
    m = re.search(r"^checksums\(\) \{\n.*?^\}\n", script, re.M | re.S)
    assert m, "site-kit.sh has no checksums() function"
    assert "(cd \"$OUT\" && checksums > SHA256SUMS)" in script
    return m.group(0)


@pytest.mark.parametrize("tool", ["sha256sum", "shasum"])
def test_site_kit_checksums_cover_files_in_subfolders(tmp_path: Path, tool: str):
    import shutil

    if not shutil.which(tool) or not shutil.which("sha256sum"):
        pytest.skip(f"{tool} is not installed")
    kit = tmp_path / "kit"
    (kit / "docs").mkdir(parents=True)
    for name, text in {"RUNBOOK.md": "runbook", "README.md": "readme",
                       "docs/faq.md": "faq", "docs/operations.md": "ops"}.items():
        (kit / name).write_text(text, encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # Hide sha256sum to exercise the macOS branch, which has only shasum.
    for name in ("find", "sort", "xargs", tool):
        (bindir / name).symlink_to(shutil.which(name))
    script = f"set -euo pipefail\n{_checksum_function()}\ncd {kit} && checksums > SHA256SUMS\n"
    result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": str(bindir)},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    sums = (kit / "SHA256SUMS").read_text(encoding="utf-8")
    listed = sorted(line.split()[-1].removeprefix("./") for line in sums.splitlines())
    assert listed == ["README.md", "RUNBOOK.md", "docs/faq.md", "docs/operations.md"]
    check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=kit, capture_output=True,
                           text=True, timeout=30)
    assert check.returncode == 0, check.stdout + check.stderr


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs the repository")
def test_sdist_holds_the_published_docs_sources(tmp_path: Path):
    import tarfile

    subprocess.run(["uv", "build", "--sdist", "--out-dir", str(tmp_path)], cwd=ROOT, check=True,
                   capture_output=True, timeout=300)
    sdist = next(tmp_path.glob("unvarnish-*.tar.gz"))
    with tarfile.open(sdist) as tar:
        names = {n.split("/", 1)[1] for n in tar.getnames() if "/" in n}
    for source in _docs_sources():
        assert source in names, f"the sdist lacks {source}"
    # The code-review bake-off ships whole, so a release can rerun it (UNVAR-206).
    bench = ROOT / "bench" / "code-review"
    for path in bench.rglob("*"):
        parts = path.relative_to(bench).parts
        if path.is_file() and parts[0] != "results" and "__pycache__" not in parts:
            rel = path.relative_to(ROOT).as_posix()
            assert rel in names, f"the sdist lacks {rel}"
