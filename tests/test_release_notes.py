"""The release notes stay publishable (UNVAR-197): the `pyproject.toml` version has a section in
CHANGELOG.md that release.yml's own awk program finds, the fragments in `changelog.d/` are not
also listed in a released section, and the version's section holds only list items, `###`
headings and blank lines."""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = ROOT / "CHANGELOG.md"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
FRAGMENTS = ROOT / "changelog.d"

pytestmark = [
    pytest.mark.skipif(not (CHANGELOG.exists() and RELEASE_YML.exists()),
                       reason="needs the repository checkout"),
    pytest.mark.skipif(shutil.which("awk") is None, reason="needs awk"),
]

# A fragment line ends with its ticket key in parentheses, sometimes followed by a full stop.
_TRAILING_KEY = re.compile(r"\(([A-Za-z][A-Za-z0-9]*-\d+)\)\.?\s*$")


def _version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def _awk_program() -> str:
    """The awk program of release.yml's notes step, lifted verbatim from the workflow."""
    text = RELEASE_YML.read_text(encoding="utf-8")
    step = text.split("name: release notes from CHANGELOG.md", 1)
    assert len(step) == 2, "release.yml has no 'release notes from CHANGELOG.md' step"
    match = re.search(r"awk -v v=\"\$v\" '(.*?)' CHANGELOG\.md", step[1], re.DOTALL)
    assert match, "the notes step's awk program was not found in release.yml"
    return match.group(1)


def _release_notes(changelog: Path, version: str) -> str:
    result = subprocess.run(["awk", "-v", f"v={version}", _awk_program(), str(changelog)],
                            capture_output=True, check=True, encoding="utf-8")
    return result.stdout


def _released_sections() -> str:
    """The text of every `## [<version>]` section (not `## Unreleased`)."""
    out: list[str] = []
    released = False
    for line in CHANGELOG.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            released = line.startswith("## [")
        if released:
            out.append(line)
    return "\n".join(out)


def test_the_lifted_awk_program_finds_an_em_dash_heading(tmp_path):
    sample = tmp_path / "CHANGELOG.md"
    sample.write_text("# Changelog\n\n## Unreleased\n\n## [9.8.7] — 2026-01-02\n\n### A\n\n"
                      "- one (X-1)\n\n## [9.8.6] — 2026-01-01\n\n- older (X-0)\n",
                      encoding="utf-8")
    notes = _release_notes(sample, "9.8.7")
    assert "- one (X-1)" in notes
    assert "older" not in notes
    assert not [line for line in notes.splitlines() if line.startswith("## ")]


def test_the_package_version_has_a_non_empty_changelog_section():
    version = _version()
    notes = _release_notes(CHANGELOG, version)
    assert notes.strip(), f"CHANGELOG.md has no section for {version} that release.yml finds"


def test_no_fragment_is_also_listed_in_a_released_section():
    released = _released_sections()
    paths = sorted(FRAGMENTS.glob("*.md")) if FRAGMENTS.is_dir() else []
    doubled = []
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            match = _TRAILING_KEY.search(line)
            if match and f"({match.group(1)})" in released:
                doubled.append(f"{path.name}: ({match.group(1)})")
    assert not doubled, f"fragments already folded into a released section: {doubled}"


def test_the_version_section_holds_only_list_items_headings_and_blank_lines():
    version = _version()
    notes = _release_notes(CHANGELOG, version)
    assert notes.strip(), f"CHANGELOG.md has no section for {version}"
    stray = [line for line in notes.splitlines()
             if line.strip() and not line.startswith(("- ", "### "))]
    assert not stray, f"lines in the {version} section that are not list items: {stray[:5]}"
