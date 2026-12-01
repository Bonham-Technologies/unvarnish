"""The contributor docs keep up with the code (UNVAR-120): every built-in scanner has a row in
the README's scanner table, and the docs describe the changelog fragment rule."""

from pathlib import Path

import pytest

from unvarnish.scanners import builtin_scanners

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(not (ROOT / "README.md").exists(),
                                reason="needs the repository checkout")


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_every_builtin_scanner_has_a_readme_row():
    readme = _read("README.md")
    missing = [s.name for s in builtin_scanners() if f"| `{s.name}` |" not in readme]
    assert not missing, f"README.md scanner table lacks: {missing}"


def test_claude_md_points_to_the_scanner_table_instead_of_a_stale_list():
    claude = _read("CLAUDE.md")
    assert "unvarnish scanners list" in claude
    assert "README.md" in claude


@pytest.mark.parametrize("name", ["CLAUDE.md", "CONTRIBUTING.md"])
def test_docs_describe_the_changelog_fragment_rule(name):
    text = _read(name)
    assert "changelog.d/<KEY>.md" in text
    assert "user-visible changes in `CHANGELOG.md`" not in text
    assert "the record: `CHANGELOG.md`" not in text
