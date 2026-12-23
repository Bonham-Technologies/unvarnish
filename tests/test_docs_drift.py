"""The contributor docs keep up with the code (UNVAR-120): every built-in scanner has a row in
the README's scanner table, and the docs describe the changelog fragment rule."""

import re
from pathlib import Path

import pytest

from unvarnish.analysis.workbooks import SUFFIXES as WORKBOOK_SUFFIXES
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


def _bad_fragments(directory: Path) -> list[str]:
    """Names of changelog fragments in `directory` that are not exactly one "- " list line
    (UNVAR-153). A missing or empty directory has none."""
    if not directory.is_dir():
        return []
    bad = []
    for path in sorted(directory.glob("*.md")):
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) != 1 or not lines[0].startswith("- ") or not lines[0][2:].strip():
            bad.append(path.name)
    return bad


def test_fragment_check_reports_bad_fragments(tmp_path):
    (tmp_path / "UNVAR-1.md").write_text("- Fixed a thing. (UNVAR-1)\n", encoding="utf-8")
    (tmp_path / "UNVAR-2.md").write_text("Fixed a thing without a bullet.\n", encoding="utf-8")
    (tmp_path / "UNVAR-3.md").write_text("- One.\n- Two.\n", encoding="utf-8")
    (tmp_path / "UNVAR-4.md").write_text("- One.\n\n", encoding="utf-8")
    (tmp_path / "UNVAR-5.md").write_text("", encoding="utf-8")
    assert _bad_fragments(tmp_path) == ["UNVAR-2.md", "UNVAR-3.md", "UNVAR-4.md", "UNVAR-5.md"]


def test_fragment_check_passes_when_directory_is_absent_or_empty(tmp_path):
    assert _bad_fragments(tmp_path / "missing") == []
    assert _bad_fragments(tmp_path) == []


def test_every_changelog_fragment_is_one_list_line():
    bad = _bad_fragments(ROOT / "changelog.d")
    assert not bad, f"changelog.d fragments must be exactly one '- ' line: {bad}"


def _layout_block() -> str:
    readme = _read("README.md")
    start = readme.index("## Layout of an engagement")
    return readme[start:readme.index("\n## ", start + 1)]


def test_readme_layout_names_every_folder_init_creates(tmp_path):
    from unvarnish.engagement import Engagement

    eng = Engagement.create(tmp_path / "eng", client="Acme")
    created = sorted(p.name for p in eng.root.iterdir() if p.is_dir())
    assert created, "init created no folders"
    block = _layout_block()
    missing = [n for n in created if f"{n}/" not in block]
    assert not missing, f"README layout block lacks folders init creates: {missing}"
    # run and add-results create these later, so they cannot be read from a fresh engagement
    for later in (".unvarnish/", "tools/<name>/results/"):
        assert later in block, f"README layout block lacks {later}"


def test_readme_intro_says_deterministic_scanners_without_a_count():
    intro = _read("README.md").split("## Install")[0]
    assert "deterministic scanners" in intro
    assert not re.search(r"\b(\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|"
                         r"twelve|thirteen|fourteen|fifteen|sixteen)\s+(deterministic |built-in )?"
                         r"scanners\b", intro, re.IGNORECASE)


@pytest.mark.parametrize("name", ["README.md", "docs/faq.md"])
def test_docs_say_what_is_read_in_a_macro_workbook(name):
    """UNVAR-218: every workbook type the code opens is named, with the limits the UNVAR-181
    known issue lists."""
    paragraphs = [" ".join(p.split()) for p in _read(name).split("\n\n")]
    about = [p for p in paragraphs if all(f"`{s}`" in p for s in WORKBOOK_SUFFIXES)]
    assert len(about) == 1, f"{name}: no paragraph names {WORKBOOK_SUFFIXES}"
    for words in ("VBA source only", "Excel 4.0", "formulas", "cell contents", "known-issues.md"):
        assert words in about[0], f"{name}: {words}"


def test_readme_names_the_keychain_extra_where_keys_are_introduced():
    models = _read("README.md").split("## Model configuration", 1)[1].split("### ", 1)[0]
    keys = next(p for p in models.split("\n\n") if "`api_key_keychain: <service>`" in p)
    assert "`keychain` extra" in keys and "(#keychain-keys)" in keys
    assert "`keyring` package" not in keys
