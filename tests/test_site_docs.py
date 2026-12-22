"""unvarnish.tech/docs/ (UNVAR-165): pages generated from the user docs in the repository by
scripts/build_site_docs.py, committed, and checked here against what the sources produce."""

import dataclasses
import importlib.util
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
GENERATOR = ROOT / "scripts" / "build_site_docs.py"
SITE_URL = "https://unvarnish.tech"
SLUGS = ["install", "offline", "quickstart", "configuration", "export", "faq"]
DOC_PAGES = ["docs/index.html"] + [f"docs/{slug}/index.html" for slug in SLUGS]
OTHER_PAGES = ["index.html", "demo/index.html", "case-study/escapesuite/index.html"]
BLOB = "https://github.com/Bonham-Technologies/unvarnish/blob/main/"

pytestmark = pytest.mark.skipif(not SITE.exists(), reason="needs the repository checkout")


def load_generator():
    spec = importlib.util.spec_from_file_location("build_site_docs", GENERATOR)
    assert spec and spec.loader, f"{GENERATOR} is missing"
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_site_docs"] = module  # dataclasses look their module up by name
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gen():
    return load_generator()


class _Head(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.meta: dict[str, str] = {}
        self.canonical: str | None = None
        self.h1 = 0
        self.ids: set[str] = set()
        self.scripts = 0
        self.classes: list[str] = []
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if a.get("class"):
            self.classes += a["class"].split()
        if tag == "title":
            self._in_title = True
        if tag == "h1":
            self.h1 += 1
        if tag == "script":
            self.scripts += 1
        if tag == "meta" and (a.get("name") or a.get("property")):
            self.meta[a.get("name") or a.get("property")] = a.get("content", "")
        if tag == "link" and a.get("rel") == "canonical":
            self.canonical = a.get("href")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _parse(rel: str) -> _Head:
    page = _Head()
    page.feed((SITE / rel).read_text(encoding="utf-8"))
    return page


def test_the_docs_pages_exist_and_match_the_manifest(gen):
    assert [p.slug for p in gen.PAGES] == SLUGS
    for rel in DOC_PAGES:
        assert (SITE / rel).is_file(), rel


def test_each_page_has_its_own_title_and_a_description_of_search_length():
    titles = []
    for rel in DOC_PAGES:
        page = _parse(rel)
        titles.append(page.title)
        if rel != "docs/index.html":
            assert page.title.endswith(" | Unvarnish docs"), page.title
        description = page.meta.get("description", "")
        assert 120 <= len(description) <= 160, f"{rel}: {len(description)} characters"
        assert page.meta["og:description"] == description
        assert page.meta["og:type"] and page.meta["og:site_name"] == "Unvarnish"
        assert page.meta["og:image:alt"]
    assert len(set(titles)) == len(titles), titles


def test_each_page_is_canonical_with_a_trailing_slash_and_in_the_sitemap():
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    locs = re.findall(r"<loc>([^<]+)</loc>", sitemap)
    for rel in DOC_PAGES:
        expected = f"{SITE_URL}/{rel.removesuffix('index.html')}"
        page = _parse(rel)
        assert page.canonical == expected and expected.endswith("/"), rel
        assert page.meta["og:url"] == expected
        assert expected in locs, expected


def test_each_page_has_one_h1_no_script_no_motif_and_no_primary_button():
    for rel in DOC_PAGES:
        page = _parse(rel)
        assert page.h1 == 1, rel
        assert page.scripts == 0, rel
        assert "layers" not in page.classes and "btn-primary" not in page.classes, rel


def test_every_page_links_the_docs_from_its_nav_and_its_footer():
    for rel in OTHER_PAGES + DOC_PAGES:
        text = (SITE / rel).read_text(encoding="utf-8")
        nav = re.search(r'<nav aria-label="Main">.*?</nav>', text, re.S)[0]
        foot = re.search(r'<footer class="foot">.*?</footer>', text, re.S)[0]
        assert 'href="/docs/"' in nav, rel
        assert 'href="/docs/"' in foot, rel
        if rel in DOC_PAGES:
            assert re.search(r'<a href="/docs/" aria-current="(page|true)">Docs</a>', nav), rel


def test_committed_pages_match_what_the_sources_produce(gen, capsys):
    assert gen.main(["--check"]) == 0, capsys.readouterr().err


def test_check_reports_drift_and_says_how_to_regenerate(gen, tmp_path, capsys):
    assert gen.main(["--site", str(tmp_path)]) == 0
    assert gen.main(["--check", "--site", str(tmp_path)]) == 0
    page = tmp_path / "docs" / "install" / "index.html"
    page.write_text(page.read_text(encoding="utf-8").replace("<h1>", "<h1>Edited "),
                    encoding="utf-8")
    stray = tmp_path / "docs" / "old" / "index.html"
    stray.parent.mkdir()
    stray.write_text("left behind", encoding="utf-8")
    capsys.readouterr()
    assert gen.main(["--check", "--site", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "docs/install/index.html" in err and "docs/old/index.html" in err
    assert "uv run python scripts/build_site_docs.py" in err
    assert "markdown-it-py" in err


def test_raw_html_is_escaped(gen):
    html = gen.render_fragment('<script>alert("x")</script>\n\nText <img src=x onerror=alert(1)>',
                               source="README.md", page="faq")
    assert "<script" not in html and "<img" not in html
    assert "&lt;script&gt;" in html


def test_a_javascript_link_is_not_a_link(gen):
    html = gen.render_fragment("[click](javascript:alert(1)) and [data](data:text/html,x)",
                               source="README.md", page="faq")
    assert "<a" not in html
    assert 'href="javascript:' not in html and 'href="data:' not in html


def test_links_point_at_the_docs_page_or_the_repository(gen):
    def href(markdown: str, source: str = "README.md", page: str = "configuration") -> str:
        html = gen.render_fragment(markdown, source=source, page=page)
        return re.search(r'href="([^"]*)"', html)[1]

    # A section on this page stays an anchor; one on another docs page goes there.
    assert href("[x](#model-configuration)") == "#model-configuration"
    assert href("[x](#docker)") == "/docs/install/#docker"
    # A section, file or anchor the site does not publish links the repository.
    assert href("[x](#follow-up-reviews)") == BLOB + "README.md#follow-up-reviews"
    assert href("[x](docs/known-issues.md)") == BLOB + "docs/known-issues.md"
    assert href("[x](docs/operations.md)") == BLOB + "docs/operations.md"
    assert href("[x](CHANGELOG.md)") == BLOB + "CHANGELOG.md"
    # Relative links resolve against the source file's own folder.
    assert href("[x](../README.md#install)", source="docs/faq.md") == "/docs/install/#install"
    assert href("[x](operations.md#before-you-travel)", source="docs/faq.md") == (
        "/docs/offline/#before-you-travel")
    assert href("[x](operations.md#cost-and-time)", source="docs/faq.md") == (
        BLOB + "docs/operations.md#cost-and-time")
    # Absolute links are left alone.
    assert href("[x](https://example.com/a#b)") == "https://example.com/a#b"


def test_a_link_to_a_missing_section_fails_the_build(gen):
    with pytest.raises(ValueError, match="no-such-heading"):
        gen.render_fragment("[x](#no-such-heading)", source="README.md", page="faq")


def test_a_link_with_an_absolute_path_fails_the_build(gen):
    with pytest.raises(ValueError, match="absolute path"):
        gen.render_fragment("[x](/etc/hosts)", source="README.md", page="faq")


def test_an_image_fails_the_build(gen):
    with pytest.raises(ValueError, match="images are not published"):
        gen.render_fragment("![a](missing.png)", source="README.md", page="faq")


def test_a_missing_source_section_fails_the_build(gen):
    with pytest.raises(ValueError, match="No such heading"):
        gen.select(gen.Section("README.md", "No such heading"))


def test_heading_ids_follow_github_with_numbered_duplicates(gen):
    slug = gen.Slugger()
    assert slug("Findings for GitHub code scanning and issue trackers") == (
        "findings-for-github-code-scanning-and-issue-trackers")
    assert slug("1. Before you go") == "1-before-you-go"
    assert slug("Does my code leave my machine?") == "does-my-code-leave-my-machine"
    assert slug("`ask` and model_phases") == "ask-and-model_phases"
    assert [slug("Docker"), slug("Docker"), slug("Docker")] == ["docker", "docker-1", "docker-2"]


def test_only_user_docs_are_published(gen):
    sources = gen.source_files()
    assert set(sources) == {"README.md", "docs/site-kit.md", "docs/operations.md",
                            "docs/faq.md"}
    for source in sources:
        assert not re.search(r"decisions|known-issues|superpowers|research|\.claude|CLAUDE",
                             source), source


def test_the_offline_page_holds_the_runbook_and_the_travel_checklist_only():
    page = _parse("docs/offline/index.html")
    for anchor in ("1-before-you-go", "7-if-something-goes-wrong", "before-you-travel"):
        assert anchor in page.ids, anchor
    for anchor in ("air-gapped-site-kit", "before-the-first-engagement-on-a-machine"):
        assert anchor not in page.ids, anchor


def test_the_docker_section_is_published_without_its_subsections():
    install = _parse("docs/install/index.html")
    assert {"install", "docker"} <= install.ids
    assert "tone-and-templates" not in install.ids
    config = _parse("docs/configuration/index.html")
    assert {"model-configuration", "tone-and-templates", "model-phases-and-cost",
            "on-prem-and-local-models"} <= config.ids


def test_docs_pages_link_only_real_pages_and_anchors():
    for rel in DOC_PAGES:
        text = (SITE / rel).read_text(encoding="utf-8")
        for href in re.findall(r'href="(/docs/[^"]*)"', text):
            parsed = urlparse(href)
            target = SITE / parsed.path.lstrip("/") / "index.html"
            assert target.is_file(), f"{rel}: {href}"
            if parsed.fragment:
                assert parsed.fragment in _parse(str(target.relative_to(SITE))).ids, href


def test_the_faq_ships_short_and_plain():
    faq = (ROOT / "docs" / "faq.md").read_text(encoding="utf-8")
    questions = re.findall(r"^## (.+\?)$", faq, re.M)
    assert 8 <= len(questions) <= 12, questions


# ---------------------------------------------------------------- sitemap (UNVAR-170, UNVAR-204)

WRITTEN = {
    "index.html": "Home",
    "demo/index.html": "Demo",
    "case-study/escapesuite/index.html": "Case study",
}


def _written_site(root: Path) -> None:
    """The hand-written pages, cut down to what the sitemap reads: a <main> and a footer."""
    for rel, name in WRITTEN.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'<html><head><title>{name}</title></head><body>\n<main id="main">\n'
                        f"    <h1>{name}</h1>\n    <p>What the {name} page says.</p>\n</main>\n"
                        '<footer class="foot"><p>© 2026</p></footer>\n</body></html>\n',
                        encoding="utf-8")


def _lastmods(site: Path) -> dict[str, str]:
    sitemap = (site / "sitemap.xml").read_text(encoding="utf-8")
    return dict(re.findall(r"<loc>([^<]+)</loc><lastmod>([^<]+)</lastmod>", sitemap))


def _run(gen, site: Path, lock: Path, *args: str) -> int:
    return gen.main(["--site", str(site), "--lock", str(lock), *args])


def test_the_sitemap_lists_the_written_pages_then_the_docs_with_a_lastmod_each(gen, tmp_path):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    sitemap = (tmp_path / "sitemap.xml").read_text(encoding="utf-8")
    assert sitemap.startswith('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns=')
    locs = re.findall(r"<loc>([^<]+)</loc>", sitemap)
    assert locs == [f"{SITE_URL}/", f"{SITE_URL}/demo/", f"{SITE_URL}/case-study/escapesuite/",
                    f"{SITE_URL}/docs/", *(f"{SITE_URL}/docs/{slug}/" for slug in SLUGS)]
    assert set(_lastmods(tmp_path).values()) == {"2026-12-01"}
    assert len(re.findall(r"<url>", sitemap)) == len(locs) == len(_lastmods(tmp_path))
    assert _run(gen, tmp_path, lock, "--check") == 0


def test_the_lock_holds_one_page_per_line_in_sorted_order(gen, tmp_path):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    lines = lock.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "{" and lines[-1] == "}"
    keys = [re.match(r'  "([^"]+)": \{"date": "2026-12-01", "sha256": "[0-9a-f]{64}"\},?$',
                     line)[1] for line in lines[1:-1]]
    assert keys == sorted(keys) and "/" in keys and "/docs/faq/" in keys
    assert list(gen.json.loads(lock.read_text(encoding="utf-8"))) == keys


def test_a_main_change_fails_check_and_moves_only_that_pages_lastmod(gen, tmp_path, capsys):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    before = _lastmods(tmp_path)
    demo = tmp_path / "demo" / "index.html"
    demo.write_text(demo.read_text(encoding="utf-8").replace("says.", "says now."),
                    encoding="utf-8")
    capsys.readouterr()
    assert _run(gen, tmp_path, lock, "--check") == 1
    err = capsys.readouterr().err
    assert "demo/index.html" in err and "uv run python scripts/build_site_docs.py" in err
    assert _run(gen, tmp_path, lock, "--today", "2027-01-02") == 0
    after = _lastmods(tmp_path)
    assert after.pop(f"{SITE_URL}/demo/") == "2027-01-02"
    before.pop(f"{SITE_URL}/demo/")
    assert after == before
    assert _run(gen, tmp_path, lock, "--check") == 0


def test_a_change_outside_main_moves_no_lastmod(gen, tmp_path):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    home = tmp_path / "index.html"
    text = home.read_text(encoding="utf-8")
    home.write_text(text.replace("© 2026", "© 2026 Bonham").replace("<title>Home", "<title>H"),
                    encoding="utf-8")
    assert _run(gen, tmp_path, lock, "--check") == 0
    assert _run(gen, tmp_path, lock, "--today", "2027-01-02") == 0
    assert set(_lastmods(tmp_path).values()) == {"2026-12-01"}


def test_the_docs_nav_and_whitespace_are_not_content(gen):
    page = ('<main id="main"><nav class="docs-nav" aria-label="Docs"><ul>{}</ul></nav>'
            "<article>\n  <p>Text</p>\n</article></main>")
    one = page.format('<li><a href="/docs/a/">A</a></li>')
    two = page.format('<li><a href="/docs/a/">A</a></li><li><a href="/docs/b/">B</a></li>')
    assert gen.main_hash(one) == gen.main_hash(two)
    assert gen.main_hash(one) == gen.main_hash(one.replace("\n  ", "\n"))
    assert gen.main_hash(one) != gen.main_hash(one.replace("Text", "Other text"))
    with pytest.raises(ValueError, match="<main>"):
        gen.main_hash("<html><body>No landmark</body></html>")


def test_a_lock_entry_for_a_page_no_longer_published_fails_check(gen, tmp_path, capsys):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    (tmp_path / "case-study" / "escapesuite" / "index.html").unlink()
    capsys.readouterr()
    assert _run(gen, tmp_path, lock, "--check") == 1
    assert "/case-study/escapesuite/" in capsys.readouterr().err
    assert _run(gen, tmp_path, lock, "--today", "2027-01-02") == 0
    assert "/case-study/escapesuite/" not in lock.read_text(encoding="utf-8")
    assert f"{SITE_URL}/case-study/escapesuite/" not in _lastmods(tmp_path)


def test_check_never_reads_the_clock(gen, tmp_path, monkeypatch):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0

    class NoClock:
        @staticmethod
        def now(*args, **kwargs):
            raise AssertionError("--check read the clock")

    monkeypatch.setattr(gen, "datetime", NoClock)
    assert _run(gen, tmp_path, lock, "--check") == 0
    (tmp_path / "index.html").write_text("<main>Changed</main>", encoding="utf-8")
    assert _run(gen, tmp_path, lock, "--check") == 1


def test_a_renamed_docs_page_moves_only_the_pages_whose_content_changed(gen, tmp_path,
                                                                        monkeypatch, capsys):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    before = _lastmods(tmp_path)
    links_faq = set()  # the docs pages whose own text, not their nav, links the FAQ
    for rel in DOC_PAGES:
        main = re.search(r"<main.*?</main>", (tmp_path / rel).read_text(encoding="utf-8"), re.S)
        if "/docs/faq/" in re.sub(r'<nav class="docs-nav".*?</nav>', "", main[0], flags=re.S):
            links_faq.add(f"{SITE_URL}/{rel.removesuffix('index.html')}")
    monkeypatch.setattr(gen, "PAGES", tuple(
        dataclasses.replace(p, slug="questions") if p.slug == "faq" else p
        for p in gen.PAGES))
    monkeypatch.setattr(gen, "_SITE", None)  # its link map is cached by slug
    capsys.readouterr()
    assert _run(gen, tmp_path, lock, "--check") == 1
    err = capsys.readouterr().err
    assert "/docs/faq/ is no longer in the sitemap" in err
    assert "docs/questions/index.html (/docs/questions/) has new <main> content" in err
    assert _run(gen, tmp_path, lock, "--today", "2027-01-02") == 0
    after = _lastmods(tmp_path)
    assert f"{SITE_URL}/docs/faq/" not in after
    assert after.pop(f"{SITE_URL}/docs/questions/") == "2027-01-02"
    for loc, day in after.items():
        # Every docs page's nav now names the new page; only a page whose own text links the
        # old URL (the index's cards, at least) has new content and a new date.
        assert day == ("2027-01-02" if loc in links_faq else "2026-12-01"), loc
    assert f"{SITE_URL}/docs/" in links_faq
    assert set(after) == set(before) - {f"{SITE_URL}/docs/faq/"}
    assert _run(gen, tmp_path, lock, "--check") == 0


@pytest.mark.parametrize("text", ['{\n<<<<<<< HEAD\n  "/": {}\n', '{"/": "2026-12-01"}', "[]"])
def test_an_unreadable_lock_says_how_to_fix_it(gen, tmp_path, capsys, text):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    lock.write_text(text, encoding="utf-8")
    for args in (["--check"], ["--today", "2027-01-02"]):
        capsys.readouterr()
        assert _run(gen, tmp_path, lock, *args) == 1
        err = capsys.readouterr().err
        assert "lock.json" in err and "merge conflict" in err, err
    assert lock.read_text(encoding="utf-8") == text


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("args", [["--check"], ["--today", "2027-01-02"]])
def test_a_page_without_main_is_named_in_one_line_and_nothing_is_written(gen, tmp_path, capsys,
                                                                         args):
    # UNVAR-217: it was a traceback.
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    (tmp_path / "docs" / "faq" / "index.html").write_text("stale", encoding="utf-8")
    (tmp_path / "demo" / "index.html").write_text("<p>No landmark</p>", encoding="utf-8")
    before = _files(tmp_path)
    capsys.readouterr()
    assert _run(gen, tmp_path, lock, *args) == 1
    out, err = capsys.readouterr()
    assert out == "" and len(err.splitlines()) == 1, err
    assert "demo/index.html" in err and "no <main>" in err
    assert _files(tmp_path) == before


@pytest.mark.parametrize("args", [["--check"], ["--today", "2027-01-02"]])
def test_a_page_that_is_not_utf8_is_named_in_one_line(gen, tmp_path, capsys, args):
    _written_site(tmp_path)
    (tmp_path / "demo" / "index.html").write_bytes(b"<main>caf\xe9</main>")
    before = _files(tmp_path)
    assert _run(gen, tmp_path, tmp_path / "lock.json", *args) == 1
    out, err = capsys.readouterr()
    assert out == "" and len(err.splitlines()) == 1, err
    assert "demo/index.html" in err and "UTF-8" in err
    assert _files(tmp_path) == before


@pytest.mark.parametrize("args", [["--check"], ["--today", "2027-01-02"]])
def test_a_source_that_cannot_be_published_is_named_in_one_line(gen, tmp_path, monkeypatch,
                                                                capsys, args):
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    page = dataclasses.replace(gen.PAGES[0], sections=(gen.Section("README.md", "Not there"),))
    monkeypatch.setattr(gen, "PAGES", (page, *gen.PAGES[1:]))
    monkeypatch.setattr(gen, "_SITE", None)
    before = _files(tmp_path)
    assert _run(gen, tmp_path, lock, *args) == 1
    out, err = capsys.readouterr()
    assert out == "" and len(err.splitlines()) == 1, err
    assert "README.md" in err and "'Not there'" in err
    assert _files(tmp_path) == before


@pytest.mark.parametrize("bad", ["2026-13-45", "2026-02-30", "20261201", "yesterday", "", None])
def test_a_malformed_lock_date_is_reported_as_one_and_a_run_dates_the_page_again(
        gen, tmp_path, capsys, bad):
    # UNVAR-217: a malformed date read as new <main> content, and an impossible one passed.
    _written_site(tmp_path)
    lock = tmp_path / "lock.json"
    assert _run(gen, tmp_path, lock, "--today", "2026-12-01") == 0
    entries = gen.json.loads(lock.read_text(encoding="utf-8"))
    entries["/demo/"]["date"] = bad
    lock.write_text(gen.render_lock(entries), encoding="utf-8")
    # The sitemap agrees with the lock, so only the date itself can fail the check.
    sitemap = tmp_path / "sitemap.xml"
    sitemap.write_text(gen.render_sitemap({p: e["date"] for p, e in entries.items()}),
                       encoding="utf-8")
    capsys.readouterr()
    assert _run(gen, tmp_path, lock, "--check") == 1
    err = capsys.readouterr().err
    line = next(x for x in err.splitlines() if "lock.json: /demo/" in x)
    assert repr(bad) in line and "not a real YYYY-MM-DD date" in line and "rerun" in line
    assert "new <main> content" not in err
    assert _run(gen, tmp_path, lock, "--today", "2027-01-02") == 0
    after = _lastmods(tmp_path)
    assert after.pop(f"{SITE_URL}/demo/") == "2027-01-02"
    assert set(after.values()) == {"2026-12-01"}
    assert _run(gen, tmp_path, lock, "--check") == 0
