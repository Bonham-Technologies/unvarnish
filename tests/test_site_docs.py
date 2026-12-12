"""unvarnish.tech/docs/ (UNVAR-165): pages generated from the user docs in the repository by
scripts/build_site_docs.py, committed, and checked here against what the sources produce."""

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
