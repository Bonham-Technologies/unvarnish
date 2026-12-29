"""The unvarnish.tech static site under site/ (UNVAR-38): links resolve, pages carry the
metadata and headers the launch needs, and the demo's numbers match its published report."""

import html
import json
import re
import tomllib
from datetime import UTC, date, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
# The docs pages are generated from the repository's Markdown (UNVAR-165); every check below
# runs on them too.
DOCS = ["install", "offline", "quickstart", "configuration", "export", "faq"]
PAGES = ["index.html", "demo/index.html", "case-study/escapesuite/index.html",
         "docs/index.html", *(f"docs/{slug}/index.html" for slug in DOCS)]
SITE_URL = "https://unvarnish.tech"
ESCAPESUITE_COMMIT_URL = (
    "https://github.com/Bonham-Technologies/ESCAPESUITE/tree/f7e321cb4c4b532c1e4c61999cd4146e5acbcc62"
)
REPO_BLOB_URL = "https://github.com/Bonham-Technologies/unvarnish/blob/main/"
REPO_URL = "https://github.com/Bonham-Technologies/unvarnish"
# The not-found page Vercel serves, with status 404, for any path no file answers (UNVAR-161).
# It has no canonical, so it stays out of PAGES and joins the checks that need none.
NOT_FOUND = "404.html"

pytestmark = pytest.mark.skipif(not SITE.exists(), reason="needs the repository checkout")


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.ids: set[str] = set()
        self.meta: dict[str, str] = {}
        self.canonical: str | None = None
        self.lang: str | None = None
        self.h1 = 0
        self.inline_scripts: list[str] = []
        self._script_type: str | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "html":
            self.lang = a.get("lang")
        if tag == "h1":
            self.h1 += 1
        if tag == "meta":
            key = a.get("property") or a.get("name")
            if key:
                self.meta[key] = a.get("content", "")
        if tag == "link" and a.get("rel") == "canonical":
            self.canonical = a.get("href")
        for attr in ("href", "src"):
            if a.get(attr) and not (tag == "link" and a.get("rel") in ("preconnect", "canonical")):
                self.links.append(a[attr])
        if tag == "script":
            self._script_type = a.get("type", "text/javascript")

    def handle_data(self, data):
        if self._script_type and data.strip():
            self.inline_scripts.append(self._script_type)

    def handle_endtag(self, tag):
        if tag == "script":
            self._script_type = None


def _parse(rel: str) -> _Page:
    page = _Page()
    page.feed((SITE / rel).read_text(encoding="utf-8"))
    return page


def _resolve(rel: str, href: str) -> Path:
    path = urlparse(href).path
    if not path:
        return SITE / rel
    target = SITE / path.lstrip("/") if path.startswith("/") else (SITE / rel).parent / path
    return target / "index.html" if path.endswith("/") else target


@pytest.mark.parametrize("rel", [*PAGES, NOT_FOUND])
def test_every_internal_link_resolves(rel):
    page = _parse(rel)
    for href in page.links:
        parsed = urlparse(href)
        if parsed.scheme in ("http", "https", "mailto"):
            continue
        assert _resolve(rel, href).is_file(), f"{rel}: {href} does not exist"
        if parsed.fragment:
            target = _resolve(rel, href)
            ids = page.ids if target == SITE / rel else _parse(str(target.relative_to(SITE))).ids
            assert parsed.fragment in ids, f"{rel}: #{parsed.fragment} has no target"


@pytest.mark.parametrize("rel", PAGES)
def test_pages_carry_launch_metadata(rel):
    page = _parse(rel)
    assert page.lang == "en" and page.h1 == 1
    assert page.canonical and page.canonical.startswith(SITE_URL + "/")
    for key in ("description", "og:title", "og:description", "og:image", "og:url",
                "twitter:card", "viewport"):
        assert page.meta.get(key), f"{rel}: missing {key}"
    assert page.meta["og:url"] == page.canonical
    image = urlparse(page.meta["og:image"]).path
    assert (SITE / image.lstrip("/")).is_file()
    # The CSP allows scripts from 'self' only: no inline JavaScript, data blocks are fine.
    assert all(t == "application/ld+json" for t in page.inline_scripts)


def test_og_image_is_the_size_the_pages_declare():
    data = (SITE / "og-image.png").read_bytes()
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    assert (width, height) == (1200, 630)


def test_sitemap_and_robots_list_only_real_pages():
    robots = (SITE / "robots.txt").read_text(encoding="utf-8")
    assert f"Sitemap: {SITE_URL}/sitemap.xml" in robots
    locs = re.findall(r"<loc>([^<]+)</loc>", (SITE / "sitemap.xml").read_text(encoding="utf-8"))
    assert f"{SITE_URL}/" in locs and f"{SITE_URL}/demo/" in locs
    for loc in locs:
        assert loc.startswith(SITE_URL + "/")
        assert _resolve("index.html", urlparse(loc).path).is_file(), loc


def test_vercel_config_sets_security_headers_and_skips_unrelated_deploys():
    config = json.loads((SITE / "vercel.json").read_text(encoding="utf-8"))
    headers = {h["key"]: h["value"] for h in config["headers"][0]["headers"]}
    assert config["headers"][0]["source"] == "/(.*)"
    csp = headers["Content-Security-Policy"]
    for directive in ("default-src 'self'", "script-src 'self'", "object-src 'none'",
                      "base-uri 'self'", "frame-ancestors 'none'"):
        assert directive in csp
    assert "unsafe-eval" not in csp and "script-src 'self' 'unsafe-inline'" not in csp
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "max-age=63072000" in headers["Strict-Transport-Security"]
    assert headers["Referrer-Policy"] and headers["Permissions-Policy"]
    # Guardrail from BORG-70: deploy only when site/ changed; the project holds no env vars.
    assert config["ignoreCommand"] == "git diff --quiet HEAD^ HEAD -- ."
    assert "env" not in config and "build" not in config


def test_internal_notes_are_not_served():
    # With Root Directory site/, every file in it is public unless .vercelignore drops it;
    # README.md holds the owner's setup notes, which are not for the public site.
    ignored = (SITE / ".vercelignore").read_text(encoding="utf-8").split()
    assert "README.md" in ignored


def test_every_page_links_the_public_repository():
    # The repository went public on 2026-11-18 (UNVAR-37): every page's footer links it, and
    # it is the only Bonham Technologies repository the pages link (the demo also links the
    # project it scanned). Docs pages (UNVAR-165) may also deep-link a file on main, where a
    # source sentence points at a file or section the site does not publish.
    for rel in [*PAGES, NOT_FOUND]:
        text = (SITE / rel).read_text(encoding="utf-8")
        assert 'href="https://github.com/Bonham-Technologies/unvarnish"' in text, rel
        assert "will be published" not in text and "once it goes public" not in text, rel
        ours = re.findall(r'href="(https://github\.com/bonham-technologies/[^"]*)"', text, re.I)
        # The ESCAPE Suite case study also links the commit it reviewed (UNVAR-175).
        reviewed = {u for u in ours if u.startswith(ESCAPESUITE_COMMIT_URL)}
        if rel == "case-study/escapesuite/index.html":
            assert reviewed == {ESCAPESUITE_COMMIT_URL}, rel
        deep = {u for u in ours if rel.startswith("docs/") and u.startswith(REPO_BLOB_URL)
                and len(u) > len(REPO_BLOB_URL)}
        repo = "https://github.com/Bonham-Technologies/unvarnish"
        assert set(ours) - reviewed - deep == {repo}, rel


SIBLINGS = ["https://corelata.tech/", "https://coglossa.tech/", "https://escapesuite.tech/"]


FOOTER_HOSTS = {REPO_URL, "https://bonham.tech/", *SIBLINGS}


class _Footer(HTMLParser):
    """Every href in the page's footers, and every element of class foot-more, however the
    markup is written: the parser settles quotes, case, spacing and character references."""

    def __init__(self) -> None:
        super().__init__()
        self.footers: list[list[str]] = []  # each footer's classes
        self.hrefs: list[str] = []
        self.lines: list[tuple[str, list[str], bool]] = []  # each foot-more, in the footer?
        self.line_text = ""
        self.line_tags: list[tuple[str, list[tuple[str, str | None]]]] = []
        self._in_footer = False
        self._line_tag: str | None = None

    def handle_starttag(self, tag, attrs):
        if tag == "footer":
            self._in_footer = True
        # Not dict(attrs): of two hrefs on one tag a browser follows the first, dict the last.
        # The suffix takes in an SVG link's xlink:href.
        if self._in_footer:
            self.hrefs += [value or "" for name, value in attrs if name.endswith("href")]
        classes = (dict(attrs).get("class") or "").split()
        if tag == "footer":
            self.footers.append(classes)
        if "foot-more" in classes:
            self.lines.append((tag, classes, self._in_footer))
            self._line_tag = tag
        elif self._line_tag:
            self.line_tags.append((tag, attrs))

    def handle_endtag(self, tag):
        if tag == "footer":
            self._in_footer = False
        if tag == self._line_tag:
            self._line_tag = None

    def handle_data(self, data):
        if self._line_tag:
            self.line_text += data


def _is_external(href: str) -> bool:
    """A scheme or a host: //host leaves the site too, and so does /\\host in a browser."""
    parsed = urlparse(href.replace("\\", "/"))
    return bool(parsed.scheme or parsed.netloc)


def _check_footer(text: str) -> None:
    footer = _Footer()
    footer.feed(text)
    footer.close()
    assert footer.footers == [["foot"]]
    assert footer.lines == [("p", ["container", "foot-more"], True)]
    assert footer.line_text.startswith("More from Bonham Technologies: ")
    # Only these links, with one attribute each, so no rel and no target.
    assert footer.line_tags == [("a", [("href", url)]) for url in SIBLINGS]
    assert {href for href in footer.hrefs if _is_external(href)} == FOOTER_HOSTS


@pytest.mark.parametrize("rel", PAGES)
def test_footer_links_the_other_bonham_products(rel):
    # UNVAR-164: every page's footer points to the sibling Bonham Technologies products, in
    # this order, and the footer's external links are exactly the repository, bonham.tech and
    # those siblings.
    _check_footer((SITE / rel).read_text(encoding="utf-8"))


@pytest.mark.parametrize("extra", [
    "<p><a href='https://other.example/'>x</a></p>",
    "<p><a href=https://other.example/>x</a></p>",
    '<p><a href="//other.example/">x</a></p>',
    '<p><a href="/\\other.example/">x</a></p>',
    '<p><a HREF="https://other.example/">x</a></p>',
    '<p><a href="HTTPS://other.example/">x</a></p>',
    '<p><a href = "https://other.example/">x</a></p>',
    '<p><a href="&#104;ttps://other.example/">x</a></p>',
    '<p><a href="https://other.example/" href="/">x</a></p>',
    '<svg><a xlink:href="https://other.example/">x</a></svg>',
    '<p class="container foot-more">More: <a href="/docs/">Docs</a></p>',
    "<p class='foot-more'>More: <a href='https://corelata.tech/'>Corelata</a></p>",
])
def test_the_footer_check_sees_every_link_and_every_foot_more_line(extra):
    # UNVAR-217: the check read only double-quoted, lower-case, absolute hrefs, and only the
    # first foot-more paragraph.
    text = (SITE / "index.html").read_text(encoding="utf-8")
    _check_footer(text)
    with pytest.raises(AssertionError):
        _check_footer(text.replace("</footer>", f"    {extra}\n</footer>"))


def test_the_footer_check_wants_the_line_inside_the_footer():
    text = (SITE / "index.html").read_text(encoding="utf-8")
    line = re.search(r'<p class="container foot-more">.*?</p>', text, re.S)[0]
    links = "".join(f'<a href="{url}">x</a>' for url in SIBLINGS)
    moved = text.replace(line, f"<p>{links}</p>").replace("<footer", f"{line}\n<footer")
    with pytest.raises(AssertionError):
        _check_footer(moved)


@pytest.mark.parametrize("attribute", ["rel='nofollow'", "TARGET=_blank"])
def test_the_footer_check_sees_rel_and_target_however_they_are_written(attribute):
    text = (SITE / "index.html").read_text(encoding="utf-8")
    link = '<a href="https://corelata.tech/"'
    assert text.count(link) == 1
    with pytest.raises(AssertionError):
        _check_footer(text.replace(link, f"{link} {attribute}"))
    # On any element of the line, as before UNVAR-217, not only on its links.
    with pytest.raises(AssertionError):
        _check_footer(text.replace(link, f"<span {attribute}></span>{link}"))


def test_demo_numbers_match_the_published_report():
    report = (SITE / "demo/nodegoat-findings.md").read_text(encoding="utf-8")
    total, critical = re.search(r"(\d+) findings?: (\d+) critical", report).groups()
    history = re.search(r"history only\) \| \d+ / (\d+) \|", report)[1]
    commits = re.search(r"\| Commits · authors · active days \| (\d+) ·", report)[1]
    index = (SITE / "index.html").read_text(encoding="utf-8")
    stats = dict(re.findall(r"<dt>([^<]+)</dt><dd>(\d+)</dd>", index))
    assert stats == {"findings": total, "critical": critical,
                     "secrets only in history": history, "commits read": commits}
    demo = (SITE / "demo/index.html").read_text(encoding="utf-8")
    assert re.search(rf"all\s+{total}\s+findings", demo)
    for name in ("nodegoat-findings.html", "nodegoat-findings.pdf"):
        assert (SITE / "demo" / name).stat().st_size > 10_000


def _pdf_objects(pdf: bytes) -> list[bytes]:
    """The file and every stream that inflates: weasyprint compresses the catalog."""
    import zlib

    objects = [pdf]
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", pdf, re.DOTALL):
        try:
            objects.append(zlib.decompress(m.group(1)))
        except zlib.error:
            continue
    return objects


def test_demo_report_shows_the_shipped_fixes():
    # UNVAR-79: the published demo predated the "(s)" wording fix (UNVAR-57), the HTML main
    # landmark and row headers (UNVAR-64), the author metadata (UNVAR-60) and the tagged PDF
    # (UNVAR-22). A demo recorded with current main and the image's weasyprint has them all.
    demo = SITE / "demo"
    for name in ("nodegoat-findings.md", "nodegoat-findings.html"):
        assert "(s)" not in (demo / name).read_text(encoding="utf-8"), name
    html = (demo / "nodegoat-findings.html").read_text(encoding="utf-8")
    assert "<main>" in html and 'scope="row"' in html
    assert re.search(r'<meta name="author" content="[^"]+"', html)
    objects = _pdf_objects((demo / "nodegoat-findings.pdf").read_bytes())
    for marker in (rb"/MarkInfo\s*<<\s*/Marked\s+true", rb"/StructTreeRoot"):
        assert any(re.search(marker, o) for o in objects), marker


def test_scanner_table_lists_every_registered_scanner():
    # UNVAR-55: the site said "Eight scanners" after client_exposure and end_of_life shipped.
    from unvarnish.scanners import load_scanners

    index = (SITE / "index.html").read_text(encoding="utf-8")
    section = re.search(r'<section id="finds".*?</section>', index, re.S)[0]
    listed = re.findall(r"<tr><td><code>([a-z][a-z0-9_]*)</code></td>", section)
    registered = [s.name for s in load_scanners()]
    assert len(listed) == len(set(listed)), f"a scanner is listed twice: {listed}"
    assert sorted(listed) == sorted(registered)
    words = ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine",
             "Ten", "Eleven", "Twelve", "Thirteen", "Fourteen", "Fifteen", "Sixteen",
             "Seventeen", "Eighteen", "Nineteen", "Twenty"]
    assert len(registered) < len(words), f"no count word for {len(registered)} scanners"
    assert f"{words[len(registered)]} scanners run" in section


def test_security_txt_names_a_contact_that_expires_within_a_year():
    # BORG-96: bonham-ops `bin/seo-check` SITE-3 (RFC 9116) failed on the live site with a 404.
    text = (SITE / ".well-known" / "security.txt").read_text(encoding="utf-8")
    assert re.search(r"^Contact: mailto:\S+@bonham\.tech$", text, re.M)
    expires = re.search(r"^Expires: (\d{4}-\d{2}-\d{2})T", text, re.M)
    assert expires
    assert date.today() < date.fromisoformat(expires[1]) <= date.today() + timedelta(days=366)
    assert f"Canonical: {SITE_URL}/.well-known/security.txt" in text


def _robots_tags(path: str) -> list[str]:
    """The X-Robots-Tag values vercel.json sends for a path (every matching entry applies)."""
    config = json.loads((SITE / "vercel.json").read_text(encoding="utf-8"))
    tags = []
    for entry in config["headers"]:
        # Vercel sources are path-to-regexp; the ones here are plain regexes as well.
        if re.fullmatch(entry["source"], path):
            tags += [h["value"] for h in entry["headers"] if h["key"] == "X-Robots-Tag"]
    return tags


def _redirect_source(source: str) -> re.Pattern[str]:
    """Translate a vercel.json redirect source, written in path-to-regexp, into a regex.

    Only the forms the redirects use are accepted: literal text and `:name+` (one or more
    whole segments). Anything else fails here rather than being guessed at.
    """
    out = []
    for part in re.split(r"(:[A-Za-z_]\w*\+)", source):
        if part.startswith(":") and part.endswith("+"):
            out.append(rf"(?P<{part[1:-1]}>[^/]+(?:/[^/]+)*)")
        else:
            assert not re.search(r"[:()*?+\\]", part), f"untranslated pattern in {source}"
            out.append(re.escape(part))
    return re.compile("".join(out))


def _redirect(path: str) -> str | None:
    """Where vercel.json's first matching redirect sends a path, or None when none matches."""
    config = json.loads((SITE / "vercel.json").read_text(encoding="utf-8"))
    for entry in config.get("redirects", []):
        match = _redirect_source(entry["source"]).fullmatch(path)
        if match:
            destination = entry["destination"]
            for name, value in match.groupdict().items():
                destination = destination.replace(f":{name}+", value)
            return destination
    return None


def test_index_html_urls_redirect_to_the_slash_form():
    # UNVAR-161: trailingSlash already sends /demo to /demo/, but /index.html and every
    # /<dir>/index.html answered 200 as a second URL for the same page.
    config = json.loads((SITE / "vercel.json").read_text(encoding="utf-8"))
    assert config["trailingSlash"] is True and config["cleanUrls"] is False
    # No rewrite or route may answer an unknown path, so it keeps its 404 status.
    assert "rewrites" not in config and "routes" not in config
    assert config["redirects"], "vercel.json has no redirects"
    for entry in config["redirects"]:
        assert entry["permanent"] is True, entry
    assert _redirect("/index.html") == "/"
    pages = sorted(p.relative_to(SITE).as_posix() for p in SITE.rglob("index.html"))
    assert set(PAGES) <= set(pages)
    for rel in pages:
        if rel == "index.html":
            continue
        assert _redirect(f"/{rel}") == f"/{rel.removesuffix('index.html')}", rel
    # The slash URLs themselves, and every file that is not an index page, are left alone.
    for path in ("/", "/demo/", "/docs/faq/", "/demo/nodegoat-findings.html",
                 "/demo/nodegoat-findings.md", "/demo/nodegoat-findings.pdf", "/sitemap.xml",
                 "/robots.txt", "/.well-known/security.txt", "/404.html", "/site.css",
                 "/favicon.svg", "/site.webmanifest", "/demo/index.html.bak"):
        assert _redirect(path) is None, path


def test_not_found_page_is_branded_and_noindex():
    # UNVAR-161: unknown paths got Vercel's plain-text NOT_FOUND; Vercel serves 404.html in
    # its place, still with status 404, at whatever depth the mistyped path was.
    text = (SITE / NOT_FOUND).read_text(encoding="utf-8")
    page = _parse(NOT_FOUND)
    assert page.lang == "en" and page.h1 == 1
    assert "noindex" in page.meta.get("robots", "")
    assert page.canonical is None and "og:url" not in page.meta
    assert page.meta.get("viewport") and not page.inline_scripts and "<script" not in text
    for href in ("/", "/demo/", "/docs/", REPO_URL):
        assert href in page.links, href
    for link in page.links:
        # Relative URLs would resolve against the mistyped path, so every one is root-absolute.
        assert link.startswith(("/", "#", "https://")) and not link.startswith("//"), link
    for icon in ('<link rel="icon" href="/favicon.ico" sizes="32x32">',
                 '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
                 '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
                 '<link rel="manifest" href="/site.webmanifest">'):
        assert icon in text, icon
    assert '<link rel="stylesheet" href="/site.css">' in text
    assert NOT_FOUND not in (SITE / ".vercelignore").read_text(encoding="utf-8").split()
    assert not _lists_not_found((SITE / "sitemap.xml").read_text(encoding="utf-8"))


def _lists_not_found(sitemap: str) -> bool:
    paths = [unquote(urlparse(loc.strip()).path)
             for loc in re.findall(r"<loc>([^<]+)</loc>", sitemap)]
    return any(path.rstrip("/").rsplit("/", 1)[-1] == NOT_FOUND for path in paths)


@pytest.mark.parametrize("path, listed", [
    ("/404.html", True), ("/docs/404.html", True), ("/%3404.html", True),
    ("/404.html/", True),
    ("/docs/http-404/", False), ("/docs/error-404.html", False), ("/case-study/404/", False),
])
def test_the_sitemap_check_looks_for_the_not_found_page_itself(path, listed):
    # UNVAR-217: any "404" anywhere in the sitemap failed the check, a page about one included.
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    entry = f"<url><loc>{SITE_URL}{path}</loc></url>"
    assert _lists_not_found(sitemap.replace("</urlset>", f"{entry}</urlset>")) is listed


def test_the_post_deploy_check_reads_the_not_found_pages_own_heading():
    # UNVAR-217: a status of 404 alone does not tell our page from Vercel's plain NOT_FOUND.
    heading = re.search(r"<h1>.*?</h1>", (SITE / NOT_FOUND).read_text(encoding="utf-8"))[0]
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    assert f'curl -s {SITE_URL}/no-such-page/ | grep -c "{heading}"' in operations


def test_raw_demo_report_files_are_kept_out_of_search():
    # UNVAR-160: the report's .md and .pdf duplicate its .html, and the .html is the run's
    # output unedited (no site header, a generated title, 26 links copied from NodeGoat), so
    # all three are served noindex and the walkthrough at /demo/ is the indexed page.
    for name in ("nodegoat-findings.md", "nodegoat-findings.pdf"):
        tags = _robots_tags(f"/demo/{name}")
        assert any("noindex" in t for t in tags), name
        assert not any("nofollow" in t for t in tags), name
    html = _robots_tags("/demo/nodegoat-findings.html")
    assert any("noindex" in t and "nofollow" in t for t in html)
    robots = (SITE / "robots.txt").read_text(encoding="utf-8")
    # A crawler must be allowed to fetch the files to see the header at all.
    disallowed = re.findall(r"(?im)^Disallow:\s*(\S+)", robots)
    assert not any("/demo/".startswith(d) or d.startswith("/demo") for d in disallowed)


def test_no_sitemap_page_is_served_noindex_and_each_has_its_computed_lastmod():
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    for loc in re.findall(r"<loc>([^<]+)</loc>", sitemap):
        assert not any("noindex" in t for t in _robots_tags(urlparse(loc).path)), loc
    # UNVAR-160 dropped hand-typed dates, which went stale. UNVAR-204: each <lastmod> is the
    # date scripts/build_site_docs.py last saw the page's <main> change, kept in its lock.
    lock = json.loads((ROOT / "scripts" / "site_lastmod.json").read_text(encoding="utf-8"))
    today = datetime.now(UTC).date()
    urls = re.findall(r"<url>(.*?)</url>", sitemap, re.S)
    assert urls
    for url in urls:
        loc = re.search(r"<loc>([^<]+)</loc>", url)[1]
        dates = re.findall(r"<lastmod>([^<]*)</lastmod>", url)
        assert len(dates) == 1 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", dates[0]), loc
        assert date.fromisoformat(dates[0]) <= today, loc
        assert lock[urlparse(loc).path]["date"] == dates[0], loc


def _main_words(rel: str) -> int:
    text = (SITE / rel).read_text(encoding="utf-8")
    main = re.search(r"<main\b[^>]*>(.*?)</main>", text, re.S)
    assert main, f"{rel}: no <main>"
    return len(re.sub(r"<[^>]+>", " ", main[1]).split())


def _hrefs(rel: str) -> set[str]:
    return {urlparse(h)._replace(fragment="").geturl() for h in _parse(rel).links}


def _anchors(rel: str) -> list[str]:
    return re.findall(r'<a\b[^>]*\bhref="([^"]+)"', (SITE / rel).read_text(encoding="utf-8"))


def test_search_pages_stand_alone():
    """UNVAR-170, UNVAR-204: each page in the sitemap can be indexed on its own (its own
    canonical, no noindex, its own title and description) and a crawler reaches it from the
    home page through plain links."""
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    titles, descriptions = [], []
    for loc in re.findall(r"<loc>([^<]+)</loc>", sitemap):
        path = urlparse(loc).path
        rel = str(_resolve("index.html", path).relative_to(SITE))
        page = _parse(rel)
        assert page.canonical == loc, loc
        assert not any("noindex" in t for t in _robots_tags(path)), loc
        assert "noindex" not in page.meta.get("robots", "").lower(), loc
        source = (SITE / rel).read_text(encoding="utf-8")
        titles.append(_text(html.unescape(re.search(r"<title>(.*?)</title>", source, re.S)[1])))
        descriptions.append(page.meta["description"])
        if not path.startswith("/docs/"):
            # The written pages carry their own text; the docs pages are the user docs.
            assert _main_words(rel) >= 200, f"{loc}: {_main_words(rel)} words in <main>"
    assert len(set(titles)) == len(titles), titles
    assert len(set(descriptions)) == len(descriptions), descriptions
    # The home page links these six itself (UNVAR-247): Google had discovered but not indexed
    # them, the last three being reached only through /docs/.
    assert {"/demo/", "/docs/", "/case-study/escapesuite/",
            "/docs/offline/", "/docs/export/", "/docs/faq/"} <= _hrefs("index.html")
    assert "/demo/nodegoat-findings.html" in _hrefs("demo/index.html")
    assert {f"/docs/{slug}/" for slug in DOCS} <= _hrefs("docs/index.html")
    # And a crawler that starts at the home page and follows <a href> links reaches every
    # sitemap page, a new one included.
    reached, queue = set(), ["index.html"]
    while queue:
        rel = queue.pop()
        if rel in reached:
            continue
        reached.add(rel)
        for href in _anchors(rel):
            url = urlparse(href)
            if url.scheme in ("http", "https") and url.netloc != urlparse(SITE_URL).netloc:
                continue
            if url.scheme not in ("", "http", "https"):
                continue
            target = _resolve(rel, url._replace(scheme="", netloc="").geturl())
            if target.suffix == ".html" and target.is_file():
                queue.append(target.relative_to(SITE).as_posix())
    unreached = [loc for loc in re.findall(r"<loc>([^<]+)</loc>", sitemap)
                 if _resolve("index.html", urlparse(loc).path).relative_to(SITE).as_posix()
                 not in reached]
    assert not unreached, unreached


def test_every_sitemap_page_names_itself_as_canonical():
    # BORG-96: `bin/seo-check` SEO-9 failed on demo/nodegoat-findings.html (no canonical tag).
    locs = re.findall(r"<loc>([^<]+)</loc>", (SITE / "sitemap.xml").read_text(encoding="utf-8"))
    for loc in locs:
        path = urlparse(loc).path
        page = _parse(str(_resolve("index.html", path).relative_to(SITE)))
        assert page.canonical == loc, f"{loc}: canonical is {page.canonical}"


def _font_urls() -> list[str]:
    css = (SITE / "site.css").read_text(encoding="utf-8")
    return re.findall(r"url\(['\"]?([^'\")]+)['\"]?\)\s*format", css)


def test_fonts_are_self_hosted_and_no_page_calls_a_font_service():
    # UNVAR-74: the site follows the Bonham Technologies design system, which self-hosts its
    # fonts so pages render with no third-party request; the CSP must not allow one either.
    urls = _font_urls()
    assert urls, "site.css declares no @font-face"
    for url in urls:
        assert url.startswith("/fonts/"), url
        assert (SITE / url.lstrip("/")).is_file(), url
    families = {p.name.split("-latin")[0] for p in (SITE / "fonts").glob("*.woff2")}
    for family in families:
        assert list((SITE / "fonts").glob(f"OFL-{family}*.txt")), f"no licence text for {family}"
    for rel in [*PAGES, NOT_FOUND]:
        text = (SITE / rel).read_text(encoding="utf-8")
        assert "fonts.googleapis.com" not in text and "fonts.gstatic.com" not in text, rel
    config = json.loads((SITE / "vercel.json").read_text(encoding="utf-8"))
    csp = {h["key"]: h["value"] for h in config["headers"][0]["headers"]}[
        "Content-Security-Policy"]
    assert "font-src 'self'" in csp
    assert "googleapis" not in csp and "gstatic" not in csp


def test_stylesheet_carries_both_themes_and_the_parent_action_colour():
    # UNVAR-74: Daylight by default, Night by the reader's system setting (the site has no
    # JavaScript, so no toggle), and safety orange as the one action colour in both.
    css = (SITE / "site.css").read_text(encoding="utf-8")
    assert "prefers-color-scheme: dark" in css
    assert "--signal-fill: #ec5308" in css and "--signal-fill: #ff6a1f" in css
    for old in ("#f59e0b", "Instrument Serif", "DM Sans", "Geist Mono"):
        assert old not in css, f"{old} is from the retired look"
    for rel in [*PAGES, NOT_FOUND]:
        text = (SITE / rel).read_text(encoding="utf-8")
        assert 'media="(prefers-color-scheme: dark)"' in text, f"{rel}: no Night theme-color"


class _Logo(HTMLParser):
    """The header lockup: the logo link's attributes and the tags inside it, in order."""

    def __init__(self) -> None:
        super().__init__()
        self.link: dict[str, str] | None = None
        self.inside: list[tuple[str, dict[str, str]]] = []
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self._depth:
            self.inside.append((tag, a))
            if tag != "img":
                self._depth += 1
        elif tag == "a" and "logo" in a.get("class", "").split() and self.link is None:
            self.link, self._depth = a, 1

    def handle_endtag(self, tag):
        if self._depth:
            self._depth -= 1


@pytest.mark.parametrize("rel", [*PAGES, NOT_FOUND])
def test_header_lockup_shows_the_mark_beside_the_name(rel):
    # UNVAR-205: the mark, first in the lockup and hidden from assistive technology; the
    # link's accessible name and the visible name stay as they were.
    logo = _Logo()
    logo.feed((SITE / rel).read_text(encoding="utf-8"))
    assert logo.link and logo.link["aria-label"] == "Unvarnish, by Bonham Technologies", rel
    tag, mark = logo.inside[0]
    assert tag == "img" and mark["class"] == "logo-mark" and mark["src"] == "/favicon.svg", rel
    assert mark["alt"] == "" and mark["aria-hidden"] == "true", rel
    assert mark["width"] == mark["height"] == "18", rel
    assert [t for t, _ in logo.inside[1:]] == ["b", "span"], rel


def test_the_mark_replaces_the_accent_square_and_has_an_edge_at_night():
    css = (SITE / "site.css").read_text(encoding="utf-8")
    assert ".logo::before" not in css
    dark = css[css.index("@media (prefers-color-scheme: dark)"):]
    dark = dark[:dark.index("\n}\n")]
    assert re.search(r"\.logo-mark\s*\{[^}]*outline:\s*1px solid var\(--line-strong\)", dark)
    light = css.replace(dark, "")
    assert re.search(r"\.logo-mark\s*\{[^}]*width:\s*18px", light)
    assert "outline" not in re.search(r"\.logo-mark\s*\{[^}]*\}", light).group(0)


def test_the_icon_source_is_not_served():
    # The generator's source and lock live in site/brand/ beside the icons; only the
    # generated files are part of the site.
    ignored = (SITE / ".vercelignore").read_text(encoding="utf-8").split()
    assert "brand/" in ignored


def test_the_home_page_names_this_weeks_features():
    """UNVAR-118: the leadership brief, the CycloneDX SBOM, KEV and EPSS exploit data, the
    AI-usage record and hidden-text detection are named on the home page."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    for term in ("leadership brief", "CycloneDX", "KEV", "EPSS", "ai_usage", "hidden_text"):
        assert term in html, term


def test_the_home_page_names_doctor_selftest_verdicts_and_the_newer_checks():
    """UNVAR-148: the air-gapped preflight, the model self-test, the candidate verdicts, file
    names in hidden_text and CI pipelines in deployment_exposure are named on the home page."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    text = re.sub(r"<[^>]+>", "", html)
    for term in ("unvarnish doctor", "model selftest", "verdict"):
        assert term in text, term

    def row(scanner: str) -> str:
        m = re.search(rf"<tr><td><code>{scanner}</code></td><td>(.*?)</td></tr>", html, re.S)
        assert m, scanner
        return m.group(1)

    assert "file and directory names" in row("hidden_text")
    assert "GitHub Actions" in row("deployment_exposure")
    assert ".gitlab-ci.yml" in row("deployment_exposure")


def _text(fragment: str) -> str:
    return " ".join(re.sub(r"<[^>]+>", "", fragment).split())


def test_home_page_title_and_description_carry_the_search_terms():
    """UNVAR-162: the title and the line under the H1 say what people search for (code
    review, AI-generated and internal tools), and the description fits a search result."""
    source = (SITE / "index.html").read_text(encoding="utf-8")
    page = _parse("index.html")
    title = _text(html.unescape(re.search(r"<title>(.*?)</title>", source, re.S).group(1)))
    assert 50 <= len(title) <= 60, title
    assert "code review" in title.lower() and "ai-generated" in title.lower(), title
    description = page.meta["description"]
    assert len(description) <= 155, len(description)
    assert "code review" in description.lower() and "offline" in description.lower()
    assert page.meta["og:title"] == title and page.meta["twitter:title"] == title
    lede = _text(re.search(r'<p class="lede">(.*?)</p>', source, re.S).group(1))
    assert "code review for ai-generated and internal tools" in lede.lower(), lede
    # The H1 stays: og-image.png renders the same tagline.
    assert "<em>unvarnished</em> truth about internally built software" in source


def test_home_page_software_application_data_is_complete():
    """UNVAR-163: the SoftwareApplication JSON-LD names the version, price, download, licence,
    image and repository, and its version cannot drift from the one pyproject.toml ships."""
    source = (SITE / "index.html").read_text(encoding="utf-8")
    blocks = re.findall(
        r'<script type="application/ld\+json">(.*?)</script>', source, re.S
    )
    assert len(blocks) == 1
    page = _parse("index.html")
    # The parser counts every inline script, however its attributes are written.
    assert page.inline_scripts == ["application/ld+json"]
    data = json.loads(blocks[0])
    assert data["@type"] == "SoftwareApplication"
    assert data["url"] == f"{SITE_URL}/"
    # The keys the block carried before UNVAR-163 stay.
    assert data["@context"] == "https://schema.org"
    for key in ("name", "applicationCategory", "operatingSystem", "description"):
        assert data.get(key), f"the JSON-LD lost {key}"
    assert data.get("publisher", {}).get("@type") == "Organization"
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    assert data.get("softwareVersion") == version, (
        f"set softwareVersion in site/index.html to {version} "
        "(every release PR edits it; see site/README.md)"
    )
    assert data.get("offers") == {"@type": "Offer", "price": "0", "priceCurrency": "USD"}
    assert data.get("downloadUrl") == (
        "https://github.com/Bonham-Technologies/unvarnish/releases/latest"
    )
    assert pyproject["project"]["license"] == "Apache-2.0"
    assert data.get("license") == "https://www.apache.org/licenses/LICENSE-2.0"
    assert data.get("image") == page.meta["og:image"]
    assert (SITE / urlparse(data["image"]).path.lstrip("/")).is_file()
    assert "https://github.com/Bonham-Technologies/unvarnish" in data.get("sameAs", [])


def test_the_site_readme_names_each_file_and_section_once():
    """An old merge left both sides of a table and of a heading (UNVAR-252)."""
    text = (SITE / "README.md").read_text(encoding="utf-8")
    table = text.split("\n|---|---|\n", 1)[1].split("\n## ", 1)[0].strip()
    rows = table.split("\n")
    assert all(row.startswith("| `") for row in rows), "the files table is broken in two"
    files = [name for row in rows for name in re.findall(r"`([^`]+)`", row.split(" | ")[0])]
    assert len(files) == len(set(files)), files
    headings = [re.sub(r" \(UNVAR-.*", "", h) for h in re.findall(r"(?m)^## (.+)$", text)]
    assert len(headings) == len(set(headings)), headings
