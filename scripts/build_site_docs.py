"""Build unvarnish.tech/docs/ from the user docs in the repository (UNVAR-165).

The site has no build step, so the pages are generated here and committed under site/docs/.
Each page is a list of named sections from README.md, docs/site-kit.md, docs/operations.md
and docs/faq.md (the manifest, PAGES below); the same files ship in every release's sdist
and in the air-gapped site kit, so there is one source. Internal docs (decisions,
known issues, plans, research, autopilot rules) are never sources.

    uv run python scripts/build_site_docs.py           # rewrite site/docs/ and the sitemap
    uv run python scripts/build_site_docs.py --check   # exit 1 if either is stale

Markdown is rendered with markdown-it-py (pinned in the dev group): CommonMark plus tables,
raw HTML escaped, and links markdown-it does not trust (javascript:, data: and the like)
left as text. A link to a section published on a docs page goes to that page; any other
relative link or anchor goes to the file on GitHub.

It also writes site/sitemap.xml (UNVAR-170, UNVAR-204): the hand-written pages in WRITTEN,
then the docs pages, each with a <lastmod>. A page's date is the day this script first saw
its current <main> content, kept with a sha256 of that content in scripts/site_lastmod.json
(the lock, outside site/): a run gives a page today's UTC date only where its hash changed,
so the head, the header and the footer move no date, and neither does the docs nav, which
sits inside <main> but changes on every docs page when one is added. `--check` never reads
the clock: it fails when a hash in the lock is stale, a date in it is not a real day or the
sitemap differs from the lock. A run dates a page whose lock date is malformed today.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import posixpath
import re
import sys
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from urllib.parse import urlsplit

from markdown_it import MarkdownIt
from markdown_it.token import Token

REPO = Path(__file__).resolve().parents[1]
SITE_URL = "https://unvarnish.tech"
REPO_URL = "https://github.com/Bonham-Technologies/unvarnish"
BLOB = f"{REPO_URL}/blob/main/"
ALL = "all"  # Section.keep: every subsection
SITE_DIR = REPO / "site"
LOCK = REPO / "scripts" / "site_lastmod.json"
# The hand-written pages in the sitemap, in its order, before the docs pages. The raw demo
# report files are not here: they are served noindex (UNVAR-160).
WRITTEN = ("index.html", "demo/index.html", "case-study/escapesuite/index.html")


@dataclass(frozen=True)
class Section:
    """One heading of a source file and what it brings along.

    heading None is the file itself: the text under its title (which is never published,
    since each page has its own). keep names the subsections published with it: ALL, a
    tuple of their headings, or () for the section's own text only.
    """

    file: str
    heading: str | None
    keep: str | tuple[str, ...] = ()


@dataclass(frozen=True)
class Page:
    slug: str
    title: str
    description: str  # the meta description and the lede, 120 to 160 characters
    summary: str  # the line under the page's name on /docs/
    sections: tuple[Section, ...]


PAGES: tuple[Page, ...] = (
    Page(
        "install",
        "Install",
        "Install Unvarnish with uv or build its Docker image, fetch the data it reads offline, "
        "and check the machine is ready with unvarnish doctor.",
        "Requirements, uv and Docker installs, and the data to fetch while online.",
        (Section("README.md", "Install"), Section("README.md", "Docker")),
    ),
    Page(
        "offline",
        "Offline and air-gapped install",
        "Run Unvarnish where there is no internet: build the site kit, check it before you "
        "travel, load the image and point it at the client's own model server.",
        "The site kit runbook and the checklist to run before you travel.",
        (Section("docs/site-kit.md", None, ALL),
         Section("docs/operations.md", "Before you travel")),
    ),
    Page(
        "quickstart",
        "Quickstart",
        "A first Unvarnish run on a tool: create an engagement, add the tool from a repository "
        "or a folder, run the pipeline and open the findings it wrote.",
        "A first run on a tool, and where each file of an engagement lands.",
        (Section("README.md", "Use"), Section("README.md", "Layout of an engagement")),
    ),
    Page(
        "configuration",
        "Configuration",
        "Configure Unvarnish in engagement.yaml: an Anthropic or OpenAI-compatible model, keys, "
        "token budgets, report tone and templates, and on-prem model servers.",
        "Models and keys, budgets, tone and templates, and on-prem model servers.",
        (Section("README.md", "Model configuration"),
         Section("README.md", "Tone and templates"),
         Section("README.md", "Model phases and cost"),
         Section("docs/operations.md", "On-prem and local models")),
    ),
    Page(
        "export",
        "Export formats",
        "Export Unvarnish's documents to Word, HTML and PDF, its findings to SARIF and CSV for "
        "code scanning and issue trackers, and a CycloneDX SBOM for each tool.",
        "The documents it writes, and Word, HTML, PDF, SARIF, CSV and CycloneDX exports.",
        (Section("README.md", "Documents"),
         Section("README.md", "Exporting",
                 ("Findings for GitHub code scanning and issue trackers", "An SBOM per tool"))),
    ),
    Page(
        "faq",
        "FAQ",
        "Common questions about Unvarnish: what leaves your machine, which models it can use, "
        "running air-gapped, what a run costs, Windows, accuracy and its licence.",
        "What leaves your machine, models, air gaps, cost, Windows, accuracy and licence.",
        (Section("docs/faq.md", None, ALL),),
    ),
)

INDEX_TITLE = "Unvarnish docs"
INDEX_DESCRIPTION = (
    "Documentation for Unvarnish: install it, run it offline or air-gapped, a first run on a "
    "tool, configuration, export formats and answers to common questions."
)


def source_files() -> list[str]:
    """Every file the pages are built from, repository-relative."""
    return sorted({s.file for page in PAGES for s in page.sections})


# ---------------------------------------------------------------- Markdown


def _markdown() -> MarkdownIt:
    # html=False: raw HTML in a source is shown as text, never passed through.
    return MarkdownIt("commonmark", {"html": False}).enable("table")


class Slugger:
    """GitHub's heading ids: lower case, punctuation dropped, spaces to hyphens, and a
    repeated id numbered -1, -2 in order."""

    def __init__(self, taken: set[str] | None = None) -> None:
        self.seen: dict[str, int] = {}
        for slug in taken or ():
            self.seen[slug] = 0

    def __call__(self, text: str) -> str:
        base = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
        slug = base
        while slug in self.seen:
            self.seen[base] = self.seen.get(base, 0) + 1
            slug = f"{base}-{self.seen[base]}"
        self.seen[slug] = 0
        return slug


@dataclass
class _Node:
    title: str | None
    slug: str | None
    level: int
    start: int  # first line, the heading's own
    body: int  # first line after the heading
    end: int  # first line after the section
    children: list[_Node]


def _heading_text(inline: Token) -> str:
    return "".join(c.content for c in inline.children or () if c.type in ("text", "code_inline"))


_FILES: dict[str, tuple[list[str], _Node]] = {}


def _read(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{rel}: not valid UTF-8 (byte {exc.start})") from None


def _outline(file: str) -> tuple[list[str], _Node]:
    """A source file's lines and its heading tree; the root is the file under its title."""
    if file not in _FILES:
        text = _read(REPO, file)
        lines = text.splitlines(keepends=True)
        tokens = _markdown().parse(text)
        slug = Slugger()
        flat: list[_Node] = []
        for i, tok in enumerate(tokens):
            if tok.type == "heading_open" and tok.level == 0 and tok.map:
                title = _heading_text(tokens[i + 1])
                flat.append(_Node(title, slug(title), int(tok.tag[1]), tok.map[0], tok.map[1],
                                  len(lines), []))
        if not flat or flat[0].level != 1:
            raise ValueError(f"{file}: the first heading must be the file's # title")
        root = flat[0]
        stack = [root]
        for node in flat[1:]:
            if node.level == 1:
                raise ValueError(f"{file}: a second # title, {node.title!r}")
            while stack[-1].level >= node.level:
                stack.pop().end = node.start
            stack[-1].children.append(node)
            stack.append(node)
        _FILES[file] = (lines, root)
    return _FILES[file]


def _walk(node: _Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _find(file: str, heading: str | None) -> _Node:
    root = _outline(file)[1]
    if heading is None:
        return root
    found = [n for n in _walk(root) if n is not root and n.title == heading]
    if len(found) != 1:
        raise ValueError(f"{file}: {len(found)} headings named {heading!r}; expected one")
    return found[0]


def select(section: Section) -> tuple[str, list[_Node]]:
    """The Markdown a section publishes, and the headings in it, in order."""
    lines, _ = _outline(section.file)
    node = _find(section.file, section.heading)
    root = node is _outline(section.file)[1]
    own_end = node.children[0].start if node.children else node.end
    parts = [] if root else lines[node.start:node.body]
    parts += lines[node.body:own_end]
    headings = [] if root else [node]
    if section.keep == ALL:
        kept = node.children
    else:
        names = [c.title for c in node.children]
        missing = [k for k in section.keep if k not in names]
        if missing:
            raise ValueError(f"{section.file}: {node.title!r} has no subsection {missing}")
        kept = [c for c in node.children if c.title in section.keep]
    for child in kept:
        parts += lines[child.start:child.end]
        headings += list(_walk(child))
    if not "".join(parts).endswith("\n"):
        parts.append("\n")
    return "".join(parts), headings


@dataclass(frozen=True)
class _Target:
    page: str
    anchor: str


class _Site:
    """Where each published section landed, so links can follow it."""

    def __init__(self) -> None:
        self.anchors: dict[tuple[str, str], _Target] = {}
        self.files: dict[str, str] = {}  # a file published whole -> its page
        self.ids: dict[str, dict[int, str]] = {}  # page -> id(node) -> page id
        for page in PAGES:
            slug = Slugger({"main", "top"})
            ids = self.ids.setdefault(page.slug, {})
            for section in page.sections:
                if section.heading is None and section.keep == ALL:
                    self.files[section.file] = page.slug
                for node in select(section)[1]:
                    ids[id(node)] = slug(node.slug or "")
                    self.anchors[(section.file, node.slug or "")] = _Target(page.slug,
                                                                            ids[id(node)])

    def href(self, href: str, source: str, page: str) -> str:
        parts = urlsplit(href)
        if parts.scheme or parts.netloc:
            if parts.scheme not in ("http", "https", "mailto"):
                raise ValueError(f"{source}: link with scheme {parts.scheme!r}: {href}")
            return href
        if parts.path:
            if parts.path.startswith("/"):
                raise ValueError(f"{source}: link with an absolute path: {href}")
            path = posixpath.normpath(posixpath.join(posixpath.dirname(source), parts.path))
            if path.startswith("../") or path == "..":
                raise ValueError(f"{source}: link outside the repository: {href}")
        else:
            path = source
        anchor = parts.fragment
        if anchor and path.endswith(".md") and (REPO / path).is_file():
            known = {n.slug for n in _walk(_outline(path)[1])}
            if anchor not in known:
                raise ValueError(f"{source}: link to a missing section: {path}#{anchor}")
        if anchor and (path, anchor) in self.anchors:
            target = self.anchors[(path, anchor)]
            if target.page == page:
                return f"#{target.anchor}"
            return f"/docs/{target.page}/#{target.anchor}"
        if not anchor and path in self.files:
            return f"/docs/{self.files[path]}/"
        if not (REPO / path).exists():
            raise ValueError(f"{source}: link to a missing file: {href}")
        return BLOB + path + (f"#{anchor}" if anchor else "")


_SITE: _Site | None = None


def _site() -> _Site:
    global _SITE
    if _SITE is None:
        _SITE = _Site()
    return _SITE


def _render(markdown: str, source: str, page: str, ids: list[str], shift: int) -> str:
    md = _markdown()
    tokens = md.parse(markdown)
    headings = iter(ids)
    for tok in tokens:
        if tok.type in ("heading_open", "heading_close"):
            tok.tag = f"h{min(6, int(tok.tag[1]) + shift)}"
            if tok.type == "heading_open" and tok.level == 0:
                anchor = next(headings, None)
                if anchor:
                    tok.attrSet("id", anchor)
        if tok.type == "inline":
            for child in tok.children or ():
                if child.type == "image":
                    raise ValueError(
                        f"{source}: images are not published: {child.attrGet('src')}")
                if child.type == "link_open":
                    child.attrSet("href", _site().href(str(child.attrGet("href")), source, page))
    out = md.renderer.render(tokens, md.options, {})
    # Wide tables scroll on their own on a phone, as the home page's scanner table does.
    out = out.replace("<table>", '<div class="table-wrap">\n<table>')
    return out.replace("</table>", "</table>\n</div>")


def render_fragment(markdown: str, source: str, page: str) -> str:
    """Render Markdown as if it stood in `source` on docs page `page` (for tests)."""
    return _render(markdown, source, page, [], 0)


def _page_body(page: Page) -> str:
    site = _site()
    chunks = [(section, *select(section)) for section in page.sections]
    levels = [n.level for _, _, nodes in chunks for n in nodes]
    shift = 2 - min(levels) if levels else 0  # the page's top source heading becomes h2
    out = []
    for section, markdown, nodes in chunks:
        ids = [site.ids[page.slug][id(n)] for n in nodes]
        out.append(_render(markdown, section.file, page.slug, ids, shift))
    return "".join(out)


# ---------------------------------------------------------------- HTML

NAV = (("/#finds", "What it finds"), ("/#how", "How it works"), ("/#run", "Run it"),
       ("/demo/", "Demo"), ("/case-study/escapesuite/", "Case study"), ("/docs/", "Docs"))


def _head(title: str, description: str, url: str, sources: list[str]) -> str:
    t, d = html.escape(title), html.escape(description)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <!-- Generated by scripts/build_site_docs.py from {", ".join(sources)}.
         Edit the Markdown and run the script again; never edit this file by hand. -->
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{t}</title>
    <meta name="description" content="{d}">
    <meta name="theme-color" content="#f3f0e8" media="(prefers-color-scheme: light)">
    <meta name="theme-color" content="#0f1113" media="(prefers-color-scheme: dark)">
    <link rel="canonical" href="{url}">
    <link rel="icon" href="/favicon.ico" sizes="32x32">
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <link rel="manifest" href="/site.webmanifest">
    <meta property="og:title" content="{t}">
    <meta property="og:description" content="{d}">
    <meta property="og:type" content="article">
    <meta property="og:url" content="{url}">
    <meta property="og:image" content="{SITE_URL}/og-image.png">
    <meta property="og:image:width" content="1200">
    <meta property="og:image:height" content="630">
    <meta property="og:image:alt" content="Unvarnish: the unvarnished truth about internally built software">
    <meta property="og:site_name" content="Unvarnish">
    <meta name="twitter:card" content="summary_large_image">
    <link rel="preload" href="/fonts/archivo-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="stylesheet" href="/site.css">
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
"""  # noqa: E501


def _header(current: str) -> str:
    items = []
    for href, label in NAV:
        mark = f' aria-current="{current}"' if href == "/docs/" else ""
        items.append(f'                <li><a href="{href}"{mark}>{label}</a></li>')
    links = "\n".join(items)
    return f"""
<header class="top">
    <div class="container bar">
        <a class="logo" href="/" aria-label="Unvarnish, by Bonham Technologies"><img class="logo-mark" src="/favicon.svg" alt="" aria-hidden="true" width="18" height="18"><b>UNVARNISH</b><span>by Bonham Technologies</span></a>
        <nav aria-label="Main">
            <ul class="nav-links">
{links}
            </ul>
        </nav>
    </div>
</header>
"""  # noqa: E501


FOOTER = f"""
<footer class="foot">
    <div class="container foot-bar">
        <p>© 2026 Bonham Technologies, LLC</p>
        <p><a href="/docs/">Docs</a> · <a href="{REPO_URL}">GitHub</a> · <a href="https://bonham.tech/">bonham.tech</a></p>
    </div>
    <p class="container foot-more">More from Bonham Technologies: <a href="https://corelata.tech/">Corelata</a> · <a href="https://coglossa.tech/">Coglossa</a> · <a href="https://escapesuite.tech/">ESCAPE Suite</a></p>
</footer>
</body>
</html>
"""  # noqa: E501


def _docs_nav(current: str) -> str:
    items = []
    for page in PAGES:
        mark = ' aria-current="page"' if page.slug == current else ""
        items.append(f'                    <li><a href="/docs/{page.slug}/"{mark}>'
                     f"{html.escape(page.title)}</a></li>")
    return "\n".join(items)


def _sources_note(files: list[str]) -> str:
    names = ", ".join(f"<code>{html.escape(f)}</code>" for f in files)
    return (f'<p class="note doc-source">Built from {names} in the '
            f'<a href="{REPO_URL}">repository</a>. The same files ship with every release and '
            "in the air-gapped site kit, for machines that cannot reach this site.</p>")


def page_html(page: Page) -> str:
    files = list(dict.fromkeys(s.file for s in page.sections))
    url = f"{SITE_URL}/docs/{page.slug}/"
    return (_head(f"{page.title} | Unvarnish docs", page.description, url, files)
            + _header("true") + f"""
<main id="main">
    <section class="page-head">
        <div class="container">
            <p class="eyebrow"><a href="/docs/">Docs</a></p>
            <h1>{html.escape(page.title)}</h1>
            <p class="lede">{html.escape(page.description)}</p>
        </div>
    </section>

    <section class="section docs">
        <div class="container docs-layout">
            <nav class="docs-nav" aria-label="Docs">
                <ul>
{_docs_nav(page.slug)}
                </ul>
            </nav>
            <article class="doc">
{_page_body(page)}{_sources_note(files)}
            </article>
        </div>
    </section>
</main>
""" + FOOTER)


def index_html() -> str:
    cards = "\n".join(
        f"""                <div class="card">
                    <h2><a href="/docs/{p.slug}/">{html.escape(p.title)}</a></h2>
                    <p>{html.escape(p.summary)}</p>
                </div>""" for p in PAGES)
    return (_head(INDEX_TITLE, INDEX_DESCRIPTION, f"{SITE_URL}/docs/", source_files())
            + _header("page") + f"""
<main id="main">
    <section class="page-head">
        <div class="container">
            <p class="eyebrow">Docs</p>
            <h1>Unvarnish docs</h1>
            <p class="lede">How to install Unvarnish, run it on a tool, online or with no
                internet at all, configure its models and export what it writes.</p>
        </div>
    </section>

    <section class="section">
        <div class="container">
            <div class="grid two docs-index">
{cards}
            </div>
            <p class="note docs-index-note">These pages are built from the Markdown in the
                <a href="{REPO_URL}">repository</a>. The same files ship with every release and
                in the air-gapped site kit, for machines that cannot reach this site.</p>
        </div>
    </section>
</main>
""" + FOOTER)


def build() -> dict[str, str]:
    """Every file under site/docs/, by its path relative to site/."""
    files = {"docs/index.html": index_html()}
    for page in PAGES:
        files[f"docs/{page.slug}/index.html"] = page_html(page)
    return files


# ---------------------------------------------------------------- Sitemap

_MAIN = re.compile(r"<main\b[^>]*>(.*?)</main>", re.S)
_DOCS_NAV = re.compile(r'<nav class="docs-nav"[^>]*>.*?</nav>', re.S)


def main_hash(page: str) -> str:
    """The sha256 of a page's <main>, without the docs nav and with whitespace collapsed, so
    only a change to what the page says gives it a new <lastmod>."""
    found = _MAIN.search(page)
    if not found:
        raise ValueError("the page has no <main>")
    content = " ".join(_DOCS_NAV.sub("", found[1]).split())
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _url_path(rel: str) -> str:
    return "/" + rel.removesuffix("index.html")


def sitemap_pages(site: Path, docs: dict[str, str]) -> dict[str, tuple[str, str]]:
    """Each sitemap page's URL path -> (its file under site/, its HTML), in sitemap order.
    A hand-written page that is missing is left out; the docs pages are `docs`, as built."""
    pages = {}
    for rel in WRITTEN:
        if (site / rel).is_file():
            pages[_url_path(rel)] = (rel, _read(site, rel))
    for rel, text in docs.items():
        pages[_url_path(rel)] = (rel, text)
    return pages


def render_sitemap(dates: dict[str, str]) -> str:
    urls = "".join(f"  <url><loc>{SITE_URL}{path}</loc><lastmod>{day}</lastmod></url>\n"
                   for path, day in dates.items())
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{urls}</urlset>\n")


def render_lock(lock: dict[str, dict[str, str]]) -> str:
    """One page per line, sorted, so two pull requests touching different pages merge."""
    lines = [f"  {json.dumps(path)}: {json.dumps(lock[path], sort_keys=True)}"
             for path in sorted(lock)]
    return "{\n" + ",\n".join(lines) + "\n}\n"


def _read_lock(path: Path) -> dict[str, dict[str, str]]:
    """The lock, or {} if there is none. ValueError if it is not a JSON object of objects,
    which is what a merge conflict in it leaves."""
    if not path.is_file():
        return {}
    try:
        lock = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"it is not valid JSON ({exc})") from None
    if not isinstance(lock, dict) or not all(isinstance(v, dict) for v in lock.values()):
        raise ValueError('each entry must be "<path>": {"date": ..., "sha256": ...}')
    return lock


def _is_day(value: object) -> bool:
    """A real calendar day written YYYY-MM-DD: 2026-13-45 is not one, and neither is 20261201,
    which date.fromisoformat also reads."""
    try:
        return isinstance(value, str) and date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _hashes(pages: dict[str, tuple[str, str]]) -> dict[str, str]:
    out = {}
    for path, (rel, text) in pages.items():
        try:
            out[path] = main_hash(text)
        except ValueError as exc:
            raise ValueError(f"{rel}: {exc}") from None
    return out


def _shown(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return str(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if the committed pages or the sitemap differ from what "
                             "the sources produce")
    parser.add_argument("--site", type=Path, default=SITE_DIR, help=argparse.SUPPRESS)
    # Tests only: another lock (a --site other than site/ keeps its own, never the real one)
    # and another today, so no test touches the real lock or reads the clock.
    parser.add_argument("--lock", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--today", type=date.fromisoformat, default=None,
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    site: Path = args.site
    lock_path: Path = args.lock or (
        LOCK if site.resolve() == SITE_DIR else site / "site_lastmod.json")
    # The sources, the hand-written pages and the lock are all read before the first write, so
    # one that is wrong leaves the site and the lock as they were. Each message names its file.
    try:
        expected = build()
        pages = sitemap_pages(site, expected)
        hashes = _hashes(pages)
    except ValueError as exc:
        print(f"build_site_docs.py: {exc}", file=sys.stderr)
        return 1
    present = {p.relative_to(site).as_posix() for p in (site / "docs").rglob("*") if p.is_file()}
    try:
        lock = _read_lock(lock_path)
    except ValueError as exc:
        print(f"{_shown(lock_path)}: {exc}. After a merge conflict, keep either side of each "
              "conflicted line, then run `uv run python scripts/build_site_docs.py`, which "
              "dates any page whose <main> changed.", file=sys.stderr)
        return 1
    fresh = {path: lock[path] for path, digest in hashes.items()
             if path in lock and lock[path].get("sha256") == digest
             and _is_day(lock[path].get("date"))}
    if args.check:
        stale = sorted(
            [rel for rel, text in expected.items()
             if not (site / rel).is_file() or (site / rel).read_text(encoding="utf-8") != text]
            + [rel for rel in present if rel not in expected])
        dates = {path: lock.get(path, {}).get("date", "") for path in pages}
        sitemap = site / "sitemap.xml"
        if (not sitemap.is_file()
                or sitemap.read_text(encoding="utf-8") != render_sitemap(dates)):
            stale.append("sitemap.xml")
        shown = _shown(lock_path)
        for path, digest in hashes.items():
            if path in lock and not _is_day(lock[path].get("date")):
                stale.append(f"{shown}: {path} has the date {lock[path].get('date')!r}, not a "
                             "real YYYY-MM-DD date; rerun the script, which dates it today")
            if path not in lock or lock[path].get("sha256") != digest:
                stale.append(f"{shown}: {pages[path][0]} ({path}) has new <main> content "
                             "and needs its <lastmod> date")
        for path in sorted(set(lock) - set(pages)):
            stale.append(f"{shown}: {path} is no longer in the sitemap")
        if not stale and lock_path.read_text(encoding="utf-8") != render_lock(lock):
            stale.append(f"{shown}: not in the generator's layout")
        if stale:
            print("site/docs/ or site/sitemap.xml is out of date with what it is built from:",
                  file=sys.stderr)
            for rel in stale:
                print(f"  {rel}", file=sys.stderr)
            print("Run `uv run python scripts/build_site_docs.py` and commit site/docs/, "
                  f"site/sitemap.xml and {shown}. "
                  "A markdown-it-py version bump also means running it again, since the HTML "
                  "may change.", file=sys.stderr)
            return 1
        return 0
    today = (args.today or datetime.now(UTC).date()).isoformat()
    new_lock = {path: fresh.get(path) or {"date": today, "sha256": hashes[path]}
                for path in pages}
    for rel in present - expected.keys():
        (site / rel).unlink()
    for rel, text in expected.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(text, encoding="utf-8")
    for folder in sorted((site / "docs").rglob("*"), reverse=True):
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()
    (site / "sitemap.xml").write_text(
        render_sitemap({path: entry["date"] for path, entry in new_lock.items()}),
        encoding="utf-8")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(render_lock(new_lock), encoding="utf-8")
    dated = sorted(path for path in pages if path not in fresh)
    print(f"Wrote {len(expected)} pages under {site / 'docs'} and {site / 'sitemap.xml'}"
          + (f"; new <lastmod> {today} for {', '.join(dated)}" if dated else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
