# unvarnish.tech

The product site: static HTML and one stylesheet, no build step and no JavaScript. Decided in
BORG-70: the site lives here in `site/`, deployed by its own Vercel project, and the demo at
launch is a recorded walkthrough plus static sample output, with no live model calls.

| File | What it is |
|---|---|
| `index.html` | The writeup: what Unvarnish finds, who it is for, how it works, how to run it, licence |
| `demo/index.html` | The walkthrough: a real run on OWASP NodeGoat, command by command |
| `demo/nodegoat-findings.{md,html,pdf}` | The findings document that run wrote, and its HTML and PDF exports, unedited |
| `docs/` | The user docs (UNVAR-165), generated from the repository's Markdown: never edit by hand (see Docs, below) |
| `../scripts/build_site_docs.py` | The generator for `docs/` and `sitemap.xml`, with its manifest of published sections |
| `site.css` | Styles, built on the Bonham Technologies design system (see Design, below) |
| `fonts/` | Archivo and IBM Plex Mono (Latin subsets), self-hosted, with their SIL Open Font Licence texts |
| `og-image.png` | Link-preview image (1200×630), drawn from the stripped-layers motif |
| `favicon.svg`, `favicon.ico`, `apple-touch-icon.png`, `icon-192.png`, `icon-512.png`, `icon-maskable-512.png`, `site.webmanifest` | The mark and its icons, generated from `brand/`: never edit by hand (see Mark, below) |
| `brand/` | The mark's one source drawing and the lock of what was generated from it; not served |
| `../scripts/build_site_icons.py` | The generator for the mark's icons and manifest |
| `404.html` | The not-found page Vercel serves, with status 404, for any path no file answers (see Not found, below) |
| `robots.txt`, `sitemap.xml` | Crawling: the sitemap lists the pages, with no hand-typed dates |
| `vercel.json` | Security headers and CSP, `noindex` on the raw demo report files, the `index.html` redirects, and the ignored-build step |

| `robots.txt`, `sitemap.xml` | Crawling: the sitemap is generated, with each page's computed `lastmod` (see Search, below) |
| `vercel.json` | Security headers and CSP, `noindex` on the raw demo report files, and the ignored-build step |
| `.vercelignore` | Keeps this README and `brand/` off the deployed site |

## Design (UNVAR-74)

The site follows the Bonham Technologies design system, the one bonham.tech uses: Daylight
and Night themes, Archivo for text and IBM Plex Mono for code and figures only, square
corners, hairlines in place of shadows, and safety orange (`--signal-fill`) as the one action
colour, on one primary button per view.

- **Themes.** Daylight is the default; Night follows the reader's system setting
  (`prefers-color-scheme`). There is no toggle, because the site has no JavaScript. Keep both
  token blocks at the top of `site.css` in step.
- **Unvarnish's own identity** (owner's choice, 2026-11-17): no accent colour at all.
  `--product-accent` is the ink itself, so the page is ink, paper and one orange button. The
  motif is "stripped layers": coats cut back one by one to a solid base, under the hero and
  in `og-image.png`. Use it once per page. The mark (below) is its own drawing of the idea.
- **The parent's own motifs stay on bonham.tech.** No mountains, ridgeline, contours or forest
  green here; those belong to the parent brand.
- **Fonts are self-hosted** and the CSP allows no font service (`font-src 'self'`), so the
  page makes no third-party request. Each family needs its licence text beside it.
- **Numbers** only where the order is real: the pipeline steps and the walkthrough.

`og-image.png` is a 1200×630 render of the lockup, the headline and the motif; redraw it if
the headline changes.

`tests/test_site.py` checks every internal link and anchor, the page metadata, the headers,
the sitemap, that the fonts are self-hosted and both themes are present, that the demo's
numbers match its report, and that no page links the GitHub
repository while `LICENSE` is still the proprietary notice.

## Mark (UNVAR-205)

The owner picked the mark on 2026-12-14: Unvarnish A, "Stripped layers", two fading bars
stripped back to a solid base, white on graphite (#16181a) with square corners. Its one
source is `brand/unvarnish-mark.svg`; every icon is generated from it:

    uv run python scripts/build_site_icons.py           # regenerate after editing the source
    uv run python scripts/build_site_icons.py --check   # exit 1 if anything is out of date

It writes `favicon.svg` (the mark itself), `favicon.ico` (16, 32 and 48 px, each drawn at its
size), `apple-touch-icon.png` (180 px), `icon-192.png`, `icon-512.png`, `icon-maskable-512.png`
(the glyph scaled to 80% so it sits inside the maskable safe zone) and `site.webmanifest`, and
stamps the SHA-256 of the source and of each output in `brand/icons.lock.json`. Raster icons
are opaque: the bars' opacity is flattened onto the graphite ground. `--check`, which
`tests/test_site_icons.py` runs, fails when the source or an icon no longer matches the lock,
when a manifest icon is missing or not its declared size, and when any page under `site/`
lacks one of these four links in its head:

    <link rel="icon" href="/favicon.ico" sizes="32x32">
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <link rel="manifest" href="/site.webmanifest">

The header lockup shows `favicon.svg` at 18 px beside the name, `alt=""` and
`aria-hidden="true"`, so the link's accessible name stays "Unvarnish, by Bonham Technologies".
The tile stays graphite in both themes; in Night it gets a 1 px outline in `--line-strong`,
since graphite on the Night ground is below 3:1. `og-image.png` still shows the older motif
drawing (out of scope for UNVAR-205).

## Guardrails (BORG-70, BORG-328)

- A change under `site/` merges once the reviewer and QC pass when it changes no visible text,
  or when QC reports `Claims: none`. A new or changed claim, brand or visual identity, pricing,
  legal or privacy terms and removals wait for the owner, and so does `vercel.json`, our
  hosting config. Autopilot never merges a PR from a fork or from anyone but the owner or
  Dependabot (`.claude/rules/autopilot.local.md`).
- `vercel.json` skips a deploy unless `site/` changed
  (`ignoreCommand: git diff --quiet HEAD^ HEAD -- .`, run from the project root `site/`).
- The Vercel project holds no secrets or environment variables, and the site needs none.

## Owner steps before it goes live

1. Create the Vercel project from `Bonham-Technologies/unvarnish` with **Root Directory**
   `site`, framework preset **Other**, no build command, output directory `.`.
2. Production branch `main` only; keep **Git Fork Protection** on.
3. Add `unvarnish.tech` (primary), `www.unvarnish.tech`, `unvarnish.com` and `www.unvarnish.com`
   to the project, the last three redirecting (308) to `unvarnish.tech`;
   set the DNS records Vercel shows at Porkbun, and turn on the registrar lock.
4. Confirm the Vercel plan: Hobby is for non-commercial use, so a product site likely needs
   Pro (about $20 a month per seat).
5. GitHub: require approval before workflows run for outside contributors; passkeys or 2FA on
   GitHub, Vercel and Porkbun.
6. After the first deploy, check that `https://unvarnish.tech/README.md` answers 404 with
   the site's own not-found page, not the README (`.vercelignore` keeps it off the site), and
   that the response headers match `vercel.json`.

## Since launch

The repository went public on 2026-11-18 (UNVAR-37). The licence section and both footers link
`https://github.com/Bonham-Technologies/unvarnish`, and
`test_every_page_links_the_public_repository` keeps it that way.

## Footer (UNVAR-164)

Every page's footer carries a second line, `More from Bonham Technologies:`, linking Corelata,
Coglossa and ESCAPE Suite (class `foot-more`). The docs pages take it from `FOOTER` in
`scripts/build_site_docs.py`; rerun that script after editing it. The raw demo export has no
footer. `test_footer_links_the_other_bonham_products` pins the three links and the footer's
external hosts.

## Search (UNVAR-160)

## Search (UNVAR-160, UNVAR-170, UNVAR-204)

The three report files in `demo/` are the run's output unedited: the `.md` and `.pdf`
duplicate the `.html`, and the `.html` has a generated title, no site header and links
copied from NodeGoat's own report. `vercel.json` serves the `.md` and `.pdf` with
`X-Robots-Tag: noindex` and the `.html` with `noindex, nofollow`, and `sitemap.xml` leaves
them out. The walkthrough at `/demo/` is the indexed page and links to all three.

## Not found and redirects (UNVAR-161)

Each page has one URL, the slash form. `trailingSlash: true` sends `/demo` to `/demo/` (308),
and two permanent redirects in `vercel.json` send `/index.html` to `/` and any
`/<dir>/index.html` to `/<dir>/`. Files that are not index pages (the demo report, the
sitemap, `robots.txt`, the icons) match no redirect. `vercel.json` has no rewrites or routes,
so a path no file answers still gets status 404, and Vercel serves `404.html` as its body:
`noindex`, no canonical, the usual header and footer, and links to the home page, the demo,
the docs and the repository. It is served at whatever depth the mistyped path was, so every
URL in it is root-absolute. `tests/test_site.py` checks the redirects against every
`index.html` under `site/` and checks the page; the status codes themselves are only visible
on a deploy:

    curl -sI https://unvarnish.tech/index.html        # 308, location: /
    curl -sI https://unvarnish.tech/demo/index.html   # 308, location: /demo/
    curl -sI https://unvarnish.tech/no-such-page/     # 404, the branded page

`sitemap.xml` is generated (UNVAR-170, UNVAR-204): `scripts/build_site_docs.py` writes the
written pages (`WRITTEN` in the script: home, `/demo/`, the case study) and then the docs
pages, each with a `<lastmod>`. Never type a date: a page's date is the UTC day the script
first saw its current `<main>` content, and `scripts/site_lastmod.json` keeps that date with a
sha256 of the content. The head, the header, the footer, the docs nav and whitespace are not
content, so changing them moves no date. A pull request that changes what a page says in
`<main>` reruns the script, which dates that page today:

    uv run python scripts/build_site_docs.py           # also rewrites sitemap.xml and the lock
    uv run python scripts/build_site_docs.py --check   # exit 1 if either is stale

`--check` never reads the clock: it fails when a page's `<main>` no longer matches its hash
in the lock, when the lock names a page the sitemap no longer has, or when `sitemap.xml`
differs from the lock. It cannot tell a hand-edited date in the lock from a computed one, so
never edit the lock by hand; after a merge conflict in it, keep either side of each
conflicted line and rerun the script. A new hand-written page goes into `WRITTEN`, with its own
canonical, title and description; `test_search_pages_stand_alone` checks every sitemap page
for those, for no `noindex`, and for the links that reach it from the home page.

## Docs (UNVAR-165)

`docs/` holds seven generated pages: an index, install, offline and air-gapped install,
quickstart, configuration, export formats and FAQ. `scripts/build_site_docs.py` builds them
from named sections of `README.md`, `docs/site-kit.md`, `docs/operations.md` and
`docs/faq.md` (its `PAGES` manifest), the same files every release's sdist and the site kit
carry. The site still has no build step: the output is committed.

    uv run python scripts/build_site_docs.py           # regenerate after editing a source
    uv run python scripts/build_site_docs.py --check   # exit 1 if docs/ or the sitemap is stale

`tests/test_site_docs.py` fails while the committed pages differ from what the sources
produce, so an edit to a published section of those files must regenerate `docs/` in the
same pull request; that pull request then changes `site/` and follows Guardrails above. A
markdown-it-py bump (pinned exactly in the dev group) also means regenerating. Internal
docs (`decisions.md`, `known-issues.md`, plans, research, autopilot rules) are never
sources; a published sentence that links one, or a section the site does not publish, links
the file on GitHub, and `test_every_page_links_the_public_repository` allows exactly those
deep links on docs pages. Each page's title, description and summary live in the manifest.

## Structured data and releases (UNVAR-163)

The `SoftwareApplication` JSON-LD in `index.html` carries `softwareVersion`, which must equal
`version` in `pyproject.toml`; `tests/test_site.py` fails otherwise and names the fix. So **every
release PR edits `site/index.html`** (set `softwareVersion` to the new version), which makes it a
`site/` PR and a Vercel deploy. The site shows the new version from that PR's merge, before the
tag workflow publishes the release; `downloadUrl` points at `/releases/latest`, which keeps
working in that window (it still serves the previous release). The gap is accepted. The block
stays valid JSON and the page's only inline script. Checking it against schema.org's validator
is manual; expect "valid" but no rich result, which also wants a rating or review.

## Refreshing the demo

The demo was recorded on 2026-12-23 with Unvarnish at `main` (45b1716), gitleaks 8.30.1 and
osv-scanner 2.7.1 on PATH (the versions the Dockerfile pins), pandoc 3.1.3 and WeasyPrint 70.0
from `docker/weasyprint.txt` (the image's, so the PDF is tagged) for the exports,
`UNVARNISH_EOL_DIR` pointing at a folder `unvarnish eol refresh` and `unvarnish vulndata refresh`
wrote that day, no model configured, and `scanners.dependencies.offline: false`:

    unvarnish eol refresh --dir "$UNVARNISH_EOL_DIR"
    unvarnish vulndata refresh --dir "$UNVARNISH_EOL_DIR"
    unvarnish init nodegoat-review --client "Demo client" --consultant "Unvarnish demo"
    cd nodegoat-review     # set scanners.dependencies.offline: false in engagement.yaml
    unvarnish add nodegoat --repo https://github.com/OWASP/NodeGoat.git
    unvarnish run
    unvarnish status
    unvarnish export --format html --format pdf --doc findings

Copy `tools/nodegoat/docs/findings.md` and the two exports into `demo/`, add the canonical
link and description lines after the author meta in `nodegoat-findings.html`'s head, then
the four icon links every page carries (see Mark; the export writes none of these), paste the new
terminal output and the report's summary, remediation outlook and first critical finding
into `demo/index.html`, and update the four numbers in `index.html`'s demo section;
`tests/test_site.py` fails until they match the report. It also fails when the scanner table
in `index.html` no longer lists exactly the registered scanners. Advisory counts grow as new
advisories are published, so a rerun will not reproduce these numbers exactly.

## Checking it locally

    python3 -m http.server -d site 8000

The 2026-11-06 checks (axe-core 4.10 and Lighthouse 12.6, desktop and an iPhone 13 viewport):
axe found no violations on either page, and Lighthouse scored accessibility 100 on both. The
exported findings HTML, published as produced, had axe findings that were the export's own:
links told apart by colour only (UNVAR-23), and no `main` landmark. The export has written a
`main` landmark since UNVAR-64, and the 2026-11-22 recording has it; axe has not been run on
that recording.
