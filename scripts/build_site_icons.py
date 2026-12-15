"""Generate unvarnish.tech's icons from its one source drawing (UNVAR-205).

The source is site/brand/unvarnish-mark.svg, the mark the owner approved on 2026-12-14. This
script writes, into site/: favicon.svg (the mark itself), favicon.ico (16, 32 and 48 px, each
drawn at its size), apple-touch-icon.png (180 px), icon-192.png, icon-512.png,
icon-maskable-512.png (the glyph scaled into the maskable safe zone on the full graphite
ground) and site.webmanifest. Raster icons are opaque: the bars' opacity is flattened onto
the graphite ground, so they come out as solid greys.

It also writes site/brand/icons.lock.json, the SHA-256 of the source and of every output.
`--check` exits 1 when the source or an output no longer matches the lock, an output is
missing, a manifest icon is missing or not its declared size, or a page under site/ lacks
one of the four icon links in its head.

    uv run python scripts/build_site_icons.py           # regenerate after editing the source
    uv run python scripts/build_site_icons.py --check   # exit 1 if anything is out of date

resvg-py renders the SVG and Pillow packs the PNG and ICO files; both are pinned exactly in
the dev group, and nothing here is served or loaded by the pages.
"""

import argparse
import hashlib
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import resvg_py
from PIL import Image

REPO = Path(__file__).resolve().parents[1]
SOURCE = "brand/unvarnish-mark.svg"
LOCK = "brand/icons.lock.json"
SVG_NS = "http://www.w3.org/2000/svg"
NAME = "Unvarnish"
DAYLIGHT_GROUND = "#f3f0e8"  # --bg-ground in site.css, the Daylight page ground
ICO_SIZES = (16, 32, 48)
PNGS = {"apple-touch-icon.png": 180, "icon-192.png": 192, "icon-512.png": 512}
MASKABLE = ("icon-maskable-512.png", 512)
# The W3C maskable safe zone is a centred circle of radius 40%; scaling the glyph to 80% about
# the centre puts its farthest corner at about 34.5% of the icon.
MASKABLE_SCALE = 0.8
TEXT_OUTPUTS = ("favicon.svg", "site.webmanifest")
OUTPUTS = ("favicon.svg", "favicon.ico", *PNGS, MASKABLE[0], "site.webmanifest")
# Every page's head carries exactly these (rel, href) links, with these extra attributes.
ICON_LINKS = {
    ("icon", "/favicon.ico"): {"sizes": "32x32"},
    ("icon", "/favicon.svg"): {"type": "image/svg+xml"},
    ("apple-touch-icon", "/apple-touch-icon.png"): {},
    ("manifest", "/site.webmanifest"): {},
}


def _digest(data: bytes, text: bool) -> str:
    if text:  # a checkout with CRLF line endings still matches
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _parse(svg: str) -> tuple[ET.Element, str]:
    """The drawing's root and its ground colour; fails loudly on anything unexpected."""
    root = ET.fromstring(svg)
    if root.tag != f"{{{SVG_NS}}}svg" or root.get("viewBox") != "0 0 512 512":
        raise SystemExit(f"{SOURCE}: expected a 512 x 512 SVG, got {root.tag}")
    first = root[0] if len(root) else None
    if first is None or first.tag != f"{{{SVG_NS}}}rect" or first.get("id") != "background":
        raise SystemExit(f"{SOURCE}: the first element must be rect#background")
    ground = first.get("fill", "")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", ground):
        raise SystemExit(f"{SOURCE}: rect#background needs a #rrggbb fill, got {ground!r}")
    return root, ground


def _rgb(colour: str) -> tuple[int, int, int]:
    return tuple(int(colour[i:i + 2], 16) for i in (1, 3, 5))


def _render(svg: str, size: int, ground: str) -> Image.Image:
    """The drawing at size x size, flattened onto its ground: opaque RGB."""
    png = resvg_py.svg_to_bytes(svg_string=svg, width=size, height=size)
    drawn = Image.open(io.BytesIO(bytes(png))).convert("RGBA")
    flat = Image.new("RGB", drawn.size, _rgb(ground))
    flat.paste(drawn, mask=drawn.getchannel("A"))
    return flat


def _maskable(root: ET.Element) -> str:
    """The drawing with everything but its ground scaled about the centre."""
    ET.register_namespace("", SVG_NS)
    copy = ET.fromstring(ET.tostring(root))
    group = ET.Element(f"{{{SVG_NS}}}g", {
        "transform": f"translate(256 256) scale({MASKABLE_SCALE}) translate(-256 -256)"})
    for child in list(copy)[1:]:
        copy.remove(child)
        group.append(child)
    copy.append(group)
    return ET.tostring(copy, encoding="unicode")


def _png(image: Image.Image) -> bytes:
    out = io.BytesIO()
    image.save(out, format="PNG")
    return out.getvalue()


def _favicon_svg(source: str) -> str:
    """The source as served: its comment lines dropped, line endings normalised."""
    lines = source.replace("\r\n", "\n").split("\n")
    return "\n".join(line for line in lines if not line.strip().startswith("<!--"))


def build(site: Path) -> dict[str, bytes]:
    """Every output, by its path relative to site/, rendered from the source."""
    source = (site / SOURCE).read_text(encoding="utf-8")
    root, ground = _parse(source)
    files: dict[str, bytes] = {"favicon.svg": _favicon_svg(source).encode("utf-8")}
    frames = [_render(source, size, ground) for size in ICO_SIZES]
    ico = io.BytesIO()
    frames[-1].save(ico, format="ICO", sizes=[(s, s) for s in ICO_SIZES],
                    append_images=frames[:-1])
    files["favicon.ico"] = ico.getvalue()
    for name, size in PNGS.items():
        files[name] = _png(_render(source, size, ground))
    name, size = MASKABLE
    files[name] = _png(_render(_maskable(root), size, ground))
    manifest = {
        "name": NAME,
        "short_name": NAME,
        "theme_color": ground,
        "background_color": DAYLIGHT_GROUND,
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": f"/{name}", "sizes": f"{size}x{size}", "type": "image/png",
             "purpose": "maskable"},
        ],
    }
    files["site.webmanifest"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    return files


def lock(site: Path, files: dict[str, bytes]) -> dict:
    return {
        "source": {SOURCE: _digest((site / SOURCE).read_bytes(), text=True)},
        "outputs": {name: _digest(data, text=name in TEXT_OUTPUTS)
                    for name, data in sorted(files.items())},
    }


class _HeadLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, str | None]] = []
        self._in_head = False

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self._in_head = True
        elif tag == "link" and self._in_head:
            self.links.append(dict(attrs))

    def handle_endtag(self, tag):
        if tag == "head":
            self._in_head = False


def _page_problems(site: Path) -> list[str]:
    problems = []
    for page in sorted(site.rglob("*.html")):
        parser = _HeadLinks()
        parser.feed(page.read_text(encoding="utf-8"))
        icons = [a for a in parser.links if a.get("rel") in ("icon", "apple-touch-icon",
                                                             "manifest")]
        found = {(a["rel"], a.get("href")): {k: v for k, v in a.items()
                                             if k not in ("rel", "href")} for a in icons}
        if found != ICON_LINKS or len(icons) != len(ICON_LINKS):
            rel = page.relative_to(site).as_posix()
            problems.append(f"{rel}: its head needs exactly the four icon links "
                            "(favicon.ico, favicon.svg, apple-touch-icon.png, site.webmanifest)")
    return problems


def _manifest_problems(site: Path) -> list[str]:
    path = site / "site.webmanifest"
    if not path.is_file():
        return []  # reported as a missing output
    try:
        icons = json.loads(path.read_text(encoding="utf-8")).get("icons", [])
    except ValueError:
        return ["site.webmanifest: not valid JSON"]
    problems = []
    for icon in icons:
        rel = str(icon.get("src", "")).lstrip("/")
        if not (site / rel).is_file():
            problems.append(f"{rel}: listed in site.webmanifest but missing")
            continue
        with Image.open(site / rel) as image:
            size = f"{image.width}x{image.height}"
        if size != icon.get("sizes"):
            problems.append(f"{rel}: site.webmanifest says {icon.get('sizes')}, the file is {size}")
    return problems


def check(site: Path) -> list[str]:
    problems = []
    try:
        stamp = json.loads((site / LOCK).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stamp = {"source": {}, "outputs": {}}
        problems.append(f"{LOCK}: missing or unreadable")
    if stamp["source"].get(SOURCE) != _digest((site / SOURCE).read_bytes(), text=True):
        problems.append(f"{SOURCE}: changed since the icons were generated")
    for name in OUTPUTS:
        path = site / name
        if not path.is_file():
            problems.append(f"{name}: missing")
        elif stamp["outputs"].get(name) != _digest(path.read_bytes(), text=name in TEXT_OUTPUTS):
            problems.append(f"{name}: differs from what was generated")
    return problems + _manifest_problems(site) + _page_problems(site)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if an icon, the manifest or a page's icon links are stale")
    parser.add_argument("--site", type=Path, default=REPO / "site", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    site: Path = args.site
    if args.check:
        problems = check(site)
        if problems:
            print("site/ icons are out of date with site/brand/unvarnish-mark.svg:",
                  file=sys.stderr)
            for problem in problems:
                print(f"  {problem}", file=sys.stderr)
            print("Run `uv run python scripts/build_site_icons.py` and commit site/; a page "
                  "missing an icon link needs the four links in its head.", file=sys.stderr)
            return 1
        return 0
    files = build(site)
    for name, data in files.items():
        (site / name).write_bytes(data)
    (site / LOCK).write_text(json.dumps(lock(site, files), indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(files)} icon files under {site} and {LOCK}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
