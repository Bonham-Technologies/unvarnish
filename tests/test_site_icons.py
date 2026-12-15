"""unvarnish.tech's own mark (UNVAR-205): one source drawing, every icon generated from it by
scripts/build_site_icons.py, linked from every page, and a drift check that fails when an icon
is out of date with the source."""

import importlib.util
import io
import json
import shutil
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
GENERATOR = ROOT / "scripts" / "build_site_icons.py"
SOURCE = SITE / "brand" / "unvarnish-mark.svg"
SVG_NS = "{http://www.w3.org/2000/svg}"
GRAPHITE = (0x16, 0x18, 0x1A)
DAYLIGHT_GROUND = "#f3f0e8"
# The drawing the owner approved on 2026-12-14 (Unvarnish A, "Stripped layers"), as the
# ticket quotes it: (tag, attributes) in document order.
APPROVED = [
    ("rect", {"id": "background", "width": "512", "height": "512", "fill": "#16181a"}),
    ("path", {"fill": "#ffffff", "opacity": ".35", "d": "M96 104h176l-40 72H96z"}),
    ("path", {"fill": "#ffffff", "opacity": ".65", "d": "M96 208h256l-40 72H96z"}),
    ("path", {"id": "glyph", "fill": "#ffffff", "d": "M96 312h320v96H96z"}),
]
PNGS = {"apple-touch-icon.png": 180, "icon-192.png": 192, "icon-512.png": 512,
        "icon-maskable-512.png": 512}
ICON_LINKS = {
    ("icon", "/favicon.ico"): {"sizes": "32x32"},
    ("icon", "/favicon.svg"): {"type": "image/svg+xml"},
    ("apple-touch-icon", "/apple-touch-icon.png"): {},
    ("manifest", "/site.webmanifest"): {},
}

pytestmark = pytest.mark.skipif(not SITE.exists(), reason="needs the repository checkout")
Image = pytest.importorskip("PIL.Image")


def load_generator():
    spec = importlib.util.spec_from_file_location("build_site_icons", GENERATOR)
    assert spec and spec.loader, f"{GENERATOR} is missing"
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_site_icons"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gen():
    return load_generator()


def _drawing(path: Path) -> list[tuple[str, dict[str, str]]]:
    root = ET.parse(path).getroot()
    assert root.tag == f"{SVG_NS}svg"
    assert (root.get("width"), root.get("height"), root.get("viewBox")) == (
        "512", "512", "0 0 512 512")
    return [(child.tag.removeprefix(SVG_NS), dict(child.attrib)) for child in root]


def _image(name: str):
    return Image.open(io.BytesIO((SITE / name).read_bytes()))


def _copy_site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    shutil.copytree(SITE, site, ignore=shutil.ignore_patterns("fonts", "*.pdf"))
    return site


def test_the_source_is_the_approved_drawing():
    assert _drawing(SOURCE) == APPROVED
    text = SOURCE.read_text(encoding="utf-8")
    assert "metadata" not in text and "c2pa" not in text
    assert text.count("<!--") == 1, "the drawing plus one comment line"


def test_favicon_svg_is_the_mark_itself():
    assert _drawing(SITE / "favicon.svg") == APPROVED
    assert "<!--" not in (SITE / "favicon.svg").read_text(encoding="utf-8")


def test_committed_icons_match_the_lock(gen, capsys):
    assert gen.main(["--check"]) == 0, capsys.readouterr().err


def test_generator_renders_what_is_committed(gen):
    """Guards an edit to the generator: a fresh render matches the committed pixels within
    two levels (renderers differ by a level between machines, never by a shape)."""
    fresh = gen.build(SITE)
    assert set(fresh) == set(gen.OUTPUTS)
    for name in ("favicon.svg", "site.webmanifest"):
        assert fresh[name].decode("utf-8") == (SITE / name).read_text(encoding="utf-8"), name
    for name in PNGS:
        _assert_close(Image.open(io.BytesIO(fresh[name])), _image(name), name)
    new_ico, old_ico = Image.open(io.BytesIO(fresh["favicon.ico"])), _image("favicon.ico")
    for size in (16, 32, 48):
        _assert_close(new_ico.ico.getimage((size, size)), old_ico.ico.getimage((size, size)),
                      f"favicon.ico {size}")


def _assert_close(a, b, label):
    a, b = a.convert("RGB"), b.convert("RGB")
    assert a.size == b.size, label
    worst = max(abs(x - y) for x, y in zip(a.tobytes(), b.tobytes(), strict=True))
    assert worst <= 2, f"{label}: differs by {worst} levels"


def test_check_fails_when_the_source_changes(gen, tmp_path, capsys):
    site = _copy_site(tmp_path)
    source = site / "brand" / "unvarnish-mark.svg"
    source.write_text(source.read_text(encoding="utf-8").replace("M96 104h176", "M96 104h180"),
                      encoding="utf-8")
    assert gen.main(["--check", "--site", str(site)]) == 1
    err = capsys.readouterr().err
    assert "brand/unvarnish-mark.svg" in err and "build_site_icons.py" in err


def test_check_ignores_line_endings_in_text_files(gen, tmp_path, capsys):
    site = _copy_site(tmp_path)
    for rel in ("brand/unvarnish-mark.svg", "favicon.svg", "site.webmanifest"):
        path = site / rel
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert gen.main(["--check", "--site", str(site)]) == 0, capsys.readouterr().err


@pytest.mark.parametrize("name", ["favicon.ico", "icon-192.png", "favicon.svg",
                                  "site.webmanifest"])
def test_check_fails_when_an_icon_is_edited_or_missing(gen, tmp_path, capsys, name):
    site = _copy_site(tmp_path)
    (site / name).write_bytes((site / name).read_bytes() + b" ")
    assert gen.main(["--check", "--site", str(site)]) == 1
    assert name in capsys.readouterr().err
    (site / name).unlink()
    assert gen.main(["--check", "--site", str(site)]) == 1
    assert name in capsys.readouterr().err


def test_check_fails_when_a_page_misses_an_icon_link(gen, tmp_path, capsys):
    site = _copy_site(tmp_path)
    page = site / "demo" / "index.html"
    text = page.read_text(encoding="utf-8")
    page.write_text(text.replace('    <link rel="apple-touch-icon" href="/apple-touch-icon.png">\n',
                                 ""), encoding="utf-8")
    assert gen.main(["--check", "--site", str(site)]) == 1
    assert "demo/index.html" in capsys.readouterr().err


def test_check_fails_when_a_manifest_icon_is_the_wrong_size(gen, tmp_path, capsys):
    site = _copy_site(tmp_path)
    manifest = json.loads((site / "site.webmanifest").read_text(encoding="utf-8"))
    manifest["icons"][0]["sizes"] = "256x256"
    (site / "site.webmanifest").write_text(json.dumps(manifest), encoding="utf-8")
    assert gen.main(["--check", "--site", str(site)]) == 1
    assert manifest["icons"][0]["src"].lstrip("/") in capsys.readouterr().err


def test_generator_writes_every_icon_at_its_size(gen, tmp_path, capsys):
    site = tmp_path / "site"
    (site / "brand").mkdir(parents=True)
    shutil.copy(SOURCE, site / "brand" / SOURCE.name)
    assert gen.main(["--site", str(site)]) == 0
    for name, size in PNGS.items():
        assert Image.open(site / name).size == (size, size), name
    assert sorted(Image.open(site / "favicon.ico").ico.sizes()) == [(16, 16), (32, 32), (48, 48)]
    assert json.loads((site / "brand" / "icons.lock.json").read_text(encoding="utf-8"))


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.head: list[dict[str, str]] = []
        self.body: list[dict[str, str]] = []
        self._in_head = False

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self._in_head = True
        if tag == "link":
            (self.head if self._in_head else self.body).append(dict(attrs))

    def handle_endtag(self, tag):
        if tag == "head":
            self._in_head = False


@pytest.mark.parametrize("rel", sorted(p.relative_to(SITE).as_posix()
                                       for p in SITE.rglob("*.html")))
def test_every_page_links_the_icons_in_its_head(rel):
    parser = _Links()
    parser.feed((SITE / rel).read_text(encoding="utf-8"))
    icons = [a for a in parser.head
             if a.get("rel") in ("icon", "apple-touch-icon", "manifest")]
    found = {(a["rel"], a["href"]): {k: v for k, v in a.items() if k not in ("rel", "href")}
             for a in icons}
    assert found == ICON_LINKS and len(icons) == len(ICON_LINKS), rel
    assert not [a for a in parser.body if a.get("rel") in ("icon", "manifest")], rel


def test_manifest_lists_the_icons_with_the_brand_colours():
    manifest = json.loads((SITE / "site.webmanifest").read_text(encoding="utf-8"))
    assert set(manifest) == {"name", "short_name", "theme_color", "background_color", "icons"}
    assert manifest["name"] == manifest["short_name"] == "Unvarnish"
    assert manifest["theme_color"] == "#16181a"
    assert manifest["background_color"] == DAYLIGHT_GROUND
    css = (SITE / "site.css").read_text(encoding="utf-8")
    assert f"--bg-ground: {DAYLIGHT_GROUND};" in css, "the Daylight page ground"
    declared = {}
    for icon in manifest["icons"]:
        assert icon["type"] == "image/png"
        declared[icon["src"].lstrip("/")] = icon
        width, height = (int(n) for n in icon["sizes"].split("x"))
        assert _image(icon["src"].lstrip("/")).size == (width, height), icon["src"]
    assert set(declared) == {"icon-192.png", "icon-512.png", "icon-maskable-512.png"}
    assert declared["icon-maskable-512.png"]["purpose"] == "maskable"
    assert "purpose" not in declared["icon-192.png"] and "purpose" not in declared["icon-512.png"]


def test_ico_holds_three_opaque_frames_each_drawn_at_its_size():
    ico = _image("favicon.ico")
    assert sorted(ico.ico.sizes()) == [(16, 16), (32, 32), (48, 48)]
    for size in (16, 32, 48):
        frame = ico.ico.getimage((size, size))
        assert frame.size == (size, size)
        _assert_opaque(frame, f"favicon.ico {size}")
        assert frame.convert("RGB").getpixel((0, 0)) == GRAPHITE


def _assert_opaque(image, label):
    if "A" in image.getbands():
        assert image.getchannel("A").getextrema() == (255, 255), f"{label} is not opaque"


@pytest.mark.parametrize("name", sorted(PNGS))
def test_pngs_are_opaque_and_full_bleed_on_graphite(name):
    image = _image(name)
    assert image.size == (PNGS[name],) * 2
    _assert_opaque(image, name)
    rgb = image.convert("RGB")
    last = PNGS[name] - 1
    for corner in ((0, 0), (last, 0), (0, last), (last, last)):
        assert rgb.getpixel(corner) == GRAPHITE, f"{name} corner {corner}"


def test_bars_are_flattened_to_solid_greys():
    rgb = _image("icon-512.png").convert("RGB")
    for (x, y), opacity in (((150, 140), 0.35), ((150, 244), 0.65), ((200, 360), 1.0)):
        want = [round(255 * opacity + c * (1 - opacity)) for c in GRAPHITE]
        got = rgb.getpixel((x, y))
        assert all(abs(g - w) <= 2 for g, w in zip(got, want, strict=True)), (x, y, got, want)


def test_maskable_glyph_sits_inside_the_safe_zone():
    """W3C maskable icons: the safe zone is a circle of radius 40% of the icon, centred."""
    rgb = _image("icon-maskable-512.png").convert("RGB")
    radius, centre = 0.4 * 512, 255.5
    drawn = 0
    for y in range(512):
        for x in range(512):
            if rgb.getpixel((x, y)) != GRAPHITE:
                drawn += 1
                assert (x - centre) ** 2 + (y - centre) ** 2 <= radius ** 2, (x, y)
    assert drawn > 20000, "the glyph is drawn"
    # The glyph is centred: as far from the left edge as from the right, and top as bottom.
    box = Image.eval(rgb.convert("L"), lambda v: 255 if v > GRAPHITE[1] + 8 else 0).getbbox()
    assert box and abs(box[0] - (512 - box[2])) <= 1 and abs(box[1] - (512 - box[3])) <= 1
