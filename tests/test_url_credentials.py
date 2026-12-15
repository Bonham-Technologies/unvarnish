"""URL credentials never reach model text, ai_usage excerpts or dependency records (UNVAR-127).

A model quoting a manifest or config line can repeat `scheme://user:password@host/...`; the
redactor every model phase and `ask` use must mask it, as the dependency records do
(UNVAR-108). The password below holds a raw "@" and a raw "#", the two characters a URL
parser would otherwise read as the end of the userinfo or the start of a fragment.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from unvarnish.analysis.dependencies import parse_manifests
from unvarnish.analysis.languages import Classification
from unvarnish.phases import extract, inventory, scan
from unvarnish.phases.base import build_context
from unvarnish.scanners import ai_usage
from unvarnish.scanners.secrets import mask_userinfo, redact_model_text, redact_text
from unvarnish.schemas.analysis import Unit, UnitExtraction, UnitKind
from unvarnish.schemas.inventory import FileRecord

URL = "https://tok:p@ss#1@internal.example/pkg.whl"
MASKED = "https://***@internal.example/pkg.whl"


def _no_password(text: str) -> None:
    for part in ("tok", "p@ss", "ss#1", "#1", ":p@", "tok:p"):
        assert part not in text, (part, text)


def test_mask_userinfo_takes_a_password_with_a_raw_hash_whole():
    assert mask_userinfo(URL) == MASKED
    assert mask_userinfo("https://tok:p?ss@host/x") == "https://***@host/x"


def test_redact_text_masks_url_userinfo_in_model_text():
    out = redact_text(f"The manifest installs pkg from {URL} at build time.")
    _no_password(out)
    assert f"from {MASKED} at" in out


def test_redact_model_text_masks_url_userinfo_in_every_field():
    e = UnitExtraction(purpose=f"Downloads {URL}", risks=[f"credential in `{URL}`"],
                       confidence=.5)
    clean = json.dumps(redact_model_text(e).model_dump())
    _no_password(clean)
    assert clean.count("***@internal.example") == 2


def test_ai_usage_masks_url_userinfo_whole_on_its_own(monkeypatch):
    """The excerpt scrubber's own URL mask, without the redactor in front of it."""
    monkeypatch.setattr(ai_usage, "redact_text", lambda text: text)
    out = ai_usage.scrub(f'r = requests.get("{URL}", timeout=5)', "python")
    _no_password(out)
    assert "https://[redacted]@internal.example/pkg.whl" in out
    out = ai_usage.scrub('r = requests.get("https://tok:p@ss@host/x")', "python")
    assert "ss@host" not in out and "https://[redacted]@host/x" in out


def test_a_requirement_password_with_a_hash_is_masked_whole(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(f"pkg @ {URL}  # internal mirror\n",
                                               encoding="utf-8")
    files = [FileRecord(path="requirements.txt", bytes=1, lines=1, language=None,
                        classification=Classification.config, excluded=False,
                        exclusion_reason=None)]
    deps, _, failures = parse_manifests(tmp_path, files)
    assert failures == []
    [dep] = deps
    _no_password(dep.model_dump_json())
    assert dep.name == "pkg" and dep.constraint == f"@ {MASKED}"


@pytest.mark.parametrize("text", [
    "Contact user@example.com for access.",
    "Clone git@github.com:org/repo.git over SSH.",
    '@app.route("/login")\ndef login(): ...',
    "@dataclass(frozen=True) class Config: url = 'https://api.example.com/v1'",
    "Vite serves http://localhost:5173/@vite/client in development.",
    "The types come from https://registry.npmjs.org/@types/node and @types/react.",
    "Profile at https://mastodon.social/@someone or http://host:8080/users/@me.",
    "Pinned to git+https://github.com/org/repo.git@v1.2.3 in the manifest.",
    "mailto:ops@example.com and https://@host/x are left alone.",
    # an "@" in a query or fragment, with no user or password before it, is not userinfo
    "Sign-up links such as https://forms.example?email=a@b.com keep their host.",
    "See https://docs.example#user@host for the syntax.",
    "IPv6 loopback http://[::1]:8080/@vite/client too.",
])
def test_text_without_url_userinfo_is_untouched(text):
    assert redact_text(text) == text
    assert mask_userinfo(text) == text


@pytest.mark.parametrize(("text", "masked"), [
    # a password with a raw "@" and then a query-like "#a=1": still masked whole
    ("https://u:p@ss#a=1@internal.example/x", "https://***@internal.example/x"),
    ("https://u:p?a=b&c@internal.example/x", "https://***@internal.example/x"),
    # a password of digits then a raw "#" or "?" is not a port
    ("https://u:1234#x@internal.example/x", "https://***@internal.example/x"),
    ("https://u:1234?x@internal.example/x", "https://***@internal.example/x"),
    # a URL in a query: only its own userinfo is masked, the outer host stays
    ("https://example.com?redirect=https://u:p@evil.example/x",
     "https://example.com?redirect=https://***@evil.example/x"),
])
def test_a_query_or_fragment_never_hides_a_password_or_the_host(text, masked):
    assert mask_userinfo(text) == masked
    assert redact_text(text) == masked


def test_a_scheme_url_with_only_a_user_is_masked():
    assert redact_text("ssh://git@github.com/org/repo") == "ssh://***@github.com/org/repo"


def test_versions_bump_so_stored_text_is_redacted_again(ingested, monkeypatch):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    before = (extract.ExtractPhase().inputs_hash(ctx), inventory.InventoryPhase().inputs_hash(ctx))
    monkeypatch.setattr(extract, "MODEL_TEXT_REDACTION", "older")
    monkeypatch.setattr(inventory, "DEPENDENCY_RECORDS", "older")
    after = (extract.ExtractPhase().inputs_hash(ctx), inventory.InventoryPhase().inputs_hash(ctx))
    assert before[0] != after[0] and before[1] != after[1]
    assert scan.SCANNER_TEXT_VERSION == "2026-12-15.10"


def test_only_a_unit_in_a_file_with_url_credentials_is_asked_again(monkeypatch):
    unit = Unit(id="u1", tool="t", module_id="a.py", path="a.py", language="python",
                kind=UnitKind.function, line_start=1, line_end=1, byte_start=0, byte_end=1,
                token_estimate=1, split_method="structural")
    clean, secret = b"x = 1\n", f'x = "{URL}"\n'.encode()
    assert not extract.has_url_credentials(clean) and extract.has_url_credentials(secret)

    def hashes() -> tuple[str, str]:
        return (extract.unit_inputs_hash(unit, clean, "b", "m", None, url_credentials=False),
                extract.unit_inputs_hash(unit, clean, "b", "m", None, url_credentials=True))

    plain, flagged = hashes()
    assert plain == extract.unit_inputs_hash(unit, clean, "b", "m", None)  # cache kept
    assert flagged != plain
    monkeypatch.setattr(extract, "MODEL_TEXT_REDACTION", "older")
    assert hashes()[0] == plain and hashes()[1] != flagged


def test_verify_reads_a_masked_url_as_a_redaction():
    """An excerpt the redactor masked still grounds against the raw source, and its value is
    not read as a placeholder: the mask stands for a real credential."""
    from unvarnish.phases.verify import _cited_values, is_verbatim

    source = f'MIRROR = "{URL}"\n'
    excerpt = redact_text(source.strip())
    assert excerpt == f'MIRROR = "{MASKED}"'
    assert is_verbatim(excerpt, source)
    assert _cited_values(excerpt) is None


@pytest.mark.parametrize("line", [
    "://a:" * 40_000 + "@",
    "a://" * 50_000 + "@",
    ("x://a:" + "b" * 250) * 780 + "@",
    "://" + "a?" * 100_000 + "@",
])
def test_masking_a_long_adversarial_line_is_linear(line):
    """extract checks whole files for credential URLs, so the mask must stay linear."""
    import time

    start = time.perf_counter()
    mask_userinfo(line)
    redact_text(line)
    assert time.perf_counter() - start < 2.0


@pytest.mark.parametrize("cut", [3, 10, 14, 20, 30])
def test_a_url_cut_by_an_excerpt_limit_leaks_no_password_fragment(cut):
    # QC on UNVAR-127: ai_usage and ask clipped text to a length and masked afterwards, so a
    # credential URL straddling the cut lost its "@host" and kept "https://tok:p". Masking
    # now happens on a window past the limit, before the cut.
    from unvarnish.ask import tools as ask_tools
    from unvarnish.scanners.secrets import clip_masked

    def straddling(limit: int) -> str:
        return "x" * (limit - cut) + " " + URL + " tail"

    _no_password(clip_masked(straddling(100), 100))
    _no_password(ai_usage.scrub(straddling(ai_usage.SCRUB_CHARS), "python"))
    _no_password(ask_tools._clip(straddling(ask_tools.MAX_TEXT_CHARS)))
    assert len(clip_masked(straddling(100), 100)) == 100
    assert clip_masked("short " + URL, 100) == "short " + MASKED
