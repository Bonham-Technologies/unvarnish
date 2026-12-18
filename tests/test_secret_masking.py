"""Values the secrets scanner found never reach a model prompt (UNVAR-109).

A FakeLLM run on a tool with a planted key: every recorded request (extract, rollups,
verify, prose) is free of the key, and the model's hardcoded-credential finding, quoting the
masked line, still verifies. Fixtures that look like real credentials are built from
fragments so no tracked file holds a whole one.
"""

from __future__ import annotations

import gc
import json
import math
import re
import shutil
import time
from collections.abc import Callable, Iterable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import model_config
from tests.fake_llm import FakeLLM, fill_schema, request_schema
from unvarnish.artifacts import read_artifact
from unvarnish.ask.index import build_index
from unvarnish.ask.tools import AskTools
from unvarnish.cli import app
from unvarnish.config import EngagementConfig
from unvarnish.engagement import Engagement
from unvarnish.schemas.verify import ModelFindings

runner = CliRunner()

OPENAI_KEY = "sk-" + "proj-" + "Q7mX2pL9vR4tW8yZ3bN6cK1dF5gH0jS"
PASSWORD = "Tr0ub4dor" + "&3xQz"
APP = (
    "from openai import OpenAI\n"
    "\n"
    f'DB_PASSWORD = "{PASSWORD}"\n'
    f'client = OpenAI(api_key="{OPENAI_KEY}")\n'
    "\n"
    "\n"
    "def login():\n"
    f'    return connect("admin", "{PASSWORD}")\n'
)
# Shapes the generic `key = "value"` rule never read (UNVAR-235): a typed annotation and an
# env fallback, each with a value no other rule finds.
TYPED_PW = "Vq7" + "Lm2xR9tK4pWz8Nb3H"
FALLBACK_KEY = "Hy3" + "Zr8Lq2Wn5Tk9Xm4Pb7Dc1F"
SETTINGS = (
    "import os\n"
    "from typing import Optional\n"
    "\n"
    "\n"
    "class Settings:\n"
    f'    db_password: Optional[str] = "{TYPED_PW}"\n'
    f'    auth_token: str = os.getenv("AUTH_TOKEN", "{FALLBACK_KEY}")\n'
)
TITLE = "Hardcoded OpenAI API key"
UNIT_RE = re.compile(r"^Unit: .*, lines (\d+)-(\d+)$", re.MULTILINE)


def _user_text(body: dict) -> str:
    content = body["messages"][-1]["content"]
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content)
    return content


def _reply(body: dict) -> str:
    """Extract reports the key line it was shown, as a model would; verify confirms."""
    schema = request_schema(body)
    if not schema:
        return "Model-written paragraph."
    props = schema.get("properties", {})
    out = fill_schema(schema)
    text = _user_text(body)
    if "verdict" in props:
        return json.dumps({"verdict": "confirmed", "reason": "The key is written in the code.",
                           "effort": None})
    if "candidate_findings" in props and (m := UNIT_RE.search(text)):
        source = text.split("\nSource:\n", 1)[1].split("\n")
        for i, line in enumerate(source):
            if "api_key=" in line:
                n = int(m.group(1)) + i
                out["candidate_findings"] = [{
                    "category": "security", "severity": "critical", "title": TITLE,
                    "summary": "An OpenAI API key is hardcoded in the source.",
                    "impact": "Anyone with the code can use the account.",
                    "remediation": "Rotate it and read it from the environment.",
                    "line_start": n, "line_end": n, "excerpt": line.strip(),
                    "confidence": 0.9, "effort": "S", "effort_note": None}]
    return json.dumps(out)


@pytest.fixture
def masked_run(tmp_path: Path, fake_llm: FakeLLM) -> tuple[Engagement, str]:
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "app.py").write_text(APP, encoding="utf-8")
    (pile / "settings.py").write_text(SETTINGS, encoding="utf-8")
    eng = Engagement.create(tmp_path / "acme", client="Acme")
    eng.config = EngagementConfig.model_validate({**eng.config.model_dump(),
                                                  **model_config(fake_llm)})
    eng.save_config()
    fake_llm.script(*([_reply] * 400))
    r = runner.invoke(app, ["add", "bot", "--files", str(pile), "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["run", "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    shutil.rmtree(pile)  # the copy under tools/bot/source is what the phases read
    return Engagement.load(eng.root), "bot"


def test_no_recorded_request_holds_a_value_the_scanner_found(masked_run, fake_llm: FakeLLM):
    sent = json.dumps(fake_llm.requests)
    assert fake_llm.requests
    assert OPENAI_KEY not in sent
    assert PASSWORD not in sent
    extract = [q for q in fake_llm.requests if "File: app.py" in _user_text(q)]
    assert extract and "[masked" in _user_text(extract[0])


def test_typed_and_fallback_values_never_reach_a_prompt(masked_run, fake_llm: FakeLLM):
    """UNVAR-235: values the typed and env-fallback rules find are masked like every other
    built-in hit, in the extract request for their file and in every other request."""
    sent = json.dumps(fake_llm.requests)
    assert TYPED_PW not in sent and FALLBACK_KEY not in sent
    assert TYPED_PW[:6] not in sent and FALLBACK_KEY[-6:] not in sent
    extract = [_user_text(q) for q in fake_llm.requests if "File: settings.py" in _user_text(q)]
    assert extract
    assert re.search(r'db_password: Optional\[str\] = "\[masked\**\]"', extract[0])
    assert re.search(r'os\.getenv\("AUTH_TOKEN", "\[masked\**\]"\)', extract[0])


def test_the_hardcoded_credential_finding_still_verifies(masked_run, fake_llm: FakeLLM):
    eng, tool = masked_run
    found = read_artifact(eng.tool_paths(tool).model_findings, ModelFindings).data.findings
    key = [f for f in found if f.title == TITLE]
    assert key, [f.title for f in found]
    assert key[0].verification == "confirmed", key[0].verification_note
    assert key[0].evidence[0].line_start == 4
    assert key[0].evidence[0].excerpt and "[masked" in key[0].evidence[0].excerpt
    verify = [q for q in fake_llm.requests if f"Claim: {TITLE}" in _user_text(q)]
    assert verify and "[masked" in _user_text(verify[0])


def test_ask_grep_neither_shows_nor_confirms_a_masked_value(masked_run):
    eng, tool = masked_run
    tools = AskTools(eng, build_index(eng))
    assert tools.grep_source(re.escape(PASSWORD), tool)["matches"] == []
    assert tools.grep_source("sk-proj", tool)["matches"] == []
    hits = tools.grep_source("api_key", tool)["matches"]
    assert hits and "[masked" in hits[0]["text"]
    assert OPENAI_KEY not in json.dumps(hits)


# --- the masking helper -------------------------------------------------------------------
def _same_shape(raw: str, shown: str) -> None:
    raw_lines, shown_lines = raw.split("\n"), shown.split("\n")
    assert len(raw_lines) == len(shown_lines)
    assert [len(x) for x in raw_lines] == [len(x) for x in shown_lines]
    assert raw.splitlines() and len(raw.splitlines()) == len(shown.splitlines())


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 9, 40, 300])
def test_a_marker_is_exactly_as_long_as_the_value(n):
    from unvarnish.scanners.secret_mask import MASK_MARKER_RE, mask_marker

    m = mask_marker(n)
    assert len(m) == n
    assert (re.fullmatch(MASK_MARKER_RE, m) is not None) == (n >= 3)


def test_lines_and_lengths_are_kept_and_no_part_of_a_value_shows():
    from unvarnish.scanners.secret_mask import ToolSecrets

    shown = ToolSecrets().mask_text("app.py", APP)
    _same_shape(APP, shown)
    assert OPENAI_KEY not in shown and PASSWORD not in shown
    for piece in (OPENAI_KEY[:4], OPENAI_KEY[-4:], PASSWORD[:4], PASSWORD[-4:]):
        assert piece not in shown
    assert 'client = OpenAI(api_key="[masked' in shown
    assert "from openai import OpenAI" in shown  # what no rule matched is left as it was


def test_a_value_found_in_one_file_is_hidden_wherever_it_appears(tmp_path: Path):
    from unvarnish.analysis.languages import Classification
    from unvarnish.scanners.secret_mask import load_tool_secrets
    from unvarnish.schemas.inventory import Census, FileRecord

    (tmp_path / "settings.py").write_text(f'DB_PASSWORD = "{PASSWORD}"\n', encoding="utf-8")
    other = f'connect("admin", "{PASSWORD}")\nprint("p4")\n'
    rec = FileRecord(path="settings.py", language="python", classification=Classification.source,
                     lines=1, bytes=40, excluded=False, exclusion_reason=None)
    census = Census.model_construct(files=[rec])
    secrets = load_tool_secrets(tmp_path, census, tmp_path / "missing.json")
    shown = secrets.mask_text("db.py", other)
    _same_shape(other, shown)
    assert PASSWORD not in shown and 'print("p4")' in shown


def test_a_private_key_body_is_masked_under_its_header():
    from unvarnish.scanners.secret_mask import ToolSecrets

    begin, end = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
    body = ["MIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM2xR8Kxw",
            "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnmQWERTYU"]
    text = f"KEY = '''\n{begin}\n" + "\n".join(body) + f"\n{end}\n'''\nx = 1\n"
    shown = ToolSecrets().mask_text("k.py", text)
    _same_shape(text, shown)
    assert all(b not in shown and b[:6] not in shown for b in body)
    assert begin in shown and end in shown
    assert "x = 1" in shown


def test_a_kubernetes_env_value_on_its_own_line_is_masked():
    from unvarnish.scanners.secret_mask import ToolSecrets

    value = "Zq8" + "mN2vX5pL7rT"
    text = f"env:\n  - name: DB_PASSWORD\n    value: {value}\n"
    shown = ToolSecrets().mask_text("deploy.yaml", text)
    _same_shape(text, shown)
    assert value not in shown and "name: DB_PASSWORD" in shown


def test_a_line_gitleaks_reported_is_masked_whole(tmp_path: Path):
    from unvarnish.artifacts import write_artifact
    from unvarnish.scanners.secret_mask import gitleaks_lines, load_tool_secrets
    from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
    from unvarnish.schemas.scan import ScannerFindings

    stripe = "rk_" + "live_51HxQ2vKq8ZrT9mPw3LbN7cYd"
    text = f"import stripe\n    STRIPE = '{stripe}'  # billing\nx = 1\n"

    def finding(line: int, tags: list[str]) -> Finding:
        return Finding(tool="t", category=Category.security, severity=Severity.critical,
                       title="Stripe access token (gitleaks)", summary="s", impact="i",
                       remediation="r", source=Source.scanner, scanner="secrets", tags=tags,
                       evidence=[Evidence(path="pay.py", line_start=line, line_end=line,
                                          excerpt="[redacted by gitleaks]")])

    path = tmp_path / "scanner-findings.json"
    write_artifact(path, ScannerFindings(tool="t", findings=[
        finding(2, ["gitleaks", "stripe-access-token"]),
        finding(3, ["gitleaks", "stripe-access-token", "history"])]),
        produced_by="scan", inputs_hash="h")
    assert gitleaks_lines(path) == {"pay.py": [(2, 2)]}
    shown = load_tool_secrets(tmp_path, None, path).mask_text("pay.py", text)
    _same_shape(text, shown)
    lines = shown.split("\n")
    assert stripe not in shown and lines[1].startswith("    [masked") and lines[1].endswith("]")
    assert lines[0] == "import stripe" and lines[2] == "x = 1"  # a history line is not here


def test_masking_bytes_keeps_every_byte_offset():
    from unvarnish.scanners.secret_mask import ToolSecrets

    secret = "pässwörd" + "Zq8mN2vX"
    data = (f"# naïve café\npassword = \"{secret}\"\n".encode()
            + b"blob = b'\xff\xfe'\n" + f'token = "{OPENAI_KEY}" \xff\n'.encode("latin-1"))
    shown = ToolSecrets().mask_bytes("a.py", data)
    assert len(shown) == len(data)
    assert [len(x) for x in shown.split(b"\n")] == [len(x) for x in data.split(b"\n")]
    assert secret.encode() not in shown and OPENAI_KEY.encode() not in shown
    assert shown.startswith("# naïve café\n".encode()) and b"\xff\xfe" in shown


def test_an_unmasked_file_is_returned_unchanged():
    from unvarnish.scanners.secret_mask import ToolSecrets

    data = b"def f():\n    return 1\n"
    assert ToolSecrets().mask_bytes("a.py", data) == data
    assert ToolSecrets().mask_text("a.py", data.decode()) == data.decode()


LINEAR_GROWTH = 8  # from n to 4n, linear work grows about 4 times and quadratic about 16


def _growth(small: Callable[[], str], large: Callable[[], str], rounds: int = 3
            ) -> tuple[float, str]:
    """How many times longer `large()` takes than `small()`, where `large` masks an input 4
    times `small`'s: about 4 for linear work, 16 for quadratic. Measured in this process's
    CPU time, the best of `rounds` interleaved tries each, and compared, never bounded: a
    loaded machine slows both sizes alike (UNVAR-220: a 2 s bound failed under a parallel
    verify, 2.16 s, while the masking stayed linear). Returns the ratio and what `large()`
    returned, for the test's own checks."""
    best, shown = [math.inf, math.inf], ""
    for _ in range(rounds):
        for i, run in enumerate((small, large)):
            gc.collect()
            start = time.process_time()
            out = run()
            best[i] = min(best[i], time.process_time() - start)
        shown = out
    ratio = best[1] / max(best[0], 1e-6)
    print(f"growth n to 4n: {best[0]:.3f}s to {best[1]:.3f}s, {ratio:.1f} times")
    return ratio, shown


def test_masking_a_long_line_of_many_values_is_fast():
    """A flat alternation tries every value at every position: values times the line."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    def masker(count: int) -> tuple[Callable[[], str], str]:
        values = frozenset(f"value{i:05d}Xq9" for i in range(count))
        line = " ".join(sorted(values)) * 20
        return lambda: ToolSecrets(values=values).mask_text("a.txt", line), line

    (small, _), (large, line) = masker(600), masker(2400)
    growth, shown = _growth(small, large)
    assert "value" not in shown and len(shown) == len(line)
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


def test_masking_many_values_that_share_a_prefix_is_fast():
    """Keys of one kind share a prefix ("sk-proj-"): a flat alternation tries every value at
    every position where the prefix appears, thousands of values times a megabyte."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    prefix = "sk-" + "proj-"

    def masker(count: int) -> tuple[Callable[[], str], str]:
        values = frozenset(f"{prefix}{i:06d}Xq9Lp3wQ" for i in range(count))
        line = (prefix + "0000") * (count * 50 // 3) + f" {prefix}002109Xq9Lp3wQ"
        return lambda: ToolSecrets(values=values).mask_text("bundle.min.js", line), line

    (small, _), (large, line) = masker(3000), masker(12_000)
    growth, shown = _growth(small, large)
    assert "002109Xq9" not in shown and len(shown) == len(line)
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


LONG_PERIOD = "Kq8mN2vX" + "7rTzLp3wQ9yB"  # 20 characters


def test_masking_a_long_periodic_value_in_its_own_file_is_fast():
    """A quoted value runs to its closing quote, so a rule can find a value of hundreds of
    kilobytes; a search that walks the value at every position where it starts costs the
    source's length times the value's."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    def masker(periods: int) -> tuple[Callable[[], str], str]:
        text = f'password = "{LONG_PERIOD * periods}"\nx = 1\n'
        return lambda: ToolSecrets().mask_text("a.py", text), text

    (small, _), (large, text) = masker(12_500), masker(50_000)  # 250 KB, 1 MB
    growth, shown = _growth(small, large)
    _same_shape(text, shown)
    assert LONG_PERIOD[:4] not in shown and "x = 1" in shown
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


def test_masking_a_long_periodic_value_found_in_another_file_is_fast():
    from unvarnish.scanners.secret_mask import ToolSecrets

    def masker(periods: int) -> tuple[Callable[[], str], str]:
        value = LONG_PERIOD * periods  # in the tool-wide set
        text = f"blob = '{LONG_PERIOD * periods * 5}'\ntail = '{LONG_PERIOD * 3}'\n"
        return lambda: ToolSecrets(values=frozenset({value})).mask_text("b.js", text), text

    (small, _), (large, text) = masker(5_000), masker(20_000)  # 400 KB value, 2 MB line
    growth, shown = _growth(small, large)
    _same_shape(text, shown)
    lines = shown.split("\n")
    assert lines[0] == "blob = '" + mask_marker_of(len(LONG_PERIOD) * 100_000) + "'"
    assert lines[1] == f"tail = '{LONG_PERIOD * 3}'"  # too short to hold the value
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


def test_masking_many_long_keys_that_share_a_prefix_is_fast(monkeypatch):
    """Project keys run past the trie's length: each is searched only on a line where its
    head appears, not once per key over every line. Counted, not timed (UNVAR-207: a 2 s
    bound failed under CI load): every per-key search is recorded where `_Matcher` makes it,
    so a search of each key on every line (3000 keys times 10,001 lines) fails at once."""
    from unvarnish.scanners import secret_mask
    from unvarnish.scanners.secret_mask import MAX_TRIE_VALUE, ToolSecrets

    prefix, tail = "sk-" + "proj-", "Q7mX2pL9vR4tW8yZ3bN6cK1dF5gH0jS" * 5
    values = frozenset(f"{prefix}{i:06d}{tail}" for i in range(3000))
    key = f"{prefix}002109{tail}"
    first = (prefix + "0000") * 50_000 + f" {key}"
    text = first + "\n" + ("y" * 150 + "\n") * 10_000
    searched: list[tuple[bool, str]] = []  # (on the first line, key) per per-key search

    def record(line: str, keys: Iterable[str]) -> None:
        for k in keys:
            if k[:MAX_TRIE_VALUE] not in line:
                pytest.fail(f"a key was searched on a {len(line)}-character line without "
                            f"its head ({len(searched)} searches before it)")
            searched.append((line == first, k))

    long_hits, group_hits = secret_mask._long_hits, secret_mask._LongValues.hits

    def counted_long_hits(line, value, period):  # one key, with str.find
        record(line, [value])
        return long_hits(line, value, period)

    def counted_group_hits(self, line, stretches):  # the keys under one head, per stretch
        record(line, self.by_length)
        return group_hits(self, line, stretches)

    monkeypatch.setattr(secret_mask, "_long_hits", counted_long_hits)
    monkeypatch.setattr(secret_mask._LongValues, "hits", counted_group_hits)
    shown = ToolSecrets(values=values).mask_text("bundle.min.js", text)
    _same_shape(text, shown)
    assert "002109" not in shown and tail[:8] not in shown
    # Only the first line holds a head, the key's: one search, of that key, on that line.
    assert searched == [(True, key)]


SHARED_HEAD = ("Q7mX2pL9vR4tW8yZ" + "3bN6cK1dF5gH0jS") * 5  # past the trie's length


def test_masking_many_long_values_that_share_a_head_line_by_line_is_fast():
    """Fixtures of same-issuer tokens: thousands of lines, each holding its own long value,
    all starting with the same long head. A search per value on every line where the head
    appears costs lines times values (6000 lines took 7 s)."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    def masker(count: int) -> tuple[Callable[[], str], str]:
        text = "".join(f'password = "{SHARED_HEAD}{i:06d}"\n' for i in range(count))
        return lambda: ToolSecrets().mask_text("fixtures.py", text), text

    (small, _), (large, text) = masker(1000), masker(4000)
    growth, shown = _growth(small, large)
    _same_shape(text, shown)
    assert SHARED_HEAD[:8] not in shown and "003210" not in shown
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


def test_masking_many_long_values_that_share_a_head_found_in_another_file_is_fast():
    from unvarnish.scanners.secret_mask import ToolSecrets

    def masker(count: int) -> tuple[Callable[[], str], str]:
        values = frozenset(f"{SHARED_HEAD}{i:06d}" for i in range(count))
        # Lines of values, of the head alone, and of the head with digits that are no value.
        text = "".join(f"use('{SHARED_HEAD}{i:06d}')\nnear('{SHARED_HEAD}')\n"
                       f"other('{SHARED_HEAD}{i + count:06d}')\n" for i in range(count))
        return lambda: ToolSecrets(values=values).mask_text("b.py", text), text

    (small, _), (large, text) = masker(1000), masker(4000)
    growth, shown = _growth(small, large)
    _same_shape(text, shown)
    lines, plain = shown.split("\n"), text.split("\n")
    assert all(SHARED_HEAD[:8] not in ln for ln in lines[0:-1:3])  # the values, hidden
    assert lines[1::3] == plain[1::3]  # the head alone holds no value
    assert lines[2::3] == plain[2::3]
    assert growth < LINEAR_GROWTH, f"{growth:.1f} times from n to 4n: not linear"


def test_long_values_are_hidden_wherever_they_occur_overlaps_included():
    """Values past the trie's length go through a period-aware search: every character any
    occurrence covers is hidden, as a search at every position would find, on lines built to
    hold overlapping, self-overlapping and near-miss copies."""
    import random

    from unvarnish.scanners.secret_mask import MAX_TRIE_VALUE, _Matcher, _merge

    rng = random.Random(109)
    for _ in range(300):
        unit = "".join(rng.choice("ab") for _ in range(rng.randint(1, 12)))
        values = set()
        for _ in range(rng.randint(1, 3)):
            v = unit * (MAX_TRIE_VALUE // len(unit) + rng.randint(1, 30))
            v = v[rng.randint(0, len(unit)):] + "".join(rng.choice("ab")
                                                        for _ in range(rng.randint(0, 3)))
            values.add(v)
        line = "".join(rng.choice([unit * rng.randint(1, 60), rng.choice(sorted(values)),
                                   rng.choice("abc")]) for _ in range(rng.randint(1, 25)))
        expected = _merge((i, i + len(v)) for v in values for i in range(len(line))
                          if line.startswith(v, i))
        assert _merge(_Matcher(values).hits(line)) == expected, (unit, sorted(values), line)


def test_many_long_values_under_one_head_are_found_both_ways():
    """Values that share a head are found per stretch of the head's period, or each by its
    own search: both find every character a search at every position would."""
    import random

    from unvarnish.scanners.secret_mask import (
        MAX_TRIE_VALUE,
        _long_hits,
        _LongValues,
        _merge,
        _period,
    )

    rng = random.Random(1090)
    for _ in range(400):
        alpha = rng.choice(["ab", "abc", "a"])
        unit = "".join(rng.choice(alpha) for _ in range(rng.randint(1, 70)))
        head = (unit * (MAX_TRIE_VALUE // len(unit) + 2))[:MAX_TRIE_VALUE]
        values = set()
        for _ in range(rng.randint(1, 30)):  # the head's period kept to the end, or broken
            v = (unit * 400)[:rng.randint(MAX_TRIE_VALUE + 1, 300)]
            if rng.random() < 0.6:
                v += "".join(rng.choice(alpha + "z") for _ in range(rng.randint(1, 6)))
            values.add(v)
        vs = sorted(values)
        line = "".join(rng.choice([unit * rng.randint(1, 30), rng.choice(vs),
                                   (v := rng.choice(vs))[:rng.randint(0, len(v))],
                                   (v := rng.choice(vs))[rng.randint(0, len(v)):],
                                   rng.choice(alpha + "z")]) for _ in range(rng.randint(1, 15)))
        expected = _merge((i, i + len(v)) for v in vs for i in range(len(line))
                          if line.startswith(v, i))
        at = [i for i in range(len(line)) if line.startswith(head, i)]
        group = _LongValues(head, vs)
        assert _merge(group.hits(line, group.stretches(line, at))) == expected, (vs, line)
        searched = (s for v in vs for s in _long_hits(line, v, _period))
        assert _merge(searched) == expected, (vs, line)


def mask_marker_of(n: int) -> str:
    from unvarnish.scanners.secret_mask import mask_marker

    return mask_marker(n)


# --- the phases that build prompts ----------------------------------------------------------
def test_only_a_unit_whose_file_had_values_masked_is_asked_again():
    from unvarnish.phases import extract
    from unvarnish.schemas.analysis import Unit, UnitKind

    unit = Unit(id="u1", tool="t", module_id="a.py", path="a.py", language="python",
                kind=UnitKind.function, line_start=1, line_end=1, byte_start=0, byte_end=1,
                token_estimate=1, split_method="structural")
    raw = b"x = 1\n"
    plain = extract.unit_inputs_hash(unit, raw, "b", "m", None)
    assert plain == extract.unit_inputs_hash(unit, raw, "b", "m", None, masked=None)
    one = extract.unit_inputs_hash(unit, raw, "b", "m", None, masked=b"[masked]")
    two = extract.unit_inputs_hash(unit, raw, "b", "m", None, masked=b"[masked*]")
    assert len({plain, one, two}) == 3


def test_verify_reads_a_masked_value_as_a_redaction():
    from unvarnish.phases.verify import _cited_values, is_verbatim
    from unvarnish.scanners.secret_mask import ToolSecrets
    from unvarnish.scanners.secrets import redact_text

    source = APP
    line = ToolSecrets().mask_text("app.py", source).split("\n")[3]
    assert redact_text(line) == line  # the marker is no credential to redact again
    assert is_verbatim(line, source)
    assert _cited_values(line) is None  # never read as a placeholder value


def test_verify_shows_masked_lines_and_says_why(tmp_path: Path):
    from unvarnish.phases.verify import evidence_excerpt, whole_file_evidence
    from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source

    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    ev = Evidence(path="app.py", line_start=4, line_end=4)
    shown = evidence_excerpt(tmp_path, ev)
    assert OPENAI_KEY not in shown and "[masked" in shown and "secrets scanner" in shown
    f = Finding(tool="t", category=Category.security, severity=Severity.high, title=TITLE,
                summary="s", impact="i", remediation="r", source=Source.model,
                evidence=[Evidence(path="app.py")])
    whole = whole_file_evidence(tmp_path, f)
    assert whole and PASSWORD not in whole[0] and "secrets scanner" in whole[0]
    clean = Evidence(path="app.py", line_start=1, line_end=1)
    assert "secrets scanner" not in evidence_excerpt(tmp_path, clean, context=0)


def test_extract_masks_a_value_only_gitleaks_found(ingested, fake_llm: FakeLLM, monkeypatch):
    """gitleaks runs with --redact: its line is masked whole, and the extract phase's hash
    follows the lines it reported."""
    from unvarnish.phases.base import PhaseRunner, build_context
    from unvarnish.phases.extract import ExtractPhase
    from unvarnish.phases.git import GitPhase
    from unvarnish.phases.inventory import InventoryPhase
    from unvarnish.phases.scan import ScanPhase
    from unvarnish.phases.split import SplitPhase
    from unvarnish.scanners import secrets

    stripe = "rk_" + "live_51HxQ2vKq8ZrT9mPw3LbN7cYd"
    eng, tool = ingested
    eng.config = EngagementConfig.model_validate({**eng.config.model_dump(),
                                                  **model_config(fake_llm)})
    eng.save_config()
    ctx = build_context(eng, tool)
    (ctx.paths.source / "pay.py").write_text(
        f"import stripe\nSTRIPE = '{stripe}'\n\n\ndef charge():\n    return stripe\n",
        encoding="utf-8")
    item = {"RuleID": "stripe-access-token", "Description": "Stripe", "File": "pay.py",
            "StartLine": 2, "EndLine": 2, "Secret": "REDACTED", "Match": "REDACTED",
            "Fingerprint": "pay.py:stripe-access-token:2"}
    monkeypatch.setattr(secrets, "run_gitleaks", lambda root, history: ([item], [], None))
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(ctx)
    fake_llm.autofill = True
    assert ExtractPhase().run(ctx).status == "ok"
    pay = [q for q in fake_llm.requests if "File: pay.py" in _user_text(q)]
    assert pay and stripe not in json.dumps(fake_llm.requests)
    assert "STRIPE" not in _user_text(pay[0]) and "[masked" in _user_text(pay[0])
    before = ExtractPhase().inputs_hash(ctx)
    monkeypatch.setattr(secrets, "run_gitleaks", lambda root, history: ([], [], None))
    PhaseRunner([ScanPhase()]).run(ctx, force=True)
    assert ExtractPhase().inputs_hash(ctx) != before


def test_overlapping_values_are_each_hidden_whole():
    """Two values where one's tail is the other's head: a non-overlapping search would hide
    the first and leave the rest of the second in plain sight."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    first, second = "Kq8mN2vX" + "7rTz", "7rTz" + "Lp3wQ9yB"
    text = f'x = "{first}Lp3wQ9yB"\ny = "abab" + "{second}"\n'
    shown = ToolSecrets(values=frozenset({first, second})).mask_text("a.py", text)
    _same_shape(text, shown)
    for piece in (first, second, "Lp3wQ9yB", "Lp3w", "Q9yB"):
        assert piece not in shown


def test_a_value_repeating_inside_itself_is_hidden_whole():
    from unvarnish.scanners.secret_mask import ToolSecrets

    value = "Zq8m" + "Zq8mZq8m"
    text = f'check("{value}Zq8m")\n'
    shown = ToolSecrets(values=frozenset({value})).mask_text("a.py", text)
    _same_shape(text, shown)
    assert "Zq8m" not in shown


def test_a_file_with_classic_mac_line_ends_is_masked_as_the_scanner_reads_it():
    """The scanner reads text with universal newlines, so a lone CR ends a line there; extract
    reads bytes, where the same file is one line and a per-line rule (a Kubernetes env value)
    would not match, and nothing outside the file hides the value."""
    from unvarnish.scanners.secret_mask import ToolSecrets

    value = "Zq8" + "mN2vX5pL"
    data = f"env:\r  - name: DB_PASSWORD\r    value: {value}\r".encode()
    shown = ToolSecrets().mask_bytes("deploy.yaml", data)
    assert len(shown) == len(data) and shown.count(b"\r") == data.count(b"\r")
    assert value.encode() not in shown and b"name: DB_PASSWORD" in shown
