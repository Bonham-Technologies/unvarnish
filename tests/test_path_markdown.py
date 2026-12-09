"""File names in scanner finding text (UNVAR-131).

A path a scanner writes into a finding's summary goes through `code_span`, so a name such as
``we`ird|na[me](x).py`` shows as written in every document instead of opening a link, and its
backtick cannot pair with another one in the paragraph. A file whose name holds a backslash,
which a finding's evidence cannot cite, is left out of the scan with a note rather than
failing the scanner.
"""

import os
import re
import subprocess
from pathlib import Path

from unvarnish.artifacts import read_artifact
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.schemas.scan import ScannerFindings

WEIRD = "we`ird|na[me](x)"
LINK = re.compile(r"\[me\]\(x\)")
SPAN = re.compile(r"`[^`\n]*`")
KEY = "AKIA" + "Z7Q3V5X2W9R4T6YP"  # built from fragments (UNVAR-36)
TOKEN = "q8" + "Zr4Lm2Vx9Tk7Wp3Hs6Nb1Cy5"


def _long(n: int) -> str:
    return "".join(f"value_{i} = {i}\n" for i in range(n))


def _pile(root: Path) -> Path:
    src = root / "pile"
    src.mkdir()
    (src / f"{WEIRD}.py").write_text(_long(1600), encoding="utf-8")  # oversized file
    (src / f"{WEIRD}.bin").write_bytes(b"\0\1\2\3" * 300_000)  # large binary
    (src / f"{WEIRD}.cfg").write_text(f"aws_key = {KEY}\n", encoding="utf-8")  # secret
    env = src / WEIRD
    env.mkdir()
    (env / ".env").write_text(f"STRIPE_SECRET={TOKEN}\n", encoding="utf-8")  # credentials
    (src / "back\\slash.py").write_text(_long(1600), encoding="utf-8")
    return src


def _outside_code_spans(doc: str) -> list[str]:
    return [SPAN.sub("", line) for line in doc.splitlines() if "ird" in line]


def test_weird_file_names_stay_code_spans_and_backslash_names_do_not_fail(
        engagement, tmp_path: Path):
    ingest_tool(engagement, "t", str(_pile(tmp_path)), "files")
    ctx = build_context(engagement, "t")
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)

    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert scan.skipped == []  # every scanner finished
    by_scanner = {f.scanner for f in scan.findings}
    assert {"oversized_files", "vendored_bulk", "secrets", "client_exposure"} <= by_scanner
    for f in scan.findings:
        for text in (f.title, f.summary, f.impact, f.remediation):
            if "ird" in text:
                assert f"`{WEIRD.replace('`', chr(39))}" in text, (f.scanner, text)
    assert any("back\\slash.py" in n and "backslash" in n for n in scan.notes)

    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "na[me](x)" in doc
    for rest in _outside_code_spans(doc):
        assert not LINK.search(rest), rest
        assert "`" not in rest, rest


def test_secrets_in_history_under_a_backslash_name_do_not_fail_the_scanner(
        engagement, tmp_path: Path, monkeypatch):
    """A key committed to a file named with a backslash, then deleted, is in git history
    only: the built-in rules and gitleaks both find it there, and the secrets scanner notes
    the file instead of failing on its path."""
    from tests.test_gitleaks import fake_gitleaks, item

    monkeypatch.delenv("UNVARNISH_DISABLE_GITLEAKS", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    name = "back\\slash.py"

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c",
                        "user.email=t@example.invalid", *args], check=True,
                       capture_output=True)

    git("init", "-q")
    (repo / name).write_text(f'AWS_ACCESS_KEY_ID = "{KEY}"\n', encoding="utf-8")
    (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "add")
    git("rm", "-q", name)
    git("commit", "-qm", "remove")
    history = [item(name, 1, commit="e" * 40, rule="aws-access-token")]
    bindir = fake_gitleaks(tmp_path, tree=[], history=history)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")

    ingest_tool(engagement, "h", str(repo), "repo")
    ctx = build_context(engagement, "h")
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert scan.skipped == []
    assert "secrets" in scan.scanners_run
    assert any(n.startswith("secrets:") and "`back\\slash.py`" in n for n in scan.notes)
