"""UNVAR-129: a requirements.txt line is skipped as a URL only when it is one (`http://`,
`https://`), never because the package's name starts with "http"."""

from __future__ import annotations

from pathlib import Path

from unvarnish.analysis.dependencies import parse_manifests
from unvarnish.analysis.languages import Classification
from unvarnish.phases import inventory
from unvarnish.schemas.inventory import FileRecord

REQUIREMENTS = """\
httpx==0.27.0
httplib2>=0.22
HTTPCore~=1.0
http-ece
https://example.com/pkg-1.0-py3-none-any.whl
http://mirror.example.com/other-2.0.tar.gz
HTTPS://example.com/upper.whl
"""


def _deps(root: Path) -> dict[str, str | None]:
    (root / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
    files = [FileRecord(path="requirements.txt", bytes=1, lines=1, language=None,
                        classification=Classification.config, excluded=False,
                        exclusion_reason=None)]
    deps, _, failures = parse_manifests(root, files)
    assert failures == []
    return {d.name: d.constraint for d in deps}


def test_packages_whose_names_start_with_http_are_declared(tmp_path: Path):
    deps = _deps(tmp_path)
    assert deps["httpx"] == "==0.27.0"
    assert deps["httplib2"] == ">=0.22"
    assert deps["httpcore"] == "~=1.0"
    assert "http-ece" in deps


def test_bare_url_lines_are_still_skipped(tmp_path: Path):
    deps = _deps(tmp_path)
    assert set(deps) == {"httpx", "httplib2", "httpcore", "http-ece"}


def test_inventory_records_version_names_the_fix():
    assert "http-names" in inventory.DEPENDENCY_RECORDS
