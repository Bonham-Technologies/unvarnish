"""UNVAR-139: a requirements.txt line that is a URL with any scheme (`file://`, `file:/`,
`ftp://`) or a local path (`./pkgs/foo.whl`, `../lib`, `wheels/x.whl`, `/opt/x`, `~/x`, `C:\\x`)
is not a package name, so it declares no dependency."""

from __future__ import annotations

from pathlib import Path

from unvarnish.analysis.dependencies import parse_manifests
from unvarnish.analysis.languages import Classification
from unvarnish.phases import inventory
from unvarnish.schemas.inventory import FileRecord

REQUIREMENTS = """\
httpx==0.27
file:///tmp/x.whl
ftp://h/p.tar.gz
FILE:///tmp/upper.whl
svn+ssh://host/repo
./pkgs/foo.whl
../lib
.
-e .
/opt/wheels/bar-1.0-py3-none-any.whl
~/src/baz
C:\\wheels\\qux.whl
D:/wheels/quux.whl
file:/tmp/single-slash.whl
wheels/corge-1.0-py3-none-any.whl
vendor\\grault
E:wheels\\garply.whl
"""


def _deps(root: Path) -> dict[str, str | None]:
    (root / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
    files = [FileRecord(path="requirements.txt", bytes=1, lines=1, language=None,
                        classification=Classification.config, excluded=False,
                        exclusion_reason=None)]
    deps, _, failures = parse_manifests(root, files)
    assert failures == []
    return {d.name: d.constraint for d in deps}


def test_url_and_local_path_lines_declare_nothing(tmp_path: Path):
    assert _deps(tmp_path) == {"httpx": "==0.27"}


def test_inventory_records_version_names_the_fix():
    assert "local-paths" in inventory.DEPENDENCY_RECORDS
