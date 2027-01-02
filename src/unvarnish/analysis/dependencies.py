from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from unvarnish.analysis import nuget
from unvarnish.scanners.secrets import mask_spec, mask_userinfo
from unvarnish.schemas.inventory import DependencyRecord, FileRecord

FRAMEWORK_HINTS: dict[str, str] = {
    "django": "Django", "flask": "Flask", "fastapi": "FastAPI", "streamlit": "Streamlit",
    "gradio": "Gradio", "celery": "Celery", "sqlalchemy": "SQLAlchemy", "langchain": "LangChain",
    "react": "React", "next": "Next.js", "express": "Express", "vue": "Vue",
    "@angular/core": "Angular", "svelte": "Svelte", "nestjs": "NestJS", "@nestjs/core": "NestJS",
    "github.com/gin-gonic/gin": "Gin", "github.com/labstack/echo": "Echo",
    "github.com/gofiber/fiber": "Fiber",
    "actix-web": "Actix Web", "axum": "Axum", "rocket": "Rocket", "tokio": "Tokio",
    "spring-boot-starter": "Spring Boot", "rails": "Rails", "laravel/framework": "Laravel",
}

PY_OPTION_RE = re.compile(r"\s--[A-Za-z]")  # pip's per-requirement options: --hash=sha256:...
PY_COMMENT_RE = re.compile(r"(^|\s)#")  # pip's comment start; a "#" inside a URL is not one
# name, an optional PEP 508 extras list (commas and spaces allowed, UNVAR-143), then the rest.
# Possessive: a pyproject.toml string may hold a newline, and backtracking on it was cubic.
PY_SPLIT_RE = re.compile(r"^\s*+([A-Za-z0-9_.\-]++)\s*+(?:\[[^\]]*+\])?+\s*+(.*+)$")
# A requirement line that is a URL (any scheme) or a local path, not a package name (UNVAR-139).
PY_NOT_NAME_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|[./~]|[A-Za-z]:[\\/])")
GO_REQ_RE = re.compile(r"^\s*([\w./\-~]+)\s+(v[\w.+\-]+)")
POM_BLOCK_RE = re.compile(r"<dependency>(.*?)</dependency>", re.DOTALL)
POM_EXCLUSIONS_RE = re.compile(r"<exclusions>.*?</exclusions>", re.DOTALL)


def _framework_for(name: str) -> str | None:
    key = name.lower()
    if key in FRAMEWORK_HINTS:
        return FRAMEWORK_HINTS[key]
    for hint, label in FRAMEWORK_HINTS.items():
        if ("/" in hint or "-" in hint) and hint in key:
            return label
    return None


def _requirement_lines(text: str) -> list[str]:
    """A requirements file's lines with pip's backslash continuations joined, as
    `pip-compile --generate-hashes` writes them: the `--hash` options sit on the lines after
    the requirement (UNVAR-112). As in pip, a line holding a comment is never continued, so a
    comment ending in a backslash cannot swallow the next requirement."""
    out: list[str] = []
    cur = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\") and not PY_COMMENT_RE.search(line):
            cur += line[:-1] + " "
        else:
            out.append(cur + line)
            cur = ""
    if cur:
        out.append(cur)
    return out


def _py_requirement(line: str, manifest: str) -> DependencyRecord | None:
    # Masked before the comment is cut: a raw "#" in a URL password would otherwise cut the
    # password and leave its first part in the record (UNVAR-127).
    line = mask_userinfo(line).split("#", 1)[0].strip()
    # A bare URL line is skipped by its scheme alone, so a package named httpx or httplib2 is
    # still declared (UNVAR-129); so is a local path line (UNVAR-139).
    if not line or line.startswith(("-", "git+")) or PY_NOT_NAME_RE.match(line):
        return None
    m = PY_SPLIT_RE.match(line)
    # A name never runs into ":", "/" or "\\": `file:/x.whl`, `wheels/x.whl` and `C:x.whl` are
    # a URL or a path, not a requirement (UNVAR-139).
    if not m or m.group(2)[:1] in (":", "/", "\\"):
        return None
    name = m.group(1).lower()
    # An environment marker (`; python_version >= "3.8"`) and pip options (`--hash=...`) are not
    # part of the version constraint (UNVAR-112).
    # A URL requirement's marker needs whitespace before the ";" (PEP 508): the URL may hold one.
    rest = m.group(2)
    rest = re.split(r"\s;" if rest.startswith("@") else ";", rest, maxsplit=1)[0]
    constraint = PY_OPTION_RE.split(" " + rest)[0].strip()
    if constraint.startswith("(") and constraint.endswith(")"):
        constraint = constraint[1:-1].strip()  # PEP 508 parenthesised version spec
    constraint = constraint or None
    return DependencyRecord(ecosystem="pypi", name=name, constraint=constraint, manifest=manifest)


def _parse_package_json(text: str, manifest: str) -> list[DependencyRecord]:
    data = json.loads(text)
    out = []
    for key, dev in (("dependencies", False), ("devDependencies", True)):
        for name, constraint in (data.get(key) or {}).items():
            real, constraint, alias = _npm_alias(name, str(constraint))
            out.append(DependencyRecord(ecosystem="npm", name=real, constraint=constraint,
                                        manifest=manifest, dev=dev, alias=alias))
    return out


def _npm_alias(name: str, constraint: str) -> tuple[str, str | None, str | None]:
    """(package, constraint, alias) for a package.json entry. `"my-alias": "npm:lodash@^3"`
    installs lodash under the name my-alias: the record names lodash, with the range after
    its name as the constraint and my-alias kept as the alias (UNVAR-152). Any other entry
    comes back as it was."""
    c = constraint.strip()
    if not c.startswith("npm:"):
        return name, constraint, None
    rest = c[4:]
    at = rest.find("@", 1)
    real, rng = (rest[:at], rest[at + 1:]) if at > 0 else (rest, "")
    if real in ("", "@") or ":" in real:
        return name, constraint, None  # `npm:` or `npm:@` alone names nothing
    return real, rng or None, name


def _table_constraint(spec: object) -> str | None:
    """A Poetry or Cargo dependency value as one constraint string: the version, or a marker
    for a local path, a workspace member, or a git source (with its pinned revision)."""
    if isinstance(spec, str):
        return spec
    if not isinstance(spec, dict):
        return None
    if spec.get("version"):
        return str(spec["version"])
    if spec.get("path"):
        return f"path:{spec['path']}"
    if spec.get("workspace"):
        return "workspace"
    if spec.get("git"):
        rev = spec.get("rev") or spec.get("tag")
        return f"git:{spec['git']}" + (f"#rev={rev}" if rev else "")
    return None


def _parse_pyproject(text: str, manifest: str) -> list[DependencyRecord]:
    data = tomllib.loads(text)
    out = []
    for req in data.get("project", {}).get("dependencies", []) or []:
        rec = _py_requirement(req, manifest)
        if rec:
            out.append(rec)
    for group in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        for req in group:
            rec = _py_requirement(req, manifest)
            if rec:
                rec.dev = True
                out.append(rec)
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        out.append(DependencyRecord(ecosystem="pypi", name=name.lower(),
                                    constraint=_table_constraint(spec), manifest=manifest))
    return out


def _parse_go_mod(text: str, manifest: str) -> list[DependencyRecord]:
    out = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if stripped.startswith("require "):
            candidate: str | None = stripped[len("require "):]
        else:
            candidate = stripped if in_block else None
        if candidate is None:
            continue
        m = GO_REQ_RE.match(candidate)
        if m:
            out.append(DependencyRecord(ecosystem="go", name=m.group(1), constraint=m.group(2),
                                        manifest=manifest))
    return out


def _parse_composer_json(text: str, manifest: str) -> list[DependencyRecord]:
    """`require` and `require-dev`; a name without a vendor ("php", "ext-json") is the
    platform, not a package."""
    data = json.loads(text)
    out = []
    for key, dev in (("require", False), ("require-dev", True)):
        for name, constraint in (data.get(key) or {}).items():
            if "/" in name:
                out.append(DependencyRecord(ecosystem="packagist", name=name.lower(),
                                            constraint=str(constraint), manifest=manifest,
                                            dev=dev))
    return out


def _parse_cargo(text: str, manifest: str) -> list[DependencyRecord]:
    data = tomllib.loads(text)
    out = []
    for table, dev in (("dependencies", False), ("dev-dependencies", True),
                       ("build-dependencies", True)):
        for name, spec in (data.get(table) or {}).items():
            out.append(DependencyRecord(ecosystem="cargo", name=name,
                                        constraint=_table_constraint(spec),
                                        manifest=manifest, dev=dev))
    return out


def _pom_tag(block: str, tag: str) -> str | None:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", block, re.DOTALL)
    return m.group(1).strip() if m and m.group(1).strip() else None


def _parse_pom(text: str, manifest: str) -> list[DependencyRecord]:
    """One record per <dependency> block; a block without <version> is managed by a BOM or
    parent, so its constraint is None. Exclusions inside a block are not dependencies."""
    out = []
    for block in POM_BLOCK_RE.findall(text):
        block = POM_EXCLUSIONS_RE.sub("", block)
        group, artifact = _pom_tag(block, "groupId"), _pom_tag(block, "artifactId")
        if group and artifact:
            out.append(DependencyRecord(ecosystem="maven", name=f"{group}:{artifact}",
                                        constraint=_pom_tag(block, "version"),
                                        manifest=manifest))
    return out


def parse_manifests(
    source_root: Path, files: list[FileRecord]
) -> tuple[list[DependencyRecord], list[str], list[str]]:
    """Returns (dependencies, frameworks, failures).

    A malformed manifest is recorded as a failure, never raised.
    """
    deps: list[DependencyRecord] = []
    failures: list[str] = []
    for rec in files:
        if rec.excluded:
            continue
        name = Path(rec.path).name
        path = source_root / rec.path
        try:
            text = path.read_text(errors="replace", encoding="utf-8")
            if name == "package.json":
                deps += _parse_package_json(text, rec.path)
            elif name == "pyproject.toml":
                deps += _parse_pyproject(text, rec.path)
            elif name.startswith("requirements") and name.endswith(".txt"):
                reqs = (_py_requirement(ln, rec.path) for ln in _requirement_lines(text))
                deps += [r for r in reqs if r]
            elif name == "go.mod":
                deps += _parse_go_mod(text, rec.path)
            elif name == "Cargo.toml":
                deps += _parse_cargo(text, rec.path)
            elif name == "pom.xml":
                deps += _parse_pom(text, rec.path)
            elif name == "composer.json":
                deps += _parse_composer_json(text, rec.path)
        except Exception as exc:  # one bad manifest never kills a run
            failures.append(f"{rec.path}: could not parse manifest ({exc!r})")
    packages, nuget_failures = nuget.read_manifests(source_root, files)
    deps += packages
    failures += nuget_failures
    for d in deps:  # one place for every parser: a URL's user:password never leaves here,
        if d.constraint:  # nor a scheme-less git spec's (`github:user:password@org/repo`)
            d.constraint = mask_spec(mask_userinfo(d.constraint))
    return deps, frameworks_of(deps), failures


def frameworks_of(deps: list[DependencyRecord]) -> list[str]:
    """The frameworks the tool's direct dependencies name; one a library pulls in
    transitively is not the tool's framework."""
    return sorted({fw for d in deps if d.direct and (fw := _framework_for(d.name))})
