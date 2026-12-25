from __future__ import annotations

import json
import logging
import shutil
import tempfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.analysis.context import context_findings
from unvarnish.artifacts import read_artifact
from unvarnish.config import BrandingConfig, active_triage
from unvarnish.engagement import Engagement
from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
from unvarnish.export.graphviz import render_with_dot
from unvarnish.export.pandoc import DEFAULT_AUTHOR, export_markdown, run_pandoc
from unvarnish.export.register import register_csv, register_json, register_rows
from unvarnish.export.sbom import cyclonedx_document, licence_status
from unvarnish.export.tools import (
    check_toolchain,
    installed_weasyprint_version,
    untagged_pdf_reason,
)
from unvarnish.phases.compare import stale_comparison_docs, stale_comparison_warning
from unvarnish.render.diagram import Diagram
from unvarnish.scanners.secrets import redact_text
from unvarnish.schemas.diagrams import DiagramSet
from unvarnish.schemas.inventory import Dependencies

log = logging.getLogger("unvarnish.export")
DOC_NAMES = ("architecture", "findings", "requirements", "comparison", "brief")
ENGAGEMENT_DOCS = ("comparison", "brief")  # one per engagement, not per tool
FORMATS = ("docx", "html", "pdf")  # the documents; `--format all` and the default
DATA_FORMATS = ("sarif", "csv")  # each tool's findings as data; opt-in, no pandoc
SBOM_FORMATS = ("cyclonedx",)  # each tool's dependencies as an SBOM; opt-in, no pandoc
REGISTER_FORMATS = ("register",)  # one row per tool, as CSV and JSON; opt-in, no pandoc
ENGAGEMENT = "engagement"


class ExportItem(BaseModel):
    doc: str
    tool: str
    fmt: str
    path: str | None = None  # relative to the engagement root
    status: Literal["ok", "skipped", "failed"]
    detail: str = ""


class ExportReport(BaseModel):
    items: list[ExportItem] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)  # about the whole export, shown once

    @property
    def ok(self) -> list[ExportItem]:
        return [i for i in self.items if i.status == "ok"]

    @property
    def failed(self) -> list[ExportItem]:
        return [i for i in self.items if i.status == "failed"]

    @property
    def skipped(self) -> list[ExportItem]:
        return [i for i in self.items if i.status == "skipped"]


def template_kind(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in (".docx", ".css"):
        return suffix[1:]
    raise ValueError(f"--template must be a .docx or .css file, not {path.name}")


def check_template(template: Path | None, formats: Sequence[str]) -> None:
    if template is None:
        return
    kind = template_kind(template)
    wants_docx = "docx" in formats
    wants_css = any(f in formats for f in ("html", "pdf"))
    if wants_docx and not wants_css and kind != "docx":
        raise ValueError(f"--template for docx must be a .docx reference document, "
                         f"not {template.name}")
    if wants_css and not wants_docx and kind != "css":
        raise ValueError(f"--template for html/pdf must be a .css stylesheet, "
                         f"not {template.name}")
    if wants_docx and wants_css:
        raise ValueError("--template applies to one kind of output; pass --format docx or "
                         "--format html/pdf with it")


def resolve_branding(eng: Engagement, template: Path | None,
                     formats: Sequence[str]) -> tuple[BrandingConfig, Path | None]:
    """Config paths resolve against the engagement (it is meant to be zipped and moved);
    --template resolves against the cwd. Every file that will be used must exist."""
    b = eng.config.report.branding

    def res(p: str | None) -> Path | None:
        return None if not p else (Path(p) if Path(p).is_absolute() else eng.root / p)

    ref, css = res(b.reference_docx), res(b.html_css)
    template = template.resolve() if template is not None else None
    checks: list[tuple[str, Path]] = []
    if template is not None:
        checks.append(("--template", template))
    else:
        if "docx" in formats and ref is not None:
            checks.append(("report.branding.reference_docx", ref))
        if any(f in formats for f in ("html", "pdf")) and css is not None:
            checks.append(("report.branding.html_css", css))
    for label, path in checks:
        if not path.is_file():
            raise ValueError(f"{label} not found: {path}")
    return BrandingConfig(reference_docx=str(ref) if ref else None,
                          html_css=str(css) if css else None), template


def _sources(eng: Engagement, docs: Sequence[str], tools: Sequence[str]
             ) -> list[tuple[str, str, Path, Path | None]]:
    """(doc, tool, markdown path, diagrams path) for every requested document."""
    out: list[tuple[str, str, Path, Path | None]] = []
    for tool in tools:
        p = eng.tool_paths(tool)
        for doc in docs:
            if doc in ENGAGEMENT_DOCS:
                continue
            md = {"architecture": p.architecture_doc, "findings": p.findings_doc,
                  "requirements": p.requirements_doc}[doc]
            out.append((doc, tool, md, p.diagrams))
    if "comparison" in docs:
        out.append(("comparison", ENGAGEMENT, eng.comparison_doc, eng.comparison_diagrams))
    if "brief" in docs:  # the brief has no diagrams
        out.append(("brief", ENGAGEMENT, eng.brief_doc, None))
    return out


def _unique(path: Path) -> Path:
    """`path`, or `name-2.ext`, `name-3.ext`, ... when an earlier export took the name."""
    n = 2
    candidate = path
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}-{n}{path.suffix}")
        n += 1
    return candidate


def _diagrams(path: Path | None) -> dict[str, Diagram]:
    if path is None or not path.exists():
        return {}
    try:
        return read_artifact(path, DiagramSet).data.diagrams
    except Exception as exc:
        log.warning("ignoring unreadable %s: %r", path, exc)
        return {}


def export_engagement(eng: Engagement, *, formats: Sequence[str], docs: Sequence[str] | None,
                      tools: Sequence[str] | None, template: Path | None,
                      timestamp: str | None = None,
                      render: Callable[[str, str], bytes] = render_with_dot,
                      pandoc: str = "pandoc") -> ExportReport:
    """Export every requested document in every requested format, and each tool's findings
    as SARIF or CSV, its dependencies as an SBOM and the register of the tools when asked.
    Raises ToolsMissing and ValueError before touching exports/; per-file conversion failures
    are recorded."""
    data_formats = [f for f in formats if f in DATA_FORMATS]
    sbom_formats = [f for f in formats if f in SBOM_FORMATS]
    register = any(f in REGISTER_FORMATS for f in formats)
    formats = [f for f in formats
               if f not in (*DATA_FORMATS, *SBOM_FORMATS, *REGISTER_FORMATS)]
    if template is not None and not formats:
        raise ValueError("--template applies to docx, html and pdf, not to sarif, csv, "
                         "cyclonedx or register")
    check_template(template, formats)  # the user's own mistakes first, whatever is installed
    branding, template = resolve_branding(eng, template, formats)
    if formats:  # sarif and csv are written here, without pandoc
        check_toolchain(formats, which=shutil.which)
    report = ExportReport()
    pdf_tagged = True
    if "pdf" in formats:  # an old weasyprint still exports, untagged, rather than failing
        reason = untagged_pdf_reason(installed_weasyprint_version())
        if reason is not None:
            # Debug, not warning: export configures no handler, so a warning would also reach
            # Python's last-resort handler and print twice; the CLI shows report.warnings.
            log.debug("%s", reason)
            report.warnings.append(reason)
            pdf_tagged = False
    # Naming tools exports their documents; the comparison and the brief only when asked for.
    docs = list(docs or (DOC_NAMES if tools is None else
                         [d for d in DOC_NAMES if d not in ENGAGEMENT_DOCS]))
    tools = list(tools or eng.tool_names())
    stamp = timestamp or datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    eng.exports_dir.mkdir(parents=True, exist_ok=True)
    # A stale brief or comparison still exports, with a warning (UNVAR-111). The check reads
    # every tool's artifacts, so it runs only when one of them is asked for, and as a hint it
    # never fails the export.
    asked = [d for d in ENGAGEMENT_DOCS if d in docs] if formats else []
    if register and "comparison" not in asked:  # its verdicts come from the comparison
        asked.append("comparison")
    try:
        stale = stale_comparison_docs(eng) if asked else []
    except Exception as exc:  # noqa: BLE001 - a hint must never fail the export
        log.debug("staleness check failed: %r", exc)
        stale = []
    for doc in (d for d in stale if d in asked):
        # Nothing is stale without a comparison.json; the register reads that file itself.
        if ((doc == "comparison" and register)
                or (eng.comparison_doc if doc == "comparison" else eng.brief_doc).exists()):
            report.warnings.append(stale_comparison_warning([doc]))
    for doc, tool, md, diagrams_path in _sources(eng, docs, tools):
        for fmt in formats:
            item = ExportItem(doc=doc, tool=tool, fmt=fmt, status="skipped")
            if not md.exists():
                item.detail = f"not rendered: {md.relative_to(eng.root)} does not exist"
                report.items.append(item)
                continue
            out = _unique(eng.exports_dir / f"{doc}-{tool}-{stamp}.{fmt}")
            with tempfile.TemporaryDirectory(prefix="unvarnish-export-") as tmp:
                try:
                    failures = export_markdown(
                        md, fmt, out, diagrams=_diagrams(diagrams_path),
                        branding=branding, template=template,
                        work_dir=Path(tmp), render=render, pandoc=pandoc,
                        # run_pandoc is looked up here so tests can patch this module
                        runner=run_pandoc, lang=eng.config.report.lang,
                        author=eng.config.consultant or DEFAULT_AUTHOR,
                        pdf_tagged=pdf_tagged)
                except Exception as exc:  # one failed conversion never kills the export
                    log.exception("export %s/%s/%s failed", doc, tool, fmt)
                    item.status, item.detail = "failed", str(exc)[:300]
                    out.unlink(missing_ok=True)
                    report.items.append(item)
                    continue
            item.status = "ok"
            item.path = out.relative_to(eng.root).as_posix()
            item.detail = "; ".join(failures) if failures else ""
            report.items.append(item)
    if "findings" in docs:  # sarif and csv are the findings document's data
        for tool in tools:
            for fmt in data_formats:
                report.items += _export_findings_data(eng, tool, fmt, stamp)
    for tool in tools:  # the SBOM is each tool's dependencies, whichever documents are asked
        for fmt in sbom_formats:
            report.items.append(_export_sbom(eng, tool, fmt, stamp))
    if register:  # one per engagement, whichever documents are asked for
        report.items += _export_register(eng, tools, stamp)
    return report


def _export_register(eng: Engagement, tools: Sequence[str], stamp: str) -> list[ExportItem]:
    """exports/register-engagement-<stamp>.csv and .json, one row per tool (UNVAR-257). The
    detail names the tools without measures and any artifact that could not be read."""
    fmt = REGISTER_FORMATS[0]
    written: list[Path] = []
    try:
        rows, notes = register_rows(eng, tools)
        if not rows:
            return [ExportItem(doc="register", tool=ENGAGEMENT, fmt=fmt, status="skipped",
                               detail="; ".join(notes) or "no tool has been analysed yet")]
        for suffix, text in (
                ("csv", register_csv(rows)),
                ("json", register_json(rows, client=eng.config.client, at=datetime.now(UTC)))):
            out = _unique(eng.exports_dir / f"register-{ENGAGEMENT}-{stamp}.{suffix}")
            written.append(out)
            out.write_text(text, encoding="utf-8", newline="")
    except Exception as exc:  # one failed export never kills the others
        log.exception("export register failed")
        for out in written:
            out.unlink(missing_ok=True)
        return [ExportItem(doc="register", tool=ENGAGEMENT, fmt=fmt, status="failed",
                           detail=redact_text(str(exc))[:300])]
    # The notes go on the first file only, so the command prints them once.
    return [ExportItem(doc="register", tool=ENGAGEMENT, fmt=fmt, status="ok",
                       detail="; ".join(notes) if n == 0 else "",
                       path=out.relative_to(eng.root).as_posix())
            for n, out in enumerate(written)]


def _export_sbom(eng: Engagement, tool: str, fmt: str, stamp: str) -> ExportItem:
    """exports/sbom-<tool>-<stamp>.cdx.json from dependencies.json, without osv-scanner
    (UNVAR-93). The item's detail says when licences were not checked."""
    p = eng.tool_paths(tool)
    if not p.dependencies.exists():
        return ExportItem(doc="sbom", tool=tool, fmt=fmt, status="skipped",
                          detail=f"not inventoried: {p.dependencies.relative_to(eng.root)} "
                                 "does not exist")
    out: Path | None = None
    try:
        deps = read_artifact(p.dependencies, Dependencies).data
        offline = eng.config.scanners.get("dependencies", {}).get("offline", True) is not False
        doc = cyclonedx_document(tool, deps, timestamp=datetime.now(UTC), offline=offline)
        n, out = 2, eng.exports_dir / f"sbom-{tool}-{stamp}.cdx.json"
        while out.exists():
            out, n = eng.exports_dir / f"sbom-{tool}-{stamp}-{n}.cdx.json", n + 1
        out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                       newline="")
    except Exception as exc:  # one failed export never kills the others
        log.exception("export sbom/%s/%s failed", tool, fmt)
        if out is not None:
            out.unlink(missing_ok=True)
        return ExportItem(doc="sbom", tool=tool, fmt=fmt, status="failed", detail=str(exc)[:300])
    status = licence_status(deps, offline)
    return ExportItem(doc="sbom", tool=tool, fmt=fmt, status="ok",
                      path=out.relative_to(eng.root).as_posix(),
                      detail="" if deps.licences_checked else f"licences: {status}")


def _export_findings_data(eng: Engagement, tool: str, fmt: str, stamp: str) -> list[ExportItem]:
    """exports/findings-<tool>-<stamp>.<fmt>; a SARIF log over GitHub's per-run result limit
    is split into -part1, -part2, ... files, one run each."""
    p = eng.tool_paths(tool)
    if not p.scanner_findings.exists():
        return [ExportItem(doc="findings", tool=tool, fmt=fmt, status="skipped",
                           detail=f"not scanned: {p.scanner_findings.relative_to(eng.root)} "
                                  "does not exist")]
    written: list[Path] = []
    try:
        findings = load_findings(p, active_triage(eng.config),
                                 context_findings(tool, eng.config))
        if fmt == "csv":
            payloads = [csv_text(findings)]
        else:
            payloads = [json.dumps(d, indent=2, ensure_ascii=False) + "\n"
                        for d in sarif_documents(tool, findings)]
        many = len(payloads) > 1
        for n, text in enumerate(payloads, start=1):
            out = _unique(eng.exports_dir /
                          f"findings-{tool}-{stamp}{f'-part{n}' if many else ''}.{fmt}")
            out.write_text(text, encoding="utf-8", newline="")
            written.append(out)
    except Exception as exc:  # one failed export never kills the others
        log.exception("export findings/%s/%s failed", tool, fmt)
        for out in written:
            out.unlink(missing_ok=True)
        return [ExportItem(doc="findings", tool=tool, fmt=fmt, status="failed",
                           detail=str(exc)[:300])]
    detail = (f"split into {len(written)} files: GitHub accepts at most 25,000 results per run"
              if len(written) > 1 else "")
    return [ExportItem(doc="findings", tool=tool, fmt=fmt, status="ok", detail=detail,
                       path=out.relative_to(eng.root).as_posix()) for out in written]
