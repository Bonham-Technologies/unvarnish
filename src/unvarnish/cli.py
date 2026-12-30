from __future__ import annotations

import errno
import json
import os
import tempfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.table import Column, Table

from unvarnish.analysis.context import context_warnings
from unvarnish.analysis.delta import BaselineError, load_baseline
from unvarnish.analysis.triage import same_severity_warnings, triage_warnings
from unvarnish.artifacts import read_artifact, write_artifact
from unvarnish.ask.index import load_or_build_index
from unvarnish.ask.loop import run_question, session_name, write_session
from unvarnish.ask.tools import AskTools
from unvarnish.config import (
    ConfigError,
    EngagementConfig,
    Prices,
    UnsupportedSchemaVersion,
    apply_overrides,
    has_key,
    read_yaml,
    redact_secrets,
    scanner_option_problems,
    unknown_keys,
    user_config_path,
)
from unvarnish.engagement import Engagement, EngagementError, NotAnEngagement
from unvarnish.export.exporter import (
    DATA_FORMATS,
    DOC_NAMES,
    FORMATS,
    REGISTER_FORMATS,
    SBOM_FORMATS,
    export_engagement,
)
from unvarnish.export.tools import ToolsMissing
from unvarnish.lock import EngagementLock, EngagementLocked
from unvarnish.model.base import (
    Backend,
    BackendConfigError,
    BackendError,
    BackendUnavailable,
    CompletionRequest,
    Message,
    ModelRefusal,
)
from unvarnish.model.batch import RETENTION_NOTICE, batch_configured
from unvarnish.model.budget import BudgetExceeded, BudgetTracker, load_ledger, record_cost
from unvarnish.model.cache import CachingBackend, clear_cache
from unvarnish.model.estimate import estimate_high, estimate_plan
from unvarnish.model.limit import allow_new_calls, stop_new_calls
from unvarnish.model.probe import PROBE_CAP_TOKENS, probe_context
from unvarnish.model.registry import (
    NoModelConfigured,
    build_backend,
    keychain_problems,
    resolve_backend,
    resolve_model_ref,
)
from unvarnish.model.retention import retention_notes
from unvarnish.model.selftest import run_selftest, selftest_target
from unvarnish.model.structured import StructuredOutputError, complete_structured
from unvarnish.phases import default_phases
from unvarnish.phases.base import (
    PhaseRunner,
    PhaseStatus,
    build_context,
    is_fresh,
    load_run_record,
    missing_source,
    record_run,
)
from unvarnish.phases.compare import (
    ENGAGEMENT_TOOL,
    EngagementContext,
    comparison_phases,
    run_comparison,
    stale_comparison_docs,
    stale_comparison_warning,
)
from unvarnish.phases.ingest import (
    IngestError,
    ingest_tool,
    load_tool_meta,
    partial_clone_remote,
    plan_from_dir,
    registered_origins,
    resolve_source_root,
)
from unvarnish.scanners import external as sarif_import
from unvarnish.scanners import load_scanners
from unvarnish.scanners.cwe import NO_CWE, rule_cwe
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.scanners.reviewer_text import OPTION as REVIEWER_OPTION
from unvarnish.scanners.reviewer_text import SCANNER as REVIEWER_SCANNER
from unvarnish.scanners.sast import NAME as SAST
from unvarnish.scanners.sast import rules_in_force
from unvarnish.schemas.analysis import ExtractState, UnitExtraction
from unvarnish.schemas.cost import (
    BATCH_RATE,
    CostEntry,
    RunOutcome,
    Usage,
    priced,
    tokens_text,
)
from unvarnish.schemas.delta import DELTA_SCHEMA_VERSION, BaselineSnapshot
from unvarnish.schemas.rollup import ModulesIndex
from unvarnish.schemas.usage_report import PhaseEstimate, estimate_report, usage_report
from unvarnish.schemas.verify import ModelFindings
from unvarnish.util.env import env_flag
from unvarnish.util.gitcmd import GitError, is_git_repo
from unvarnish.util.logging import setup_run_logging
from unvarnish.util.plural import plural, pluralize

app = typer.Typer(
    name="unvarnish",
    help="Unattended vetting of vibe-coded internal tools.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _version_callback(value: bool) -> None:
    if value:
        from unvarnish import __version__

        console.print(f"unvarnish {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", help="Show version and exit.", callback=_version_callback, is_eager=True
    ),
) -> None:
    """Unvarnish: the unvarnished truth about internally built software."""


@app.command()
def init(
    directory: Path = typer.Argument(..., help="Directory to create the engagement in."),
    client: str | None = typer.Option(None, "--client", help="Client name."),
    consultant: str | None = typer.Option(None, "--consultant", help="Your firm's name."),
) -> None:
    """Create a new engagement workspace."""
    try:
        eng = Engagement.create(directory, client=client, consultant=consultant)
    except EngagementError as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=2) from exc
    except OSError as exc:
        _print_errors([_refusal(f"create an engagement in {directory.resolve()}", exc)])
        raise typer.Exit(code=2) from exc
    console.print(f"Created engagement at [bold]{escape(str(eng.root))}[/bold]")
    if not client:
        console.print("Note: the documents will carry no client name; set one with "
                      "[cyan]--client[/cyan], or as [cyan]client:[/cyan] in "
                      "engagement.yaml.")
    if not consultant:
        console.print("Note: the documents will carry no firm name; set one with "
                      "[cyan]--consultant[/cyan], or as [cyan]consultant:[/cyan] in "
                      "engagement.yaml.")
    console.print("Next: [cyan]unvarnish add <name> --repo <url|path>[/cyan] from inside it.")


ENGAGEMENT_MOUNT = "/engagement"


def _warn_unmounted() -> None:
    """In the Docker image, an engagement folder that is not mounted vanishes with the
    container."""
    if env_flag("UNVARNISH_IN_DOCKER") and not os.path.ismount(ENGAGEMENT_MOUNT):
        try:
            os.lstat(ENGAGEMENT_MOUNT)
        except PermissionError:  # mounted, but SELinux refuses it; ismount says False for that
            return
        except OSError:  # no such folder: nothing is mounted there
            pass
        err_console.print(f"[yellow]warning:[/yellow] {ENGAGEMENT_MOUNT} is not mounted, so "
                          "everything written will be lost when the container exits; add "
                          f"-v <your engagement folder>:{ENGAGEMENT_MOUNT}", soft_wrap=True)


def _print_errors(problems: list[str]) -> None:
    """One `error:` line per problem; redacted, and escaped so a value like [t1 is shown, not
    eaten as markup."""
    for line in problems:
        err_console.print(f"[red]error:[/red] {escape(redact_secrets(line))}", soft_wrap=True,
                          highlight=False)


MOUNT_HINT = ("In a container, check the -v option: the cause is a read-only mount (`:ro`), a "
              "missing SELinux label (add `:Z` on RHEL and Fedora), or rootless Podman without "
              "`--userns=keep-id`")


def _refusal(action: str, exc: OSError) -> str:
    """Why the file system refused `action`; in a container, also what about the mount can cause
    it (UNVAR-255). A full disk, say, is not the mount's doing."""
    line = f"cannot {action}: {exc.strerror or exc}"
    if env_flag("UNVARNISH_IN_DOCKER") and (isinstance(exc, PermissionError)
                                            or exc.errno == errno.EROFS):
        line += f". {MOUNT_HINT}"
    return line


def _write_refusal(folder: Path) -> str | None:
    """Why no file can be created in `folder`, proved by creating one; None when one can."""
    try:
        with tempfile.NamedTemporaryFile(prefix=".unvarnish-write-check-", dir=folder):
            return None
    except OSError as exc:
        return _refusal(f"write to {folder}", exc)


def _find_engagement(start: Path) -> Engagement:
    """`Engagement.find`, for every command: one that is there but cannot be loaded or read is
    an error line and exit 2. NotAnEngagement is the caller's to judge."""
    try:
        return Engagement.find(start)
    except ConfigError as exc:  # invalid YAML or values (UNVAR-50)
        _print_errors(exc.problems)
        # The problem line names the file and the reason; only a container has more to say.
        if isinstance(exc.__cause__, PermissionError) and env_flag("UNVARNISH_IN_DOCKER"):
            _print_errors([_refusal("read the configuration", exc.__cause__)])
        raise typer.Exit(code=2) from exc
    except UnsupportedSchemaVersion as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    except PermissionError as exc:  # SELinux refuses even to say whether a file is there
        _print_errors([_refusal(f"read {exc.filename or start}", exc)])
        raise typer.Exit(code=2) from exc


def _load_engagement(engagement: Path | None, *, writes: bool = False) -> Engagement:
    """The engagement a command works on. `writes`: the command is about to write it, so an
    unwritable folder stops it here, before any work (UNVAR-255)."""
    _warn_unmounted()
    try:
        eng = _find_engagement(engagement or Path.cwd())
    except NotAnEngagement as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    if writes and (refusal := _write_refusal(eng.root)) is not None:
        _print_errors([refusal])
        raise typer.Exit(code=2)
    return eng


@contextmanager
def _engagement_lock(eng: Engagement, command: str) -> Iterator[None]:
    """Hold the engagement lock for a command that spends tokens or writes artifacts; a second
    such command on the same engagement exits 2 naming the holder. Read-only commands (status,
    cost, export, run --dry-run) never take it."""
    lock = EngagementLock(eng.lock_file, command=command,
                          stale_after=timedelta(minutes=eng.config.pipeline.lock_stale_minutes))
    try:
        stale = lock.acquire()
    except EngagementLocked as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True,
                          highlight=False)
        raise typer.Exit(code=2) from exc
    except OSError as exc:  # e.g. the file belongs to another user (a root container run)
        err_console.print(f"[red]error:[/red] cannot lock the engagement: "
                          f"{escape(str(exc))}", soft_wrap=True, highlight=False)
        raise typer.Exit(code=2) from exc
    if stale is not None:
        err_console.print(f"[yellow]warning:[/yellow] {escape(stale.describe())}",
                          soft_wrap=True, highlight=False)
    try:
        yield
    finally:  # normal exit, typer.Exit, an error, or Ctrl-C
        lock.release()


EngagementOption = typer.Option(
    None, "--engagement", "-e", help="Engagement directory (default: search upward from cwd)."
)


@app.command(context_settings={"allow_extra_args": True})
def add(
    ctx: typer.Context,
    name: str | None = typer.Argument(None, help="Tool name: lowercase, digits, - and _."),
    repo: str | None = typer.Option(None, "--repo", help="Git URL or local repo path."),
    files: Path | None = typer.Option(None, "--files", help="Directory of loose files."),
    from_dir: Path | None = typer.Option(
        None, "--from-dir",
        help="Add every git repo and folder in this directory, each under a tool name made "
             "from its folder name; no NAME. Offline."),
    branch: str | None = typer.Option(None, "--branch", help="Branch to check out."),
    link: bool = typer.Option(
        False, "--link",
        help="Record the local path instead of copying it; use with --repo or --files, or "
             "with --from-dir for each folder.",
    ),
    engagement: Path | None = EngagementOption,
) -> None:
    """Register a tool and ingest its source, or every tool in a folder (--from-dir)."""
    if ctx.args:  # `add z --link PATH`: --link is a flag, so PATH lands here (UNVAR-86)
        extra = " ".join(ctx.args)
        if link and repo is None and files is None:
            err_console.print(
                f"[red]error:[/red] --link takes no path; name the source with --repo or "
                f"--files: unvarnish add {escape(name or 'NAME')} --link --repo PATH "
                "(or --files DIR)",
                soft_wrap=True, highlight=False)
        else:
            err_console.print(
                f"[red]error:[/red] unexpected {pluralize(len(ctx.args), 'argument')} "
                f"{escape(extra)}" + ("" if repo is not None or files is not None else
                                      "; name the source with --repo URL|PATH or --files DIR"),
                soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    if from_dir is not None:
        if name is not None or repo is not None or files is not None or branch is not None:
            err_console.print("[red]error:[/red] --from-dir takes no NAME, --repo, --files or "
                              "--branch: each folder's name becomes its tool's name",
                              soft_wrap=True, highlight=False)
            raise typer.Exit(code=2)
        _add_from_dir(_load_engagement(engagement, writes=True), from_dir, link=link)
        return
    if name is None:
        err_console.print("[red]error:[/red] name the tool: unvarnish add NAME --repo URL|PATH "
                          "(or --files DIR), or add a folder of tools with --from-dir DIR",
                          soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    if (repo is None) == (files is None):
        err_console.print("[red]error:[/red] pass exactly one of --repo or --files")
        raise typer.Exit(code=2)
    eng = _load_engagement(engagement, writes=True)
    origin = repo if repo is not None else str(files)
    kind = "link" if link else ("repo" if repo is not None else "files")
    try:
        meta = ingest_tool(eng, name, origin, kind, branch=branch)
    except (IngestError, ValueError) as exc:  # one line, so a path in it stays copyable
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True,
                          highlight=False)
        raise typer.Exit(code=2) from exc
    where = meta.source_path if kind == "link" else f"tools/{name}/source"
    console.print(f"Added [bold]{escape(name)}[/bold] ({kind}) at {escape(str(where))}")
    if meta.commit:
        console.print(f"  commit {meta.commit[:12]} on {meta.branch}")
    if kind != "files":
        _warn_partial_clone(resolve_source_root(eng, meta), name)


def _warn_partial_clone(source: Path, name: str) -> None:
    """One warning line when the tool's repository is a partial clone (UNVAR-245): every git
    call runs with lazy fetches off, which git before 2.44 ignores. The remote's kind only,
    never its URL."""
    try:
        # a linked folder with no .git of its own would name the repository around it
        remote = partial_clone_remote(source) if is_git_repo(source) else None
    except GitError:  # UntrustedRepoError included: the scan says what it can't read
        return
    if remote is not None:
        err_console.print(f"[yellow]warning:[/yellow] {escape(name)} is a partial clone: it "
                          f"fetches missing objects from {remote}. Unvarnish turns those "
                          "fetches off (git 2.44 or later; older git still fetches)",
                          soft_wrap=True, highlight=False)


def _add_from_dir(eng: Engagement, src: Path, *, link: bool) -> None:
    """`add --from-dir` (UNVAR-233): every repo and folder in `src`, one line each for what was
    added, renamed, skipped or could not be added, then a total. Exit 1 when a folder could not
    be added (the others are), 2 when `src` is not a folder or is the engagement's own."""
    if not src.is_dir():
        err_console.print(f"[red]error:[/red] {escape(str(src.resolve()))} "
                          f"{'is not a folder' if src.exists() else 'does not exist'}",
                          soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    resolved = src.resolve()
    if resolved == eng.root.resolve() or resolved.is_relative_to(eng.tools_dir.resolve()):
        err_console.print(f"[red]error:[/red] {escape(str(resolved))} is this engagement's own "
                          "folder; name the folder that holds the client's tools",
                          soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    plans = plan_from_dir(src, eng.tool_names(), eng.root, link=link,
                          origins=registered_origins(eng))
    added = renamed = skipped = failed = 0
    for plan in plans:
        folder = escape(plan.folder.name)
        if plan.skip is not None:
            skipped += 1
            console.print(f"Skipped {folder}: {escape(plan.skip)}", soft_wrap=True,
                          highlight=False)
            continue
        assert plan.name is not None and plan.kind is not None
        try:
            meta = ingest_tool(eng, plan.name, str(plan.folder), plan.kind,
                               confine=resolved)
        # OSError: a copy the file system refused (an unreadable file) costs this folder only
        except (IngestError, ValueError, OSError) as exc:
            failed += 1
            err_console.print(f"[red]error:[/red] {folder}: {escape(str(exc))}", soft_wrap=True,
                              highlight=False)
            continue
        added += 1
        where = meta.source_path if plan.kind == "link" else f"tools/{plan.name}/source"
        line = f"Added {escape(plan.name)} ({plan.kind}) at {escape(str(where))}"
        if plan.renamed:
            renamed += 1
            line += f", renamed from '{folder}' {plan.renamed}"
        console.print(line, soft_wrap=True, highlight=False)
    total = f"Added {plural(added, 'tool')}"
    if renamed:
        total += f" ({renamed} renamed)"
    total += f", skipped {skipped}"
    if failed:
        total += f", {failed} failed"
    console.print(total + ".", highlight=False)
    if added:
        console.print("Next: [cyan]unvarnish run --no-model[/cyan] for the scanners on every "
                      "tool, then [cyan]unvarnish compare --no-model[/cyan] for the review-first "
                      "order in comparison/comparison.md.", soft_wrap=True)
    if failed:
        raise typer.Exit(code=1)


def _shown(text: str) -> str:
    """A line for the console: redacted, hidden characters escaped, markup escaped."""
    return escape(sarif_import.clean(text, 300))


@app.command("add-results")
def add_results(
    tool: str = typer.Argument(..., help="The tool the results belong to."),
    file: Path | None = typer.Argument(None, help="A SARIF 2.1.0 file to import."),
    replace: bool = typer.Option(False, "--replace",
                                 help="Overwrite a different file stored under the same name."),
    as_name: str | None = typer.Option(None, "--as", help="Store the file under this name."),
    list_: bool = typer.Option(False, "--list", help="List the tool's stored results files."),
    remove: str | None = typer.Option(None, "--remove",
                                      help="Delete one added results file, named as --list "
                                           "shows it."),
    engagement: Path | None = EngagementOption,
) -> None:
    """Import results from a scanner the client already runs (SARIF 2.1.0); the next scan
    turns them into findings."""
    actions = sum([file is not None, list_, remove is not None])
    if actions != 1:
        err_console.print("[red]error:[/red] pass exactly one of FILE, --list or --remove",
                          soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    if (replace or as_name is not None) and file is None:
        err_console.print("[red]error:[/red] --replace and --as go with FILE", soft_wrap=True,
                          highlight=False)
        raise typer.Exit(code=2)
    eng = _load_engagement(engagement, writes=not list_)
    paths = eng.tool_paths(tool)
    if tool not in eng.tool_names() or not paths.meta_file.is_file():
        err_console.print(f"[red]error:[/red] no tool named {_shown(tool)}; add it first "
                          "with `unvarnish add`", soft_wrap=True, highlight=False)
        raise typer.Exit(code=2)
    options = dict(eng.config.scanners.get(sarif_import.NAME, {}))
    if list_:
        stored = sarif_import.list_results(paths, options, tool)
        if not stored:
            console.print(f"No results files for {escape(tool)}.")
        for item in stored:
            origin = item.origin if item.configured is None else (
                f"config: {_shown(item.configured)}")
            console.print(f"{escape(item.name)} ({origin})", soft_wrap=True, highlight=False)
        return
    with _engagement_lock(eng, "add-results"):
        if remove is not None:
            try:
                removed = sarif_import.remove_result(paths, remove)
            except sarif_import.AddResultsError as exc:
                err_console.print(f"[red]error:[/red] {_shown(str(exc))}", soft_wrap=True,
                                  highlight=False)
                raise typer.Exit(code=2) from exc
            if not removed:
                err_console.print(f"[red]error:[/red] no added results file named "
                                  f"{_shown(remove)}; see `unvarnish add-results "
                                  f"{escape(tool)} --list` for the names",
                                  soft_wrap=True, highlight=False)
                raise typer.Exit(code=2)
            console.print(f"Removed {escape(remove)}; the next scan of {escape(tool)} drops "
                          "its findings.")
            return
        assert file is not None
        try:
            stored_as, status = sarif_import.add_result(paths, file, name=as_name,
                                                        replace=replace)
        except sarif_import.AddResultsError as exc:
            err_console.print(f"[red]error:[/red] {_shown(str(exc))}", soft_wrap=True,
                              highlight=False)
            raise typer.Exit(code=2) from exc
    if status == "unchanged":
        console.print(f"{escape(stored_as)} is already imported for {escape(tool)}; nothing "
                      "changed.")
    else:
        console.print(f"{'Replaced' if status == 'replaced' else 'Imported'} "
                      f"{escape(stored_as)} for {escape(tool)}; the next scan "
                      f"(`unvarnish run {escape(tool)}`) turns it into findings.")


def _select_tools(eng: Engagement, tools: list[str] | None) -> list[str]:
    known = eng.tool_names()
    if not known:
        err_console.print(
            "[red]error:[/red] no tools in this engagement; use [cyan]unvarnish add[/cyan] first"
        )
        raise typer.Exit(code=2)
    if not tools:
        return known
    unknown = [t for t in tools if t not in known]
    if unknown:
        err_console.print(
            f"[red]error:[/red] unknown {pluralize(len(unknown), 'tool')}: "
            f"{escape(', '.join(unknown))}; "
            f"known: {escape(', '.join(known))}"
        )
        raise typer.Exit(code=2)
    return list(tools)


MISSING_TOOL_YAML = "tool.yaml not found; remove it from engagement.yaml or add it again"


def _missing_tool_yaml(eng: Engagement, names: list[str]) -> list[str]:
    """The tools registered in engagement.yaml whose tools/<name>/tool.yaml is gone."""
    return [n for n in names if not eng.tool_paths(n).meta_file.exists()]


def _refuse_invalid_tools(eng: Engagement, names: list[str]) -> None:
    """A tool.yaml that is there but cannot be read stops the command before any work: one
    error line per problem, exit 2 (UNVAR-50). A missing one is _report_missing_tools's."""
    problems: list[str] = []
    for name in names:
        paths = eng.tool_paths(name)
        if paths.meta_file.exists():
            try:
                load_tool_meta(paths)
            except ConfigError as exc:
                problems += exc.problems
    if problems:
        _print_errors(problems)
        raise typer.Exit(code=2)


def _report_missing_tools(eng: Engagement, names: list[str]) -> list[str]:
    """Print one error line per named tool whose tool.yaml is gone; return those tools. A
    tool.yaml that is there but invalid stops the command first (exit 2)."""
    _refuse_invalid_tools(eng, names)
    missing = _missing_tool_yaml(eng, names)
    for name in missing:
        err_console.print(f"[red]error:[/red] {escape(name)}: {MISSING_TOOL_YAML}", soft_wrap=True)
    return missing


def _refuse_missing_tools(eng: Engagement, names: list[str]) -> None:
    """Commands that need every named tool intact: one line per missing tool, exit 2."""
    if _report_missing_tools(eng, names):
        raise typer.Exit(code=2)


def _prefixed(values, incomplete: str) -> list[str]:
    return [v for v in values if v.startswith(incomplete.lower())]


def _phase_names() -> list[str]:
    return [p.name for p in default_phases()]


def complete_phase(incomplete: str) -> list[str]:
    """Shell completion for `run --phase`: the pipeline's phase names."""
    return _prefixed(_phase_names(), incomplete)


def complete_format(incomplete: str) -> list[str]:
    """Shell completion for `export --format`."""
    return _prefixed((*FORMATS, *DATA_FORMATS, *SBOM_FORMATS, *REGISTER_FORMATS, "all"),
                     incomplete)


def complete_doc(incomplete: str) -> list[str]:
    """Shell completion for `export --doc`."""
    return _prefixed(DOC_NAMES, incomplete)


def _lower(value: str | list[str] | None) -> str | list[str] | None:
    """Option callback: phase, format and document names are lower case."""
    if value is None or isinstance(value, str):
        return value and value.lower()
    return [v.lower() for v in value]


NoModelOption = typer.Option(
    False, "--no-model",
    help="Deterministic phases only: no model is called, even with one configured. Model "
         "phases are skipped and documents carry no model-written text.")


@app.command()
def run(
    tools: list[str] | None = typer.Argument(None, help="Tools to run (default: all)."),
    phase: str | None = typer.Option(
        None, "--phase", autocompletion=complete_phase, callback=_lower,
        help=f"Run only this phase: {', '.join(_phase_names())}."),
    force: bool = typer.Option(False, "--force", help="Rerun phases even if fresh."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would run; change nothing."),
    as_json: bool = typer.Option(
        False, "--json",
        help="With --dry-run: print the estimate as one JSON object (docs/operations.md, "
             "\"JSON outputs\")."),
    model: list[str] | None = typer.Option(
        None, "--model",
        help="[PHASE=]BACKEND:MODEL[@EFFORT] for this command only, over UNVARNISH_MODEL and "
             "engagement.yaml; repeat for several phases."),
    max_tokens: int | None = typer.Option(
        None, "--max-tokens",
        help="Token cap for this command only, over UNVARNISH_MAX_TOKENS and "
             "budget.max_tokens."),
    baseline: Path | None = typer.Option(
        None, "--baseline",
        help="A previous review to compare with: its engagement folder, a tool folder, or a "
             "findings artifact. findings.md gains a 'Since the previous review' section."),
    no_model: bool = NoModelOption,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug detail on the console."),
    engagement: Path | None = EngagementOption,
) -> None:
    """Run outstanding phases for one or more tools."""
    eng = _load_engagement(engagement, writes=not dry_run)
    if as_json and not dry_run:  # a misused flag, not a run: the last outcome stays
        err_console.print("[red]error:[/red] --json goes with --dry-run; for what a run spent, "
                          "use [cyan]unvarnish cost --json[/cyan]", soft_wrap=True)
        raise typer.Exit(code=2)
    if no_model and model:
        err_console.print("[red]error:[/red] --no-model and --model contradict each other; "
                          "pass one", soft_wrap=True)
        raise typer.Exit(code=2)
    if not dry_run:  # an outcome left from an earlier run must not pass for this one's
        _forget_last_run(eng)
    _apply_flag_overrides(eng, model or [], max_tokens)
    if no_model:
        _drop_models(eng)
    names = _select_tools(eng, tools)
    missing = _report_missing_tools(eng, names)
    names = [n for n in names if n not in missing]
    if not names:
        raise typer.Exit(code=2)
    snapshots = _resolve_baseline(baseline, names) if baseline is not None else None
    runner = PhaseRunner(default_phases())
    if dry_run:  # read-only, so it needs no engagement lock
        # A keychain key without keyring would stop the real run at its first model phase,
        # after the scanners (UNVAR-183): say so now.
        if problems := keychain_problems(eng.config):
            _print_errors(problems)
            raise typer.Exit(code=2)
        would_run, estimates = _dry_run_plan(eng, names, runner, phase=phase, force=force,
                                             estimate=not no_model)
        if as_json:
            report = estimate_report(estimates, would_run=would_run,
                                     max_tokens=eng.config.budget.max_tokens)
            typer.echo(report.model_dump_json(indent=2))
        else:
            _print_dry_run(would_run, estimates, phase=phase, missing=missing)
        if missing:
            _report_missing_summary(missing, ran=False)
            raise typer.Exit(code=2)
        return
    if no_model:
        _warn_reviewed_lose_prose(eng, names)
    with _engagement_lock(eng, "run"):
        if snapshots is not None:
            _write_baselines(eng, snapshots)
        _run_tools(eng, names, runner, phase=phase, force=force, verbose=verbose,
                   missing=missing)


def _forget_last_run(eng: Engagement) -> None:
    """Remove the previous run's outcome as a run starts (never in a dry run), so a run
    refused before it starts (a held lock, an unknown tool) leaves none behind."""
    try:
        eng.last_run_file.unlink(missing_ok=True)
    except OSError as exc:
        err_console.print(f"[yellow]warning:[/yellow] cannot remove "
                          f"{escape(str(eng.last_run_file))}: {escape(str(exc))}",
                          soft_wrap=True, highlight=False)


def _apply_flag_overrides(eng: Engagement, models: list[str], max_tokens: int | None) -> None:
    """`run --model` and `--max-tokens`, over the environment's overrides and the files, for
    this command only (UNVAR-228). A bad value exits 2."""
    if not models and max_tokens is None:
        return
    try:
        data = apply_overrides(eng.config.model_dump(mode="json"), models=models,
                               max_tokens=max_tokens, model_source="--model",
                               max_tokens_source="--max-tokens")
        config = EngagementConfig.model_validate(data)
    except ConfigError as exc:
        _print_errors(exc.problems)
        raise typer.Exit(code=2) from exc
    except ValidationError as exc:
        _print_errors([str(exc)])
        raise typer.Exit(code=2) from exc
    if eng.file_config is None:
        eng.file_config = eng.config
    eng.config = config


def _drop_models(eng: Engagement) -> None:
    """`--no-model` (UNVAR-233): no model for any phase, for this command only, so every
    model phase takes the path it takes when none is configured (skipped, no call) and the
    rest run as usual. Never saved, like `--model`."""
    data = eng.config.model_dump(mode="json")
    data["models"].update(default=None, phases={}, refusal_fallback=None)
    if eng.file_config is None:
        eng.file_config = eng.config
    eng.config = EngagementConfig.model_validate(data)
    err_console.print("--no-model: deterministic phases only; no model is called.",
                      highlight=False)


def _warn_reviewed_lose_prose(eng: Engagement, names: list[str]) -> None:
    """`run --no-model` re-renders a model-reviewed tool's documents without the model's
    prose (UNVAR-233, a known issue): name those tools, so prose-less documents are not
    found only at export."""
    reviewed = [n for n in names if eng.tool_paths(n).tool_model.exists()]
    if reviewed:
        err_console.print(
            f"[yellow]warning:[/yellow] {escape(', '.join(reviewed))} had a model review; "
            "--no-model re-renders their documents without the model's prose. A plain "
            "[cyan]unvarnish run[/cyan] re-renders them from the response cache.",
            soft_wrap=True, highlight=False)


def _dry_run_plan(eng: Engagement, names: list[str], runner: PhaseRunner, *,
                  phase: str | None, force: bool, estimate: bool = True
                  ) -> tuple[dict[str, list[str]], list[PhaseEstimate]]:
    """The phases a run would start for each tool, and each model phase's estimate: the
    figures the dry run's table and its JSON both show. `estimate` False (`--no-model`): no
    estimate, since no model phase will call one."""
    tracker = BudgetTracker(eng.config.budget.max_tokens)
    would_run: dict[str, list[str]] = {}
    estimates: list[PhaseEstimate] = []
    for name in names:
        ctx = build_context(eng, name, budget=tracker)
        try:
            planned = runner.plan(ctx, force=force, only=phase)
        except ValueError as exc:  # unknown phase
            err_console.print(f"[red]error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from exc
        would_run[name] = [p.name for p in planned]
        if not estimate:
            continue
        for p_name, est in estimate_plan(ctx, would_run[name]).items():
            ref = resolve_model_ref(eng.config, p_name)
            usage, note = est if est is not None else (None,
                                                       "run split first for a token estimate")
            estimates.append(PhaseEstimate(
                tool=name, phase=p_name, backend=ref.backend if ref else None,
                model=ref.model if ref else None, batch=batch_configured(eng.config, p_name),
                price=_phase_price(eng, p_name), usage=usage,
                high=estimate_high(p_name, usage) if usage is not None else None, note=note))
    return would_run, estimates


def _print_dry_run(would_run: dict[str, list[str]], estimates: list[PhaseEstimate], *,
                   phase: str | None, missing: list[str]) -> None:
    table = Table("tool", "phase", "status", "detail", title="dry run")
    for name, planned in would_run.items():
        for p_name in planned:
            table.add_row(name, p_name, "would run", "")
        for e in (e for e in estimates if e.tool == name):
            if e.usage is None:
                table.add_row(name, e.phase, "estimate", e.note)
                continue
            detail = f"≈ {e.usage.total():,} tokens{_usd(e.usage, e.price, batch=e.batch)}"
            if e.high is not None:  # UNVAR-186
                high = _usd(e.high, e.price, batch=e.batch)
                detail += f", up to {e.high.total():,} tokens{high}"
            table.add_row(name, e.phase, "estimate", f"{detail} · {e.note}")
    if table.row_count:
        console.print(table)
    else:  # `phase` passed runner.plan's check, so it is a known name, safe as markup
        scope = " for the other tools" if missing else ""
        fresh = f"the {phase} phase is" if phase else "every phase is"
        console.print(f"Nothing to run{scope}: {fresh} fresh.")


def _resolve_baseline(path: Path, names: list[str]) -> dict[str, BaselineSnapshot | None]:
    """Each tool's previous review at `path`, read before anything runs; a baseline that
    cannot be used stops the run (exit 2) before any work."""
    try:
        snapshots = {name: load_baseline(path, name) for name in names}
    except BaselineError as exc:
        err_console.print(f"[red]error:[/red] baseline: {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    if not any(snapshots.values()):
        err_console.print(f"[red]error:[/red] baseline {escape(str(path))} has no findings for "
                          f"{escape(', '.join(names))}", soft_wrap=True)
        raise typer.Exit(code=2)
    for name, snap in snapshots.items():
        if snap is None:
            err_console.print(f"[yellow]warning:[/yellow] {escape(name)}: not in the baseline; no "
                              "comparison for it", soft_wrap=True)
    return snapshots


def _write_baselines(eng: Engagement, snapshots: dict[str, BaselineSnapshot | None]) -> None:
    """Snapshot the previous review into each tool's analysis/baseline.json before the phases
    run: later runs keep comparing with it, and a baseline taken from this engagement's own
    folder holds the results as they were. A new --baseline replaces the previous one, except
    one taken from the tool's own folder (UNVAR-48): a rerun would snapshot the results the
    first run just wrote, so the stored snapshot stays until its file is deleted."""
    for name, snap in snapshots.items():
        paths = eng.tool_paths(name)
        path = paths.baseline
        if snap is None:
            path.unlink(missing_ok=True)
        elif _is_own_folder(snap, paths.root) and _usable_snapshot(path):
            console.print(f"{name}: keeping the stored baseline; --baseline points into this "
                          f"tool's own folder. To take a new one, delete {escape(str(path))} "
                          "and rerun.", soft_wrap=True)
        elif not _same_snapshot(path, snap):
            write_artifact(path, snap, produced_by="baseline", inputs_hash="",
                           schema_version=DELTA_SCHEMA_VERSION)


def _is_own_folder(snap: BaselineSnapshot, tool_root: Path) -> bool:
    """`--baseline` resolved to this tool's own folder, or to an artifact inside it."""
    return Path(snap.info.source).is_relative_to(tool_root.resolve())


def _usable_snapshot(path: Path) -> bool:
    """The stored snapshot is one render can compare with. A missing, broken or old-schema
    file is replaced even from the own folder: render's failure says to rerun with
    --baseline, and keeping it would leave that advice with no effect."""
    try:
        return read_artifact(path, BaselineSnapshot).data.schema_version == DELTA_SCHEMA_VERSION
    except Exception:
        return False


def _same_snapshot(path: Path, snap: BaselineSnapshot) -> bool:
    """The snapshot on disk already holds `snap`: rewriting it would only change its timestamp,
    which the render phase hashes, so passing the same --baseline again would re-render."""
    try:
        return read_artifact(path, BaselineSnapshot).data == snap
    except Exception:  # missing or unreadable: write it
        return False


def _run_tools(eng: Engagement, names: list[str], runner: PhaseRunner, *, phase: str | None,
               force: bool, verbose: bool, missing: list[str]) -> None:
    """The real run, under the engagement lock. `missing` are the tools refused before the
    lock (no tool.yaml): reported after the others ran, exit 2. However it ends, its outcome
    goes to `.unvarnish/last-run.json` (UNVAR-228)."""
    started = datetime.now(UTC)
    tracker = BudgetTracker(eng.config.budget.max_tokens)
    code: int | None = None
    try:
        _run_tools_tracked(eng, names, runner, tracker, phase=phase, force=force,
                           verbose=verbose, missing=missing)
        code = 0
    except typer.Exit as exc:
        code = exc.exit_code
        raise
    finally:
        _write_last_run(eng, RunOutcome(
            started_at=started, finished_at=datetime.now(UTC), exit_code=code,
            stopped_at_cap=code == 3, interrupted=code == 130,
            max_tokens=tracker.max_tokens, counted_tokens=tracker.used))


def _write_last_run(eng: Engagement, outcome: RunOutcome) -> None:
    """Best effort: a write that fails (a read-only folder, a full disk) is reported and the
    run's own exit code stands."""
    try:
        eng.last_run_file.parent.mkdir(parents=True, exist_ok=True)
        write_artifact(eng.last_run_file, outcome, produced_by="run", inputs_hash="")
    except Exception as exc:  # noqa: BLE001 - never hide the run's own result behind this
        err_console.print(f"[yellow]warning:[/yellow] cannot write "
                          f"{escape(str(eng.last_run_file))}: {escape(str(exc))}",
                          soft_wrap=True, highlight=False)


def _run_tools_tracked(eng: Engagement, names: list[str], runner: PhaseRunner,
                       tracker: BudgetTracker, *, phase: str | None, force: bool, verbose: bool,
                       missing: list[str]) -> None:
    log_path = setup_run_logging(eng, verbose)
    table = Table("tool", "phase", "status", "detail", title="run")
    any_failed = False
    any_stopped = False

    def run_tool(name: str) -> list:
        ctx = build_context(eng, name, budget=tracker)
        try:
            results = runner.run(ctx, force=force, only=phase)
        except Exception as exc:
            partial = getattr(exc, "phase_results", None)
            if partial is not None:  # a backend outage: record how far the run got
                try:
                    record_run(ctx, partial)
                except Exception:  # noqa: BLE001, S110 - never hide the outage behind a write error
                    pass
            raise
        record_run(ctx, results)
        return results

    # Tools run in parallel; pipeline.concurrency still caps in-flight model calls across them.
    outcomes: dict[str, list | BaseException] = {}
    workers = max(1, min(eng.config.pipeline.parallel_tools, len(names)))
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tool")
    try:
        futures = {name: pool.submit(run_tool, name) for name in names}
        pending = set(futures.values())
        while pending:  # a timed wait, so Ctrl-C reaches this thread while tools run
            _, pending = wait(pending, timeout=0.1)
    except KeyboardInterrupt:
        # Ctrl-C reaches only this thread. Tell every phase to stop: calls in flight finish
        # and are recorded, nothing new starts, and stopped phases stay stale to resume.
        tracker.interrupt()
        stop_new_calls()
        err_console.print("Interrupted; waiting for model calls in flight to finish…")
        pool.shutdown(wait=True, cancel_futures=True)
        err_console.print("interrupted; rerun [cyan]unvarnish run[/cyan] to resume.")
        raise typer.Exit(code=130) from None
    finally:
        pool.shutdown(wait=True)
        allow_new_calls()  # the process may run again (tests, a notebook)
    for name, fut in futures.items():
        try:
            outcomes[name] = fut.result()
        except Exception as exc:  # reported below, in tool order
            outcomes[name] = exc
    for name in names:
        outcome = outcomes[name]
        if isinstance(outcome, ValueError):  # unknown phase
            err_console.print(f"[red]error:[/red] {escape(str(outcome))}")
            raise typer.Exit(code=2) from outcome
        if isinstance(outcome, (BackendConfigError, BackendUnavailable)):
            err_console.print(f"[red]error:[/red] {escape(name)}: {escape(str(outcome))}",
                              soft_wrap=True)
            if isinstance(outcome, BackendUnavailable):
                err_console.print("Check that the model server is running and reachable, then "
                                  "run [cyan]unvarnish config check[/cyan]; rerun "
                                  "[cyan]unvarnish run[/cyan] to resume.", soft_wrap=True)
            raise typer.Exit(code=2) from outcome
        if isinstance(outcome, BaseException):
            raise outcome
        for r in outcome:
            colour = {"ok": "green", "skipped": "dim", "failed": "red", "stopped": "yellow"}[
                r.status
            ]
            detail = escape(r.message or "")
            if r.failures:
                detail += f" [yellow]({plural(len(r.failures), 'recorded failure')})[/yellow]"
                any_failed = True
            if r.status == PhaseStatus.failed:
                any_failed = True
            if r.status == PhaseStatus.stopped:
                any_stopped = True
            table.add_row(name, r.phase, f"[{colour}]{r.status}[/{colour}]", detail)
    console.print(table)
    console.print(f"Log: {escape(str(log_path))}")
    _warn_triage(eng)
    try:  # the comparison and brief lag a changed tool until `compare` reruns (UNVAR-111)
        stale_docs = stale_comparison_docs(eng)
    except Exception:  # noqa: BLE001 - a hint must never fail the run
        stale_docs = []
    if stale_docs:
        note = escape(stale_comparison_warning(stale_docs))
        err_console.print(f"[yellow]warning:[/yellow] {note}", soft_wrap=True)
    if any_stopped:
        err_console.print("Budget cap reached; rerun [cyan]unvarnish run[/cyan] to resume.")
        if missing:
            _report_missing_summary(missing, ran=True)
        raise typer.Exit(code=3)
    if missing:
        _report_missing_summary(missing, ran=True)
        if any_failed:
            err_console.print("Run also completed with recorded failures; see "
                              "[cyan]unvarnish status[/cyan].")
        raise typer.Exit(code=2)
    if any_failed:
        err_console.print(
            "Run completed with recorded failures; see [cyan]unvarnish status[/cyan]."
        )
        raise typer.Exit(code=1)


def _warn_triage(eng: Engagement) -> None:
    """Triage entries that match nothing (UNVAR-132) or re-rate a finding to the severity it
    has (UNVAR-187), and business context for a tool the engagement does not have
    (UNVAR-135): a warning each, never a failure."""
    try:
        warnings = (triage_warnings(eng) + same_severity_warnings(eng)
                    + context_warnings(eng))
    except Exception:  # noqa: BLE001 - a hint must never fail the command
        warnings = []
    for w in warnings:
        err_console.print(f"[yellow]warning:[/yellow] {escape(w)}", soft_wrap=True)


def _report_missing_summary(missing: list[str], *, ran: bool) -> None:
    err_console.print(
        f"{plural(len(missing), 'tool')} could not run: {escape(', '.join(missing))} "
        f"({MISSING_TOOL_YAML}); "
        + ("the others ran. " if ran else "") + "exit code 2.", soft_wrap=True)


@app.command()
def compare(
    force: bool = typer.Option(False, "--force", help="Rerun even if fresh."),
    no_model: bool = NoModelOption,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug detail on the console."),
    engagement: Path | None = EngagementOption,
) -> None:
    """Compare every analysed tool: capability matrix, integration map, risk table, proposal."""
    eng = _load_engagement(engagement, writes=True)
    _select_tools(eng, None)  # exits 2 when the engagement has no tools
    if no_model:
        _drop_models(eng)
        _warn_comparison_loses_model_parts(eng)
    with _engagement_lock(eng, "compare"):
        _compare(eng, force=force, verbose=verbose)


def _warn_comparison_loses_model_parts(eng: Engagement) -> None:
    """`compare --no-model` over a comparison a model wrote rewrites comparison.json without
    the capability grouping and consolidation proposal, and comparison.md and brief.md
    without the model's prose (UNVAR-242, as `run --no-model` warns): say so before it does.
    A comparison that can't be read warns nothing; compare reports it."""
    try:
        data = json.loads(eng.comparison_file.read_text(encoding="utf-8")).get("data") or {}
    except (OSError, ValueError, AttributeError):
        return
    if isinstance(data, dict) and (data.get("model") or data.get("consolidation")):
        err_console.print(
            "[yellow]warning:[/yellow] comparison/comparison.json was written with a model; "
            "--no-model rewrites it without the capability grouping and consolidation "
            "proposal, and comparison.md and brief.md without the model's prose. A plain "
            "[cyan]unvarnish compare[/cyan] restores them from the response cache.",
            soft_wrap=True, highlight=False)


def _compare(eng: Engagement, *, force: bool, verbose: bool) -> None:
    log_path = setup_run_logging(eng, verbose)
    try:
        results = run_comparison(eng, force=force,
                                 budget=BudgetTracker(eng.config.budget.max_tokens))
    except (BackendConfigError, BackendUnavailable) as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    _warn_triage(eng)
    table = Table("phase", "status", "detail", title="compare")
    any_failed = any_stopped = False
    for r in results:
        colour = {"ok": "green", "skipped": "dim", "failed": "red", "stopped": "yellow"}[r.status]
        detail = escape(r.message or "")
        if r.failures:
            detail += f" [yellow]({plural(len(r.failures), 'recorded failure')})[/yellow]"
            any_failed = True
        any_failed = any_failed or r.status == PhaseStatus.failed
        any_stopped = any_stopped or r.status == PhaseStatus.stopped
        table.add_row(r.phase, f"[{colour}]{r.status}[/{colour}]", detail)
    console.print(table)
    console.print(f"Log: {escape(str(log_path))}")
    if results and results[0].not_ready:
        err_console.print(f"[red]error:[/red] {escape(str(results[0].message))}")
        raise typer.Exit(code=2)
    if any_stopped:
        err_console.print("Budget cap reached; rerun [cyan]unvarnish compare[/cyan] to resume.")
        raise typer.Exit(code=3)
    if any_failed:
        err_console.print("Compare completed with recorded failures; see comparison/failures.json.")
        raise typer.Exit(code=1)


@app.command()
def export(
    tools: list[str] | None = typer.Argument(None, help="Tools to export (default: all)."),
    fmt: list[str] = typer.Option(
        ["all"], "--format", autocompletion=complete_format, callback=_lower,
        help=f"{', '.join((*FORMATS, *DATA_FORMATS, *SBOM_FORMATS, *REGISTER_FORMATS))}, "
             "or all "
             f"({', '.join(FORMATS)}); "
             "repeat for several."),
    template: Path | None = typer.Option(None, "--template",
                                         help="A .docx reference (docx) or .css (html/pdf)."),
    doc: list[str] | None = typer.Option(
        None, "--doc", autocompletion=complete_doc, callback=_lower,
        help=f"{', '.join(DOC_NAMES)} (default: all)."),
    engagement: Path | None = EngagementOption,
) -> None:
    """Convert the rendered documents to DOCX, HTML, or PDF, findings to SARIF or CSV,
    dependencies to a CycloneDX SBOM, and the tools to a register (CSV and JSON), under
    exports/."""
    eng = _load_engagement(engagement)
    # Only exports/ is written, and it may be a writable mount in a read-only engagement.
    target = eng.exports_dir if eng.exports_dir.is_dir() else eng.root
    if (refusal := _write_refusal(target)) is not None:
        _print_errors([refusal])
        raise typer.Exit(code=2)
    names = _select_tools(eng, tools)
    _refuse_missing_tools(eng, names)
    formats = list(dict.fromkeys(fmt))
    if "all" in formats:  # the three documents; the data formats are only asked for by name
        formats = [*FORMATS, *(f for f in formats if f not in (*FORMATS, "all"))]
    known = (*FORMATS, *DATA_FORMATS, *SBOM_FORMATS, *REGISTER_FORMATS)
    if any(f not in known for f in formats):
        bad = ", ".join(f for f in formats if f not in known)
        err_console.print(f"[red]error:[/red] unknown format {escape(repr(bad))}; "
                          "use docx, html, pdf, sarif, csv, cyclonedx, register, or all")
        raise typer.Exit(code=2)
    unknown = [d for d in (doc or []) if d not in DOC_NAMES]
    if unknown:
        err_console.print(f"[red]error:[/red] unknown {pluralize(len(unknown), 'document')}: "
                          f"{escape(', '.join(unknown))}; known: {', '.join(DOC_NAMES)}")
        raise typer.Exit(code=2)
    if doc and "findings" not in doc and any(f in DATA_FORMATS for f in formats):
        # sarif and csv are written only from the findings document; refuse the whole request
        # (a mixed one too) before any conversion starts
        err_console.print("[red]error:[/red] sarif and csv come from the findings document; "
                          "add `--doc findings` or drop `--doc`", soft_wrap=True)
        raise typer.Exit(code=2)
    try:
        report = export_engagement(eng, formats=formats, docs=doc or None,
                                   tools=names if tools else None,
                                   template=template)
    except (ToolsMissing, ValueError) as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    table = Table("document", "tool", "format", "status", "detail", title="export")
    for col in table.columns:
        col.overflow = "fold"  # paths wrap instead of being cut with an ellipsis
    for i in report.items:
        colour = {"ok": "green", "skipped": "dim", "failed": "red"}[i.status]
        table.add_row(escape(i.doc), escape(i.tool), escape(i.fmt),
                      f"[{colour}]{i.status}[/{colour}]",
                      escape((i.path or i.detail) if i.status == "ok" else i.detail))
    console.print(table)
    for warning in report.warnings:
        err_console.print(f"[yellow]warning:[/yellow] {warning}", soft_wrap=True)
    for i in report.ok:
        if i.detail:  # diagram problems: the file exists but is missing something
            err_console.print(f"[yellow]warning:[/yellow] {escape(i.doc)}/{escape(i.tool)}/"
                              f"{escape(i.fmt)}: {escape(i.detail)}", soft_wrap=True)
    if not report.ok:
        if report.failed:
            n = len(report.failed)
            what = "The only conversion" if n == 1 else f"All {plural(n, 'conversion')}"
            err_console.print(f"{what} failed; see the table above and the log.")
        else:
            err_console.print("Nothing to export: run `unvarnish run` (and `compare`) first.")
        raise typer.Exit(code=1)
    console.print(f"{plural(len(report.ok), 'file')} written under exports/")
    if report.failed:
        err_console.print(f"{plural(len(report.failed), 'conversion')} failed; "
                          "see the table above.")
        raise typer.Exit(code=1)


@app.command()
def ask(
    question: str | None = typer.Argument(None, help="One question; omit for a session."),
    tool: str | None = typer.Option(None, "--tool", help="Restrict to one tool."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug detail on the console."),
    engagement: Path | None = EngagementOption,
) -> None:
    """Ask questions about the analysed tools; answers cite artifact ids and file paths."""
    eng = _load_engagement(engagement, writes=True)
    names = _select_tools(eng, None)
    if tool is not None and tool not in names:
        err_console.print(f"[red]error:[/red] unknown tool {escape(repr(tool))}; "
                          f"known: {escape(', '.join(names))}")
        raise typer.Exit(code=2)
    _refuse_missing_tools(eng, [tool] if tool is not None else names)
    try:
        backend = resolve_backend(eng, "ask")
    except NoModelConfigured as exc:
        err_console.print("[red]error:[/red] ask needs a model: set models.default in "
                          "engagement.yaml")
        raise typer.Exit(code=2) from exc
    except BackendConfigError as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    with _engagement_lock(eng, "ask"):
        _ask(eng, backend, question, tool=tool, verbose=verbose)


def _ask(eng: Engagement, backend, question: str | None, *, tool: str | None,
         verbose: bool) -> None:
    log_path = setup_run_logging(eng, verbose, prefix="ask")
    index, rebuilt = load_or_build_index(eng)
    if rebuilt:
        console.print(f"[dim]Index built: {plural(len(index.docs), 'document')}.[/dim]")
    tools = AskTools(eng, index)
    ref = resolve_model_ref(eng.config, "ask")
    effort = ref.effort if ref else None
    budget = BudgetTracker(eng.config.budget.max_tokens)
    max_calls = eng.config.ask.max_tool_calls
    started = datetime.now(UTC)
    results = []
    any_unanswered = False
    stopped = False

    def one(q: str) -> None:
        nonlocal any_unanswered, stopped
        res = run_question(eng, backend, tools, index, q, tool_filter=tool, budget=budget,
                           effort=effort, max_calls=max_calls)
        results.append(res)
        write_session(eng, results, started)
        if res.usage.total():
            record_cost(eng, CostEntry(tool=ENGAGEMENT_TOOL, phase="ask", backend=backend.name,
                                       model=backend.model, usage=res.usage,
                                       at=datetime.now(UTC)))
        console.print()
        console.print(escape(res.answer), soft_wrap=True)
        if res.verified:
            console.print("[dim]Citations:[/dim] " + escape(", ".join(res.citations)))
        elif res.completed:
            console.print("[yellow]Unverified: the answer cites no artifact ids or paths.[/yellow]")
        else:
            any_unanswered = True
        stopped = stopped or res.stopped_for_budget
        calls = sum(1 for s in res.steps if s.kind == "call")
        console.print(f"[dim]{plural(calls, 'tool call')}, {res.usage.total():,} tokens[/dim]")

    try:
        if question:
            one(question)
        else:
            console.print("Interactive session; type a question, or 'exit' to finish.")
            while True:
                try:
                    q = console.input("[bold]ask>[/bold] ").strip()
                except (EOFError, KeyboardInterrupt):
                    break  # Ctrl-D or Ctrl-C ends the session; it is still saved below
                if not q:
                    continue  # a blank line is not an answer to "exit?"
                if q.lower() in ("exit", "quit"):
                    break
                one(q)
                if stopped:
                    break
    except BackendUnavailable as exc:
        err_console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    if results:
        console.print(f"[dim]Session saved to ask-sessions/{session_name(started)}"
                      f" · log: {escape(str(log_path))}[/dim]")
    if stopped:
        err_console.print("Budget cap reached.")
        raise typer.Exit(code=3)
    if any_unanswered:
        raise typer.Exit(code=1)


def _phase_price(eng: Engagement, phase: str) -> Prices | None:
    ref = resolve_model_ref(eng.config, phase)
    return priced(eng.config.budget.prices, ref.model) if ref else None


def _usd(usage: Usage, prices: Prices | None, *, batch: bool = False) -> str:
    if prices is None:
        return ""
    if batch:  # the phase's calls go in message batches (UNVAR-94)
        return f" (≈ USD {usage.usd(prices) * BATCH_RATE:,.2f} at the batch rate)"
    return f" (≈ USD {usage.usd(prices):,.2f})"


@app.command()
def cost(
    engagement: Path | None = EngagementOption,
    as_json: bool = typer.Option(
        False, "--json",
        help="Print the spend as one JSON object, with how the last run ended "
             "(docs/operations.md, \"JSON outputs\")."),
) -> None:
    """Tokens spent per tool and phase, with an upper-bound cost when prices are configured."""
    eng = _load_engagement(engagement)
    try:
        ledger = load_ledger(eng)
    except Exception as exc:  # a corrupt ledger is reported, never a traceback
        err_console.print(f"[red]cost ledger unreadable:[/red] {escape(str(eng.cost_file))} "
                          f"({type(exc).__name__}); delete it to start a new ledger")
        if as_json:  # a script must not read "no spend" from it
            raise typer.Exit(code=1) from exc
        return
    prices = eng.config.budget.prices
    if as_json:
        report = usage_report(ledger.entries, prices, max_tokens=eng.config.budget.max_tokens,
                              last_run=_read_last_run(eng))
        typer.echo(report.model_dump_json(indent=2))
        return
    table = Table(title="cost ledger")
    for col in ("tool", "phase", "backend/model"):
        table.add_column(col, no_wrap=True)
    for col in ("input", "cache read", "cache write", "output"):
        table.add_column(col, justify="right")
    # Reasoning models (UNVAR-179): the part of the output spent thinking, when a server
    # reported it; the column appears only then, and is part of "output", not added to it.
    reasoning = any(e.usage.reasoning_tokens for e in ledger.entries)
    if reasoning:
        table.add_column("reasoning", justify="right")
    for e in ledger.entries:
        phase = f"{e.phase} (batch)" if e.batch else e.phase
        row = [escape(e.tool), escape(phase), escape(f"{e.backend}/{e.model}"),
               f"{e.usage.input_tokens:,}",
               f"{e.usage.cache_read_tokens:,}", f"{e.usage.cache_write_tokens:,}",
               f"{e.usage.output_tokens:,}"]
        if reasoning:
            row.append(f"{e.usage.reasoning_tokens:,}")
        table.add_row(*row)
    console.print(table)
    total = ledger.total()
    usd = ledger.estimate_usd(prices)
    cost_text = f" (≤ USD {usd:,.2f})" if usd is not None else ""
    console.print(f"Total: {tokens_text(total)}{cost_text}")
    if usd is not None and any(e.batch for e in ledger.entries):
        console.print(f"Entries marked (batch) are priced at the batch rate "
                      f"({BATCH_RATE:.0%} of the synchronous price).")
    if prices is not None and ledger.unpriced(prices):
        console.print(f"No price configured for: {escape(', '.join(ledger.unpriced(prices)))}")
    if eng.config.budget.max_tokens:
        console.print(f"Budget cap: {eng.config.budget.max_tokens:,} tokens per run")


def _read_last_run(eng: Engagement) -> RunOutcome | None:
    if not eng.last_run_file.exists():
        return None
    try:
        return read_artifact(eng.last_run_file, RunOutcome).data
    except Exception as exc:  # noqa: BLE001 - reported, and read as no outcome
        err_console.print(f"[yellow]warning:[/yellow] {escape(str(eng.last_run_file))} is "
                          f"unreadable ({type(exc).__name__}); last_run is null",
                          soft_wrap=True, highlight=False)
        return None


@app.command()
def status(engagement: Path | None = EngagementOption) -> None:
    """Show phase progress for every tool, one row per phase."""
    eng = _load_engagement(engagement)
    _refuse_invalid_tools(eng, eng.tool_names())
    phases = default_phases()
    title = escape(eng.config.client or eng.root.name)
    table = Table("tool", "phase", "state", title=f"status: {title}")
    for name in eng.tool_names():
        if name in _missing_tool_yaml(eng, [name]):
            table.add_row(name, "-", f"[red]missing[/red]: {MISSING_TOOL_YAML}",
                          end_section=True)
            continue
        ctx = build_context(eng, name)
        for p in phases:
            table.add_row(name, p.name, _safe_cell(p, ctx))
        try:
            record = load_run_record(ctx)
        except Exception:  # a corrupt record is reported, never fatal
            record = None
        if record is None:
            last = "[dim]never[/dim]"
        elif record.failures:
            last = f"[yellow]{plural(len(record.failures), 'failure')}[/yellow]"
        else:
            last = "[green]clean[/green]"
        table.add_row(name, "last run", last, end_section=True)
    ectx = EngagementContext(engagement=eng, budget=BudgetTracker(None))
    for p in comparison_phases():
        table.add_row("(engagement)", p.name, _safe_cell(p, ectx))
    console.print(table)


def _safe_cell(p, ctx) -> str:
    """A phase's status cell; an artifact that cannot be read shows as unreadable."""
    try:
        return _phase_cell(p, ctx)
    except Exception as exc:
        return f"[red]unreadable[/red] ({type(exc).__name__})"


def _phase_cell(p, ctx) -> str:
    if p.name == "inventory" and (missing := missing_source(ctx)) is not None:
        return f"[red]failed[/red]: {escape(missing)}"
    if p.name == "extract" and ctx.paths.extract_state.exists():
        st = read_artifact(ctx.paths.extract_state, ExtractState).data
        cell = f"{st.units_done}/{plural(st.units_total, 'unit')}"
        if st.backend_unreachable:
            cell += " stopped: backend unreachable"
        elif st.stopped_for_budget:
            cell += " budget-stopped"
        if st.units_failed:
            cell += f" ({st.units_failed} failed)"
        stopped = st.stopped_for_budget or st.backend_unreachable
        colour = "yellow" if (stopped or st.units_failed) else "green"
        return f"[{colour}]{cell}[/{colour}]"
    if p.name == "rollup_modules" and ctx.paths.modules_index.exists():
        mi = read_artifact(ctx.paths.modules_index, ModulesIndex).data
        cell = plural(len(mi.modules), "module")
        if mi.failed:
            cell += f" ({len(mi.failed)} failed)"
        if mi.stopped_for_budget:
            cell += " budget-stopped"
        colour = "yellow" if (mi.failed or mi.stopped_for_budget) else "green"
        return f"[{colour}]{cell}[/{colour}]"
    if p.name == "verify" and ctx.paths.model_findings.exists():
        mf = read_artifact(ctx.paths.model_findings, ModelFindings).data
        cell = f"{plural(len(mf.findings), 'finding')}, {mf.verified} verified"
        if mf.unverified:
            cell += f" ({mf.unverified} unverified)"
        if mf.documentation_only:  # capped at low (UNVAR-184)
            cell += f", {mf.documentation_only} on documentation only"
        if mf.stopped_for_budget:
            cell += " budget-stopped"
        colour = "yellow" if (mf.unverified or mf.stopped_for_budget) else "green"
        return f"[{colour}]{cell}[/{colour}]"
    if p.name == "render" and ctx.paths.render_state.exists():
        n_docs = sum(1 for d in (ctx.paths.findings_doc, ctx.paths.architecture_doc,
                                 ctx.paths.requirements_doc) if d.exists())
        fresh = is_fresh(p, ctx)
        colour = "green" if fresh else "yellow"
        return f"[{colour}]{plural(n_docs, 'doc')}{'' if fresh else ' (stale)'}[/{colour}]"
    outputs = p.outputs(ctx)
    if not all(o.exists() for o in outputs):
        return "[red]missing[/red]"
    if is_fresh(p, ctx):
        return "[green]fresh[/green]"
    return "[yellow]stale[/yellow]"


scanners_app = typer.Typer(help="Inspect scanners.", no_args_is_help=True)
app.add_typer(scanners_app, name="scanners")


@scanners_app.command("list")
def scanners_list(engagement: Path | None = EngagementOption) -> None:
    """List registered scanners and their effective options."""
    root = None
    try:
        eng = _find_engagement(engagement or Path.cwd())
        cfg, root = eng.config, eng.root
    except NotAnEngagement:
        cfg = EngagementConfig()
    table = Table("scanner", "category", "options")
    names = []
    for s in load_scanners():
        if s.name == sarif_import.NAME:  # reserved for the SARIF import (UNVAR-178)
            continue
        names.append(s.name)
        opts = cfg.scanners.get(s.name, {})
        rendered = escape(", ".join(f"{k}={_option_text(s.name, k, v)}"
                                    for k, v in opts.items())) or "—"
        table.add_row(s.name, str(s.category), rendered)
    console.print(table)
    external = cfg.scanners.get(sarif_import.NAME, {}) or {}
    shown = escape(", ".join(f"{k}={v}" for k, v in external.items())) or "—"
    console.print(f"{sarif_import.LABEL}: imports SARIF 2.1.0 files added with `unvarnish "
                  f"add-results` or listed in scanners.external.sarif; options: {shown}",
                  soft_wrap=True, highlight=False)
    if SAST in names:  # which rule sets a run would use (UNVAR-254)
        sast = cfg.scanners.get(SAST, {}) or {}
        console.print(f"{SAST}: rules in force: {escape(rules_in_force(sast, root))}",
                      soft_wrap=True, highlight=False)
    for s in load_scanners():
        rules = getattr(s, "rules", None)
        if not isinstance(rules, dict):
            continue
        # A scanner's rule table (UNVAR-98): severity and the effort band in force.
        overrides = (cfg.scanners.get(s.name, {}) or {}).get("effort") or {}
        bands = EFFORT_RULES.get(s.name, {})
        rule_table = Table(title=f"{s.name} rules")
        rule_table.add_column("rule id", no_wrap=True)
        for header in ("rule family", "severity level", "effort band", "CWE"):
            rule_table.add_column(header)
        for rule in rules.values():
            band = overrides.get(rule.id) or (bands[rule.id][0] if rule.id in bands else "—")
            # The rule's CWE ids, or the recorded reason it has none (UNVAR-230).
            cwe = (", ".join(rule_cwe(s.name, rule.id)) or NO_CWE.get((s.name, rule.id))
                   or "—")
            rule_table.add_row(rule.id, rule.family, str(rule.severity), str(band),
                               escape(cwe))
        console.print(rule_table)
    patterns = cfg.scanners.get("sensitive_data", {}).get("patterns")
    if "sensitive_data" in names and isinstance(patterns, dict):
        _print_sensitive_patterns(patterns)
    phrases = cfg.scanners.get(REVIEWER_SCANNER, {}).get(REVIEWER_OPTION)
    if REVIEWER_SCANNER in names and isinstance(phrases, dict):
        _print_reviewer_patterns(phrases)


def _option_text(scanner: str, key: str, value: object) -> str:
    """A scanner option as `scanners list` shows it in its table cell."""
    if scanner == "sensitive_data" and key == "patterns" and isinstance(value, dict):
        classes = value.get("classes")
        n = len(classes) if isinstance(classes, dict) else 0
        return f"{n} data classes (listed below)"
    if (scanner, key) == (REVIEWER_SCANNER, REVIEWER_OPTION) and isinstance(value, dict):
        groups = value.get("phrases")
        n = len(groups) if isinstance(groups, dict) else 0
        return f"{plural(n, 'phrase group')} (listed below)"
    return str(value)


def _print_reviewer_patterns(patterns: dict) -> None:
    """The phrases the reviewer_text rule looks for (UNVAR-256), with their word lists."""
    table = Table("group", "matches", title=f"{REVIEWER_SCANNER} {REVIEWER_OPTION}")
    for section, mark in (("phrases", ""), ("words", "@")):
        groups = patterns.get(section)
        for name, items in (groups.items() if isinstance(groups, dict) else []):
            sep = ", " if mark else "\n"
            shown = sep.join(str(i) for i in items) if isinstance(items, list) else str(items)
            table.add_row(escape(f"{mark}{name}"), escape(shown) or "off")
    console.print(table)


def _print_sensitive_patterns(patterns: dict) -> None:
    """The sensitive_data pattern set in effect (UNVAR-100): bundled, merged with any
    `scanners.sensitive_data.patterns` override."""
    def words(value: object) -> str:
        return ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)

    table = Table("data class", "class label", "field-name patterns", "not counted",
                  title="sensitive_data patterns")
    classes = patterns.get("classes")
    for key, spec in (classes.items() if isinstance(classes, dict) else []):
        spec = spec if isinstance(spec, dict) else {}
        table.add_row(escape(str(key)), escape(str(spec.get("label") or key)),
                      escape(words(spec.get("terms", []))),
                      escape(words(spec.get("exclude", []))) or "—")
    console.print(table)
    console.print(f"Never classified: {escape(words(patterns.get('ignore', [])))}; or a name "
                  f"ending in: {escape(words(patterns.get('ignore_suffixes', [])))}.",
                  soft_wrap=True, highlight=False)


grammars_app = typer.Typer(help="Tree-sitter grammars for code structure.",
                           no_args_is_help=True)
app.add_typer(grammars_app, name="grammars")


@grammars_app.command("fetch")
def grammars_fetch(
    cache_dir: Path | None = typer.Option(
        None, "--dir",
        help="Base directory for the grammars; set TREE_SITTER_LANGUAGE_PACK_CACHE_DIR to it "
             "when running. Default: the pack's cache (that variable, or ~/.cache)."),
    attempts: int = typer.Option(4, "--attempts", min=1, help="Download attempts."),
) -> None:
    """Download the grammars Unvarnish uses, so runs need no network for them."""
    from unvarnish.analysis import treesitter

    try:
        where, missing = treesitter.fetch_grammars(cache_dir, attempts=attempts)
    except treesitter.GrammarFetchError as exc:
        err_console.print(f"[red]error:[/red] grammar download failed, {escape(str(exc))}",
                          soft_wrap=True)
        raise typer.Exit(code=1) from exc
    total = len(treesitter.grammar_languages())
    console.print(f"{total - len(missing)} of {total} grammars in {escape(str(where))}",
                  soft_wrap=True)
    if missing:
        err_console.print(f"[red]error:[/red] still missing: {escape(', '.join(missing))}")
        raise typer.Exit(code=1)


@grammars_app.command("status")
def grammars_status() -> None:
    """Show which grammars load from the cache, without downloading anything."""
    from unvarnish.analysis import treesitter

    where, missing, total = treesitter.grammar_status()
    console.print(f"{total - len(missing)} of {total} grammars in {escape(where)}",
                  soft_wrap=True)
    if missing:
        console.print(f"missing: {escape(', '.join(missing))}; run `unvarnish grammars fetch`",
                      soft_wrap=True)
        raise typer.Exit(code=1)


eol_app = typer.Typer(help="End-of-life dates for runtimes and frameworks.",
                      no_args_is_help=True)
app.add_typer(eol_app, name="eol")


@eol_app.command("refresh")
def eol_refresh(
    data_dir: Path | None = typer.Option(
        None, "--dir",
        help="Folder for endoflife.json; set UNVARNISH_EOL_DIR to it when running. Default: "
             "that variable, else $XDG_DATA_HOME/unvarnish/eol or ~/.local/share/unvarnish/eol."),
    attempts: int = typer.Option(4, "--attempts", min=1, help="Download attempts per product."),
) -> None:
    """Download end-of-life dates from endoflife.date, so runs check them offline."""
    from unvarnish.analysis import eol

    def unwritable(exc: OSError) -> typer.Exit:
        where = data_dir or eol.data_dir()
        err_console.print(f"[red]error:[/red] cannot write to {escape(str(where))}: "
                          f"{escape(exc.strerror or str(exc))}; choose a writable folder "
                          "with --dir", soft_wrap=True)
        return typer.Exit(code=1)

    try:
        eol.ensure_writable(data_dir)
    except OSError as exc:
        raise unwritable(exc) from exc
    try:
        bundle = eol.build_bundle(attempts=attempts)
    except eol.EolFetchError as exc:
        err_console.print(f"[red]error:[/red] end-of-life download failed, {escape(str(exc))}; "
                          "the previous bundle, if any, is unchanged", soft_wrap=True)
        raise typer.Exit(code=1) from exc
    try:
        path = eol.write_bundle(bundle, data_dir)
    except OSError as exc:
        raise unwritable(exc) from exc
    console.print(f"{len(bundle.products)} products, data dated {bundle.fetched.isoformat()}, "
                  f"in {escape(str(path))}", soft_wrap=True)


vulndata_app = typer.Typer(help="Exploit data for dependency advisories: CISA KEV and EPSS.",
                           no_args_is_help=True)
app.add_typer(vulndata_app, name="vulndata")


@vulndata_app.command("refresh")
def vulndata_refresh(
    data_dir: Path | None = typer.Option(
        None, "--dir",
        help="Folder for vulndata.gz; set UNVARNISH_VULNDATA_DIR to it when running. Default: "
             "that variable, else the end-of-life data folder (see `eol refresh`)."),
    attempts: int = typer.Option(4, "--attempts", min=1, help="Download attempts per feed."),
    kev_url: str | None = typer.Option(
        None, "--kev-url", help="CISA KEV catalog JSON feed, for a mirror or a moved feed."),
    epss_url: str | None = typer.Option(
        None, "--epss-url", help="FIRST EPSS scores (gzipped CSV), for a mirror or a moved feed."),
) -> None:
    """Download CISA's known exploited vulnerabilities and FIRST's EPSS scores, so runs mark
    dependency advisories offline."""
    from unvarnish.analysis import vulndata

    def unwritable(exc: OSError) -> typer.Exit:
        where = data_dir or vulndata.data_dir()
        err_console.print(f"[red]error:[/red] cannot write to {escape(str(where))}: "
                          f"{escape(exc.strerror or str(exc))}; choose a writable folder "
                          "with --dir", soft_wrap=True)
        return typer.Exit(code=1)

    try:
        vulndata.ensure_writable(data_dir)
    except OSError as exc:
        raise unwritable(exc) from exc
    try:
        bundle, scores = vulndata.build_bundle(attempts=attempts,
                                               kev_url=kev_url or vulndata.KEV_URL,
                                               epss_url=epss_url or vulndata.EPSS_URL)
    except vulndata.VulnDataFetchError as exc:
        err_console.print(f"[red]error:[/red] exploit data download failed, "
                          f"{escape(str(exc))}; the previous bundle, if any, is unchanged",
                          soft_wrap=True)
        raise typer.Exit(code=1) from exc
    try:
        path = vulndata.write_bundle(bundle, scores, data_dir)
    except OSError as exc:
        raise unwritable(exc) from exc
    console.print(f"{len(bundle.kev)} known exploited CVEs and {bundle.epss_scores} EPSS "
                  f"scores, data dated {bundle.fetched.isoformat()}, in {escape(str(path))}",
                  soft_wrap=True)


@app.command()
def doctor(
    engagement: Path | None = typer.Option(
        None, "--engagement", "-e",
        help="Engagement directory (default: search upward from cwd; outside one, a new "
             "engagement's defaults)."),
    as_json: bool = typer.Option(False, "--json", help="Print the checks as JSON."),
    probe_backend: bool = typer.Option(
        False, "--probe-backend",
        help="Also check each model backend in use answers over the network (no key sent, "
             "no tokens spent)."),
) -> None:
    """Check the offline data and tools a run needs, their age, and how to refresh each,
    without touching the network. Exits 1 when anything the engagement needs is missing."""
    from unvarnish import doctor as checks
    from unvarnish.schemas.doctor import DoctorReport

    if engagement is not None:
        eng: Engagement | None = _load_engagement(engagement)
    else:
        try:
            eng = _find_engagement(Path.cwd())
        except NotAnEngagement:
            eng = None
    cfg = eng.config if eng is not None else EngagementConfig()
    today = datetime.now(UTC).date()
    rows = checks.run_checks(cfg, today=today,
                             engagement_root=eng.root if eng is not None else None)
    backends = checks.probe_backends(cfg) if probe_backend else None
    ready = all(r.ready for r in rows) and all(b.reachable for b in backends or [])
    report = DoctorReport(engagement=str(eng.root) if eng is not None else None,
                          checked=today, checks=rows, backends=backends, ready=ready)
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        raise typer.Exit(code=0 if ready else 1)

    colour = {"present": "green", "stale": "yellow"}
    # A command is folded, never cut short with an ellipsis: it is there to be copied.
    table = Table(*(Column(header, min_width=max(len(word) for word in header.split()),
                           overflow="fold")
                    for header in ("data or tool", "status", "date or version",
                                   "needed for", "refresh or install")))
    for r in rows:
        style = colour.get(r.status, "red" if r.needed else "yellow")
        when = r.version or ""
        if r.date:
            when = f"{r.date}, {plural(r.age_days or 0, 'day')} old (limit {r.max_age_days})"
        needed = escape(r.needed_for) if r.needed else f"[dim]{escape(r.needed_for)}[/dim]"
        show_refresh = r.kind == "data" or r.status not in ("present", "stale")
        table.add_row(escape(r.name), f"[{style}]{escape(r.status)}[/{style}]",
                      escape(when), needed,
                      escape(r.refresh) if show_refresh else "")
    console.print(table)
    # The table folds a long command across lines; the command of each item that is not simply
    # present, a stale one or one this engagement can do without included, is repeated here
    # whole, on one line, so it can be copied (UNVAR-147, UNVAR-241).
    for r in rows:
        if r.status != "present" and r.refresh:
            console.print(f"{escape(r.name)}: {escape(r.refresh)}", soft_wrap=True,
                          highlight=False)
    for r in rows:
        for line in (r.detail if r.status != "present" else None, r.note):
            if line:
                console.print(f"{escape(r.name)}: {escape(line)}", soft_wrap=True,
                              highlight=False)
    for b in backends or []:
        state = "[green]reachable[/green]" if b.reachable else "[red]unreachable[/red]"
        console.print(f"backend {escape(b.backend)} ({escape(b.url) or 'no URL'}): {state}, "
                      f"{escape(b.detail)}", soft_wrap=True, highlight=False)
    if backends == []:
        console.print("No model configured: no backend to probe.", highlight=False)
    if eng is None:
        console.print("No engagement here: checked against a new engagement's defaults "
                      "(-e <folder> checks one).", highlight=False, soft_wrap=True)
    else:
        console.print(f"Checked against {escape(str(eng.root))}.", highlight=False,
                      soft_wrap=True)
    if ready:
        console.print("[green]Ready[/green]: everything needed is here.", highlight=False)
        return
    missing = [r.name for r in rows if not r.ready]
    missing += [f"backend {b.backend}" for b in backends or [] if not b.reachable]
    console.print(f"[red]Not ready[/red]: {escape(', '.join(missing))}.", highlight=False,
                  soft_wrap=True)
    raise typer.Exit(code=1)


config_app = typer.Typer(help="Configuration commands.", no_args_is_help=True)
app.add_typer(config_app, name="config")
cache_app = typer.Typer(help="Model response cache.", no_args_is_help=True)
app.add_typer(cache_app, name="cache")


def _record_probe(eng: Engagement, backend: Backend, usage: Usage, *,
                  phase: str = "config-check") -> None:
    """Probes spend real tokens: they belong in the ledger like every other call. `config check`
    works on an engagement it cannot write, so a refused entry is a warning."""
    if not usage.total():
        return
    try:
        record_cost(eng, CostEntry(tool=ENGAGEMENT_TOOL, phase=phase,
                                   backend=backend.name, model=backend.model, usage=usage,
                                   at=datetime.now(UTC)))
    except OSError as exc:
        err_console.print(f"[yellow]warning:[/yellow] the probe's {usage.total():,} tokens are "
                          f"not in the cost ledger: "
                          f"{escape(_refusal(f'write {eng.cost_file}', exc))}",
                          soft_wrap=True, highlight=False)


@config_app.command("check")
def config_check(
    engagement: Path | None = EngagementOption,
    probe: bool = typer.Option(True, "--probe/--no-probe",
                               help="Send a tiny request to each backend."),
    probe_context_flag: bool = typer.Option(
        False, "--probe-context",
        help="Also send a long prompt to check the server really accepts its context window "
             "(costs one large request per model)."),
) -> None:
    """Validate engagement.yaml and probe the configured model backends."""
    eng = _load_engagement(engagement)
    raw = read_yaml(eng.config_file, eng.config_file.name) or {}
    for key in unknown_keys(raw):
        err_console.print(f"[yellow]warning:[/yellow] unknown setting "
                          f"{escape(redact_secrets(repr(key)))} is ignored", highlight=False)
    # Scanner options are free-form, so loading accepts a wrong type; the scanner would then
    # fail on every run (UNVAR-50). Blamed like load_config: the user config only when it
    # alone sets the key.
    user_file = user_config_path()
    user_raw = (read_yaml(user_file, str(user_file)) or {}) if user_file.exists() else {}
    option_problems: list[str] = []
    for key, problem in scanner_option_problems(eng.config.scanners):
        only_user = not has_key(raw, key) and has_key(user_raw, key)
        option_problems.append(f"{user_file if only_user else eng.config_file.name}: {problem}")
    # "other phases" resolves to models.default: every phase without an override uses it.
    phases = ["extract", *[p for p in eng.config.models.phases if p != "extract"],
              "other phases"]
    # Two-word headers wrap onto two lines in a narrow terminal instead of being cut to
    # "json_sche…" and "tool_call…" at 80 columns (UNVAR-83).
    table = Table(*(Column(header, min_width=max(len(word) for word in header.split()))
                    for header in ("phase", "backend", "model", "json schema",
                                   "tool calling", "context", "probe")))
    failed = bool(option_problems)
    errors: list[str] = list(option_problems)
    seen: set[tuple[str, str]] = set()
    unset: list[str] = []
    for phase in phases:
        ref = resolve_model_ref(eng.config, phase)
        if ref is None:
            unset.append(f"{escape(phase)}: no model configured (set models.default in "
                         "engagement.yaml)")
            continue
        if (ref.backend, ref.model) in seen:
            continue
        seen.add((ref.backend, ref.model))
        try:
            backend = resolve_backend(eng, phase)
            caps = backend.capabilities
            # A probe must reach the server: a cached reply says nothing about today's routing.
            live = backend.inner if isinstance(backend, CachingBackend) else backend
            result = "skipped"
            if probe:
                # Probe with the real extraction schema so unsupported keywords surface here,
                # not on the first unit of a long run.
                req = CompletionRequest(
                    system=("You describe code units as JSON. Set purpose to a short phrase, "
                            "keep every list empty, and set confidence to 0.5."),
                    messages=[Message(role="user", content="Unit: x = 1 (python, line 1)")],
                    max_tokens=1024, cache_system=False, effort="low",
                )
                try:
                    checked = complete_structured(live, req, UnitExtraction)
                except (StructuredOutputError, ModelRefusal) as exc:
                    _record_probe(eng, live, exc.usage)  # a failed probe still spent tokens
                    raise
                _record_probe(eng, live, checked.usage)
                result = "ok"  # a reply that parses against the schema is what we need
            if probe_context_flag:
                target = min(int(caps.context_window * 0.75), PROBE_CAP_TOKENS)
                ok, note = probe_context(live, target, partial(_record_probe, eng, live))
                result += " · context ok" if ok else " · [red]context truncated[/red]"
                if not ok:
                    failed = True
                    errors.append(f"{phase}: {note}")
            table.add_row(escape(phase), escape(ref.backend), escape(ref.model),
                          str(caps.json_schema),
                          str(caps.tool_calling), f"{caps.context_window:,}", result)
        except (BackendConfigError, BackendUnavailable, BackendError) as exc:
            failed = True
            table.add_row(escape(phase), escape(ref.backend), escape(ref.model), "-", "-", "-",
                          "[red]error[/red]")
            errors.append(f"{phase}: {exc}")
    if table.row_count:
        for line in unset:
            console.print(line)
        console.print(table)
    else:
        # No phase has a model: a header-only table reads as broken (UNVAR-83). Say what
        # works without one instead.
        console.print("No model configured: `unvarnish run` still runs the scanners and skips "
                      "the model phases. To add a model, set models.default in "
                      "engagement.yaml.", highlight=False, soft_wrap=True)
    # Batch mode changes where the provider keeps the replies (UNVAR-94): say so once per
    # backend, even when no phase uses it yet.
    for name, cfg in eng.config.backends.items():
        if cfg.batch:
            console.print(f"note: {escape(RETENTION_NOTICE.format(name=name))}",
                          highlight=False, soft_wrap=True)
    for note in retention_notes(eng.config):  # and what some models require (UNVAR-269)
        console.print(f"note: {escape(note)}", highlight=False, soft_wrap=True)
    _print_errors(errors)
    if failed:
        raise typer.Exit(code=2)


@cache_app.command("clear")
def cache_clear(
    engagement: Path | None = EngagementOption,
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
) -> None:
    """Delete cached model responses."""
    eng = _load_engagement(engagement, writes=True)
    if not yes and not typer.confirm("Delete all cached model responses?"):
        raise typer.Exit(code=1)
    n = clear_cache(eng.cache_dir / "responses")
    console.print(f"Removed {plural(n, 'cached response')}.")


model_app = typer.Typer(help="Model checks.", no_args_is_help=True)
app.add_typer(model_app, name="model")
SELFTEST_EXIT = {"pass": 0, "weak": 1, "unfit": 2}
SELFTEST_NO_MODEL = ("No model configured: nothing to test. Set models.default in "
                     "engagement.yaml, then run `unvarnish model selftest` again.")


@model_app.command("selftest")
def model_selftest(
    engagement: Path | None = EngagementOption,
    backend_name: str | None = typer.Option(
        None, "--backend",
        help="Backend to test (default: the one the extract phase uses)."),
    model_name: str | None = typer.Option(
        None, "--model", help="Model to test on that backend (default: the one the engagement "
                              "uses with it)."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Score the model on a small bundled fixture: pass, weak or unfit (exit 0, 1 or 2).

    Three requests at most four calls, recorded in the cost ledger and in
    model-selftest.json; nothing is downloaded."""
    eng = _load_engagement(engagement)
    try:
        ref = selftest_target(eng.config, backend_name, model_name)
        if ref is None:
            if as_json:
                typer.echo(json.dumps({"verdict": "skipped", "reason": SELFTEST_NO_MODEL}))
            else:
                console.print(SELFTEST_NO_MODEL, highlight=False, soft_wrap=True)
            return
        if (refusal := _write_refusal(eng.root)) is not None:  # before any token is spent
            if as_json:
                typer.echo(json.dumps({"verdict": "error", "reason": redact_secrets(refusal)}))
            _print_errors([refusal])
            raise typer.Exit(code=2)
        cfg = eng.config.backends.get(ref.backend)
        if cfg is None:
            known = ", ".join(eng.config.backends) or "none"
            raise BackendConfigError(f"the model names backend {ref.backend!r}; known: {known}")
        backend = build_backend(ref.backend, cfg, ref.model,
                                rate_limit_retries=eng.config.pipeline.rate_limit_retries)
        result = run_selftest(backend, effort=ref.effort,
                              on_usage=partial(_record_probe, eng, backend,
                                               phase="model-selftest"),
                              budget=BudgetTracker(eng.config.budget.max_tokens))
    except (BackendConfigError, BackendUnavailable) as exc:
        if as_json:  # exit 2 is also unfit: a script tells them apart by the verdict
            typer.echo(json.dumps({"verdict": "error", "reason": redact_secrets(str(exc))}))
        _print_errors([str(exc)])
        raise typer.Exit(code=2) from exc
    except BudgetExceeded as exc:  # what was spent is in the ledger; no verdict is kept
        if as_json:
            typer.echo(json.dumps({"verdict": "stopped", "reason": str(exc)}))
        err_console.print(f"Budget cap reached: {escape(str(exc))}; the self-test is "
                          "incomplete. Raise budget.max_tokens to run it.", soft_wrap=True,
                          highlight=False)
        raise typer.Exit(code=3) from exc
    write_artifact(eng.model_selftest_file, result, produced_by="model-selftest",
                   inputs_hash="")
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        console.print(f"Model self-test of {escape(result.backend)}/{escape(result.model)}: "
                      f"[bold]{result.verdict}[/bold]", highlight=False, soft_wrap=True)
        for d in result.dimensions:
            console.print(f"  {d.status:<6} {d.name:<13} {escape(redact_secrets(d.detail))}",
                          highlight=False, soft_wrap=True)
        console.print(f"{plural(result.calls, 'call')}, {result.usage.total():,} tokens. "
                      f"Recorded in {eng.model_selftest_file.name}.", highlight=False)
        if result.reasoning_warning:  # UNVAR-179: reasoning eating the run
            console.print(f"[yellow]warning:[/yellow] {escape(result.reasoning_warning)}",
                          highlight=False, soft_wrap=True)
        elif result.reasoning_share is not None:
            how = ", estimated" if result.reasoning_estimated else ""
            console.print(f"Reasoning: {result.reasoning_share:.0%} of the output tokens "
                          f"({result.reasoning_tokens:,} of {result.usage.output_tokens:,}"
                          f"{how}).", highlight=False)
        if result.verdict != "pass":
            console.print('What to do about it: "Model self-test" in docs/operations.md.',
                          highlight=False)
    raise typer.Exit(code=SELFTEST_EXIT[result.verdict])
