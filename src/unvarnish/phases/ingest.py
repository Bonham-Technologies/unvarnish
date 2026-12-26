from __future__ import annotations

import os
import re
import shutil
import stat
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit, urlunsplit

import yaml
from pydantic import ValidationError

from unvarnish.analysis.languages import is_dependency_or_build_dir
from unvarnish.config import ConfigError, read_yaml, validation_problems
from unvarnish.engagement import TOOL_NAME_MAX, TOOL_NAME_RE, Engagement, ToolPaths, tool_name_from
from unvarnish.schemas.tool import OriginKind, ToolMeta
from unvarnish.util.gitcmd import (
    GitError,
    UntrustedRepoError,
    git,
    is_git_repo,
    repo_config_entries,
    unset_config,
)


class IngestError(Exception):
    pass


def _is_url(origin: str) -> bool:
    return "://" in origin or origin.startswith("git@")


def sanitize_origin(origin: str, kind: OriginKind) -> str:
    """What gets stored and shown: no credentials, no consultant filesystem paths."""
    if "://" in origin:
        parts = urlsplit(origin)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
    if origin.startswith("git@"):
        return origin
    return Path(origin).name or origin


def _scrub(text: str, origin: str, display: str) -> str:
    text = text.replace(origin, display)
    if "://" in origin:
        parts = urlsplit(origin)
        if parts.password:
            text = text.replace(parts.password, "***")
        if parts.username:
            text = text.replace(f"{parts.username}:", "***:")
    return text


@dataclass(frozen=True)
class FolderPlan:
    """What `add --from-dir` does with one entry of the folder (UNVAR-233): add it as `name`
    with `kind`, or skip it for `skip`. `renamed` says why the name is not the folder's."""

    folder: Path
    name: str | None = None
    kind: OriginKind | None = None
    skip: str | None = None
    renamed: str | None = None


def _free_name(base: str, taken: set[str]) -> str:
    """`base-2`, `base-3` ... the first not in `taken`, still within the tool-name length."""
    n = 2
    while True:
        suffix = f"-{n}"
        name = f"{base[:TOOL_NAME_MAX - len(suffix)].rstrip('-_')}{suffix}"
        if name not in taken:
            return name
        n += 1


GIT_DIR_OUTSIDE = "its .git points outside the folder given; add it by name if meant"
GIT_DIR_UNREADABLE = "its .git cannot be read as a git directory"
GIT_LAZY_FETCH = ("its .git fetches missing objects from a remote (a partial clone); add it by "
                  "name if meant")
GIT_DIR_SHARED = ("its .git leads into a live repository in the folder given, which a copy would "
                  "read in place; add it by name with --link if meant")
_PROMISOR_KEY = re.compile(r"extensions\.partialclone|remote\..*\.promisor", re.DOTALL)
MAX_ALTERNATES = 5  # git's own limit on how deep alternates chain


def _git_data_inside(path: Path, child_real: Path, src_real: Path) -> bool:
    """Whether git data at `path` (symlinks followed) is in what the consultant was handed: in
    the child itself, in a sibling's `.git` or in the folder's own `.git` (UNVAR-242)."""
    real = path.resolve()
    if real.is_relative_to(child_real):
        return True
    if not real.is_relative_to(src_real):
        return False
    parts = real.relative_to(src_real).parts
    return parts[:1] == (".git",) or parts[1:2] == (".git",)


def _git_dir_escape(child: Path, src_real: Path, *, copied: bool = False) -> str | None:
    """Why `add --from-dir` must not take `child`'s git data (UNVAR-242), or None when it is
    all inside what the consultant was handed: in the child itself, in a sibling's `.git` (a
    worktree of a sibling repository) or in the folder's own `.git` (a submodule, the folder
    being the superproject). `--repo` makes no such check: there the consultant names the
    repository.

    A `.git` file or link names any git directory on the machine (another client's
    repository), and a git directory can borrow from others through `commondir`,
    `objects/info/alternates` or a symlink inside it, so each is resolved, symlinks followed,
    and checked. Git itself says which git and common directory it uses, as the copy asks it;
    an obviously outside `.git` file or link is refused before git reads anything there. A
    promisor remote in the repository's config (included files too, under any condition)
    would fetch what it lacks from anywhere, so it refuses the child as well. Any answer that
    can't be checked refuses the child.

    With `copied`, `child` is the staged copy: its git and common directory and every symlink
    in them must stay in the copy itself, or later phases would read the client's live
    repository in place. Only alternates may still lead to a sibling's `.git` (UNVAR-246)."""
    dot = child / ".git"
    if not os.path.lexists(dot):
        return None
    child_real = child.resolve()

    def inside(path: Path) -> bool:
        return _git_data_inside(path, child_real, src_real)

    def refused(path: Path) -> str | None:
        if not inside(path):
            return GIT_DIR_OUTSIDE
        if copied and not path.resolve().is_relative_to(child_real):
            return GIT_DIR_SHARED
        return None

    if dot.is_symlink() and (reason := refused(dot)):
        return reason
    if dot.is_file() and not dot.is_symlink():
        try:
            text = dot.read_text(encoding="utf-8", errors="surrogateescape")
        except OSError:
            return GIT_DIR_UNREADABLE
        if not text.startswith("gitdir: "):
            return GIT_DIR_UNREADABLE
        if reason := refused(child_real / text[len("gitdir: "):].rstrip("\r\n")):
            return reason
    try:
        out = git(["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"],
                  cwd=child).splitlines()
        git_dir, common_dir = Path(out[0]), Path(out[1])
    except (GitError, IndexError):  # UntrustedRepoError included
        return GIT_DIR_UNREADABLE
    # a `.git` directory git does not take as one sends it up to the parents' repositories
    if dot.is_dir() and git_dir.resolve() != dot.resolve():
        return GIT_DIR_UNREADABLE
    if reason := refused(git_dir) or refused(common_dir):
        return reason
    # a promisor remote (a partial clone) has git fetch each object it lacks from that remote
    # the first time a later phase reads it: another repository's history, by any path or URL
    try:
        if any(_PROMISOR_KEY.fullmatch(key) for key, _ in repo_config_entries(child)):
            return GIT_LAZY_FETCH
    except UntrustedRepoError:
        return GIT_DIR_UNREADABLE
    pending, seen = [common_dir / "objects"], set[Path]()
    while pending:
        objects = pending.pop()
        if not inside(objects):
            return GIT_DIR_OUTSIDE
        if objects.resolve() in seen:
            continue
        seen.add(objects.resolve())
        if len(seen) > MAX_ALTERNATES + 1:
            return GIT_DIR_UNREADABLE
        alternates = objects / "info" / "alternates"
        try:
            lines = alternates.read_text(encoding="utf-8",
                                         errors="surrogateescape").split("\n")
        except FileNotFoundError:
            continue
        except OSError:
            return GIT_DIR_UNREADABLE
        for line in lines:
            if not line or line.startswith("#"):
                continue
            if line.startswith('"'):  # C-quoted: not worth unquoting, refused instead
                return GIT_DIR_UNREADABLE
            pending.append(objects / line)  # an absolute line replaces the base
    for top in {git_dir.resolve(), common_dir.resolve()}:
        for folder, dirs, files in os.walk(top):  # symlinks are listed, not followed
            for entry in (*dirs, *files):
                path = Path(folder, entry)
                if path.is_symlink() and (reason := refused(path)):
                    return reason
    return None


FILES_GIT_OUTSIDE = ("its .git leads to a git directory outside the folder, which a --files copy "
                     "would read in place; use --repo to copy that repository too")
FILES_GIT_READS_OUTSIDE = ("git reads its copy from a folder or git directory outside the copy; "
                           "add a copy of the folder without its .git")
RECHECK_FAILED = "its copy failed the check again"
CHILD_SYMLINK = "a symlink; add its target by name if meant"
EMPTY_FOLDER = "empty (no files in it)"
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://|[^/\\]*@[^/\\]+:|[^/\\:]{2,}:")


def partial_clone_remote(repo: Path) -> str | None:
    """What kind of remote a partial clone fetches its missing objects from, "a URL" or "a
    local path", or None when the repository has no promisor remote (UNVAR-245). Never the
    remote's URL: it can name another client or carry credentials. Read from the
    repository's own config and every file it includes, as _git_dir_escape reads it."""
    entries = list(repo_config_entries(repo))
    names = {key[len("remote."):-len(".promisor")] for key, value in entries
             if key.startswith("remote.") and key.endswith(".promisor")
             and value.strip().lower() not in ("false", "no", "off", "0")}
    names |= {value for key, value in entries if key == "extensions.partialclone" and value}
    if not names:
        return None
    urls = [value for key, value in entries
            if key.startswith("remote.") and key.endswith(".url")
            and key[len("remote."):-len(".url")] in names]
    if any(_URL_RE.match(u) and not u.lower().startswith("file:") for u in urls):
        return "a URL"
    return "a local path" if urls else "a remote with no URL"


def registered_origins(eng: Engagement) -> dict[str, str]:
    """Each registered tool by what it records of where it came from (UNVAR-242): a copied
    local folder by its folder name (the recorded origin, which keeps no path), a linked one by
    its resolved path. A URL origin, or a tool whose tool.yaml can't be read, is left out."""
    origins: dict[str, str] = {}
    for name in eng.tool_names():
        try:
            meta = load_tool_meta(eng.tool_paths(name))
        except (IngestError, ConfigError, OSError):
            continue
        if meta.origin_kind == "link" and meta.source_path:
            origins.setdefault(str(resolve_source_root(eng, meta).resolve()), name)
        elif meta.origin_kind != "link" and not _is_url(meta.origin):
            origins.setdefault(meta.origin, name)
    return origins


def _holds_a_file(folder: Path) -> bool:
    """Whether any file is under `folder`, a link to one included (no link is followed). A
    folder that cannot be listed counts as holding one, so adding it reports why."""
    unread: list[OSError] = []
    return any(files for _, _, files in os.walk(folder, onerror=unread.append)) or bool(unread)


def plan_from_dir(src: Path, registered: Iterable[str], engagement_root: Path, *,
                  link: bool = False, origins: Mapping[str, str] | None = None
                  ) -> list[FolderPlan]:
    """One plan per entry of `src`, in name order. A folder whose `.git` exists (a directory,
    or a file: a linked worktree or a submodule) is added like `--repo`, any other folder like
    `--files`, and every one like `--link` when `link` is set. Skipped: hidden entries,
    symlinks, plain files, a folder that is or holds the engagement, one already registered
    (its folder name or linked path among `origins`, from registered_origins), one whose name
    leaves no tool name, one whose tool name is already registered (so a rerun adds only what
    is new), one whose git data lies outside `src` (_git_dir_escape), and one with no file in
    it (UNVAR-265). Two folders that
    come to the same name: the later one gets `-2`, `-3` ..."""
    registered = set(registered)
    origins = origins or {}
    taken: set[str] = set()
    eng_root = engagement_root.resolve()
    src_real = src.resolve()
    plans: list[FolderPlan] = []
    for child in sorted(src.iterdir(), key=lambda p: p.name):
        if child.name.startswith("."):
            plans.append(FolderPlan(child, skip="hidden"))
            continue
        # A symlink can lead anywhere on this machine (~/.ssh, another client's checkout, /):
        # the client's folder must not choose what is copied, so only real folders are added.
        if child.is_symlink():
            plans.append(FolderPlan(child, skip=CHILD_SYMLINK))
            continue
        if not child.is_dir():
            plans.append(FolderPlan(child, skip="not a folder"))
            continue
        resolved = child.resolve()
        if resolved == eng_root or eng_root.is_relative_to(resolved):
            plans.append(FolderPlan(child, skip="holds this engagement"))
            continue
        known = origins.get(child.name) or origins.get(str(resolved))
        if known is not None:
            note = "" if known == child.name else f" as {known}"
            plans.append(FolderPlan(child, skip=f"already registered{note}"))
            continue
        name = tool_name_from(child.name)
        if name is None:
            plans.append(FolderPlan(child, skip="no usable tool name"))
            continue
        if name in registered:
            note = "" if name == child.name else f" as {name}"
            plans.append(FolderPlan(child, skip=f"already registered{note}"))
            continue
        try:
            outside = _git_dir_escape(child, src_real)
        except (OSError, ValueError):  # a NUL in a path it names, a folder it can't list
            outside = GIT_DIR_UNREADABLE
        if outside is not None:
            plans.append(FolderPlan(child, skip=outside))
            continue
        if not _holds_a_file(child):
            plans.append(FolderPlan(child, skip=EMPTY_FOLDER))
            continue
        renamed = None if name == child.name else "to fit the tool-name rule"
        if name in taken:
            name = _free_name(name, taken | registered)
            renamed = "to avoid a clash with another folder"
        taken.add(name)
        kind: OriginKind = "link" if link else ("repo" if is_git_repo(child) else "files")
        plans.append(FolderPlan(child, name=name, kind=kind, renamed=renamed))
    return plans


def ingest_tool(
    eng: Engagement,
    name: str,
    origin: str,
    kind: OriginKind,
    branch: str | None = None,
    *,
    confine: Path | None = None,
) -> ToolMeta:
    """Add one tool. `confine` is the resolved folder `add --from-dir` was given: a copy from it
    is checked again before it is registered (UNVAR-245), since the folder can change between
    plan_from_dir's check and the copy. `--repo` and `--files` pass none."""
    if not TOOL_NAME_RE.fullmatch(name):
        raise ValueError(
            f"tool name {name!r} must match {TOOL_NAME_RE.pattern} (lowercase, digits, - and _)"
        )
    paths = eng.tool_paths(name)
    if paths.root.exists() and any(paths.root.iterdir()):
        raise IngestError(f"tool {name!r} already exists at {paths.root}")

    display = sanitize_origin(origin, kind)
    staging_root = eng.tools_dir / f".staging-{name}"
    shutil.rmtree(staging_root, ignore_errors=True)
    staging = ToolPaths(staging_root)
    staging.ensure_dirs()
    meta = ToolMeta(name=name, origin_kind=kind, origin=display, ingested_at=datetime.now(UTC))

    try:
        # The child itself may have been swapped for a symlink since the plan (UNVAR-245).
        entry = _check_entry(Path(origin), confine) if confine is not None else None
        if kind == "repo":
            try:
                _ingest_repo(origin, display, branch, staging, meta, confine)
            except UntrustedRepoError as exc:  # say why, not what failed as a result
                raise IngestError(f"{display}: {_scrub(str(exc), origin, display)}") from exc
        elif kind == "files":
            src = Path(origin)
            _require_folder(src)
            shutil.copytree(src, staging.source, symlinks=True)
            if confine is not None:
                _recheck_copy(staging.source, confine)
            _detach_files_copy(staging.source, display)
        if kind == "link":
            target = Path(origin).resolve()
            _require_folder(target)
            rel = os.path.relpath(target, eng.root)
            if rel.startswith(".."):
                meta.source_path = str(target)
                meta.external = True
            else:
                meta.source_path = Path(rel).as_posix()
                meta.external = False
        if confine is not None and _check_entry(Path(origin), confine) != entry:
            raise IngestError(f"{RECHECK_FAILED}: it changed while it was added")
        staging.meta_file.write_text(
            yaml.safe_dump(meta.model_dump(mode="json"), sort_keys=False)
        , encoding="utf-8")
    except BaseException:
        shutil.rmtree(staging_root, ignore_errors=True)
        raise

    if paths.root.exists():
        paths.root.rmdir()  # empty, checked above
    staging_root.rename(paths.root)
    eng.register_tool(name)
    return meta


def _require_folder(src: Path) -> None:
    """Name the resolved path when a local source is missing or isn't a folder."""
    if not src.exists():
        raise IngestError(f"{src.resolve()} does not exist")
    if not src.is_dir():
        raise IngestError(f"{src.resolve()} is not a folder")


def _ingest_repo(
    origin: str, display: str, branch: str | None, staging: ToolPaths, meta: ToolMeta,
    confine: Path | None = None,
) -> None:
    if _is_url(origin):
        args = ["clone", "--quiet"]
        if branch:
            args += ["--branch", branch]
        try:
            git([*args, origin, str(staging.source)], cwd=staging.root)
        except UntrustedRepoError:
            raise
        except GitError as exc:
            detail = _scrub(str(exc), origin, display)
            raise IngestError(f"clone of {display} failed: {detail}") from exc
    else:
        src = Path(origin)
        _require_folder(src)
        if not is_git_repo(src):
            raise IngestError(
                f"{display} has no .git directory; use --files for a loose file pile"
            )
        meta.skipped_at_ingest = _copy_local_repo(src, display, staging.source, confine)
        if branch:
            try:
                # --work-tree outranks a core.worktree in the copied config, which would
                # otherwise make the checkout write the branch's files anywhere on disk.
                git(["--work-tree", str(staging.source), "checkout", "--quiet", branch],
                    cwd=staging.source)
            except UntrustedRepoError:
                raise
            except GitError as exc:
                raise IngestError(_scrub(str(exc), origin, display)) from exc
    try:
        meta.commit = git(["rev-parse", "HEAD"], cwd=staging.source).strip()
        meta.branch = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=staging.source).strip()
    except UntrustedRepoError:
        raise
    except GitError as exc:
        raise IngestError(f"{display} has no commits (HEAD is unborn)") from exc


def _tracked_dirs(src: Path) -> tuple[set[str], set[str]] | None:
    """Every directory (posix, relative to `src`) that holds a tracked file or submodule, and
    the submodule paths themselves, or None when the index can't be read (then nothing is
    skipped). The index lists a submodule only as its gitlink, so what the submodule tracks
    is unknown here and nothing under one is skipped."""
    try:
        out = git(["ls-files", "-s", "-z"], cwd=src)
    except UntrustedRepoError:
        raise
    except GitError:
        return None
    dirs: set[str] = set()
    gitlinks: set[str] = set()
    for entry in filter(None, out.split("\0")):
        info, _, path = entry.partition("\t")
        if info.startswith("160000 "):
            gitlinks.add(path)
        parts = PurePosixPath(path).parts
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts) + 1))
    return dirs, gitlinks


def _dependency_dir_filter(src: Path, skipped: list[str]) -> Callable[[str, list[str]], set[str]]:
    """A copytree `ignore` that leaves out the untracked directories the inventory would
    exclude anyway as dependencies or build output (.venv, node_modules, dist ...), recording
    each in `skipped`. Tracked ones (a committed vendor/) and every other gitignored file
    (.env) are still copied, so scanners and the vendored-code finding see them (UNVAR-8)."""
    top = src.resolve()
    index = _tracked_dirs(src)
    tracked, gitlinks = index if index is not None else (set(), set())

    def ignore(directory: str, names: list[str]) -> set[str]:
        if index is None:
            return set()
        rel = Path(directory).resolve().relative_to(top)
        if rel.parts[:1] == (".git",) or any(
                "/".join(rel.parts[:i]) in gitlinks for i in range(1, len(rel.parts) + 1)):
            return set()
        out = set()
        for name in names:
            relpath = PurePosixPath(rel.as_posix(), name) if rel.parts else PurePosixPath(name)
            if (name != ".git" and relpath.as_posix() not in tracked
                    and (Path(directory) / name).is_dir()
                    and is_dependency_or_build_dir(relpath)):
                out.add(name)
                skipped.append(relpath.as_posix())
        return out

    return ignore


def _check_entry(child: Path, confine: Path) -> tuple[int, int]:
    """The `--from-dir` child as plan_from_dir took it (UNVAR-245): still a real folder directly
    in the folder given, not a symlink to anywhere else on the machine. Its device and inode,
    so ingest_tool can tell whether it was replaced during the copy."""
    try:
        st = os.lstat(child)
    except OSError as exc:
        raise IngestError(f"{RECHECK_FAILED}: it can no longer be read") from exc
    if stat.S_ISLNK(st.st_mode):
        raise IngestError(f"{RECHECK_FAILED}: {CHILD_SYMLINK}")
    if not stat.S_ISDIR(st.st_mode) or child.resolve().parent != confine:
        raise IngestError(f"{RECHECK_FAILED}: it is no longer a folder in the folder given")
    return st.st_dev, st.st_ino


def _recheck_copy(copy: Path, confine: Path) -> None:
    """The staged copy of a `--from-dir` child, checked with plan_from_dir's rules before any
    phase reads it or it is moved into tools/ (UNVAR-245): its git data and symlinks may lead
    only into the copy itself, its alternates also where the plan allows (a sibling's or the
    folder's own `.git`), and it may have no promisor remote. A copy that fails raises, and
    ingest_tool discards it."""
    try:
        reason = _git_dir_escape(copy, confine, copied=True)
    except (OSError, ValueError):
        reason = GIT_DIR_UNREADABLE
    if reason == GIT_DIR_SHARED:  # true of a folder that never changed too
        raise IngestError(reason)
    if reason is not None:
        raise IngestError(f"{RECHECK_FAILED}: {reason}")


def _config_dirs(git_dir: Path, copy: Path) -> list[Path]:
    """The directories of a copied git directory's own config files: itself, and the common
    directory its `commondir` file names when that is in the copy too. git honours a
    core.worktree in the common directory's config once extensions.worktreeConfig is on."""
    try:
        named = (git_dir / "commondir").read_text(encoding="utf-8", errors="surrogateescape")
        common = (git_dir / named.rstrip("\r\n")).resolve()
    except (OSError, RuntimeError, ValueError):  # none, or one git can't read either
        return [git_dir]
    if common == git_dir.resolve() or not common.is_relative_to(copy) or not common.is_dir():
        return [git_dir]
    return [git_dir, common]


def _drop_work_tree(git_dir: Path, *, follow: bool) -> None:
    """Drop core.worktree from a copied git directory's own config, so that the copy's work
    tree is the copy itself. A submodule's always has one, relative to where its git directory
    was, and git fails on the copy until it is gone (UNVAR-246), so no git call here reads the
    copy as a repository.

    This runs before _recheck_copy, so nothing is written through a symlink, which can lead to
    a live repository. A git directory that is one (swapped in during the copy) is left alone.
    A config that is one becomes a file of the copy's own when it leads to a file in the copy,
    or anywhere with `follow` (`--repo`); otherwise it stays, for _recheck_copy to refuse. A
    core.worktree in a file the config includes stays: git ignores one there.

    A lock copied along with the config belongs to a git that is not working on the copy, so
    it goes too: git would refuse to edit the file (UNVAR-251). When git still cannot, the
    copy is refused, never kept with the setting in it."""
    if git_dir.is_symlink():
        return
    copy = git_dir.parent.resolve()
    for folder in _config_dirs(git_dir, copy):
        for name in ("config", "config.worktree"):
            config = folder / name
            if not config.is_file():
                continue
            if config.is_symlink() and not follow and not config.resolve().is_relative_to(copy):
                continue
            lock = folder / f"{name}.lock"
            try:
                # a read-only client folder is copied read-only, and git edits a config by
                # writing its lock beside it
                folder.chmod(folder.stat().st_mode | stat.S_IRWXU)
                if config.is_symlink():
                    data = config.read_bytes()
                    config.unlink()
                    config.write_bytes(data)
                if lock.is_symlink() or lock.is_file():
                    lock.unlink()
                unset_config(config.resolve(), "core.worktree")
            except (GitError, OSError) as exc:
                held = f" ({lock.name} is in the way)" if os.path.lexists(lock) else ""
                raise IngestError(
                    f"git could not drop core.worktree from its copy's {folder.name}/{name}"
                    f"{held}, so the copy might read the folder it came from: {exc}") from exc


def _pointed_git_dir(dot: Path) -> Path | None:
    """The directory a `.git` that is a symlink or a file (a linked worktree's, a submodule's)
    leads to from where it is now, or None when there is none."""
    try:
        if dot.is_symlink():
            target = dot.resolve()
        else:
            text = dot.read_text(encoding="utf-8", errors="surrogateescape")
            if not text.startswith("gitdir: "):
                return None
            target = (dot.parent / text[len("gitdir: "):].rstrip("\r\n")).resolve()
        return target if target.is_dir() else None
    except (OSError, RuntimeError, ValueError):  # a symlink loop, a NUL in the path
        return None


def _reads_outside(copy: Path) -> bool:
    """Whether git, asked about the copy's own `.git`, names a git directory, a common directory
    or a work tree that is not the copy's. git answers, not a reading of its files here: it
    takes a `.git` file and a `commondir` in forms _pointed_git_dir does not. False when git
    cannot read it at all. `--git-dir` keeps git from going up to a repository around the copy."""
    top = copy.resolve()

    def ask(*what: str) -> list[Path]:
        try:
            out = git(["--git-dir", str(top / ".git"), "rev-parse", "--path-format=absolute",
                       *what], cwd=copy)
        except GitError:  # UntrustedRepoError included: no phase can read it either
            return []
        return [Path(line).resolve() for line in out.split("\n") if line]

    def is_top(path: Path) -> bool:  # the same folder, however a case-blind disk spells it
        return path.exists() and path.samefile(top)

    # apart: a bare repository has no work tree to name
    return (any(not any(map(is_top, (path, *path.parents)))
                for path in ask("--git-dir", "--git-common-dir"))
            or not all(map(is_top, ask("--show-toplevel"))))


def _detach_files_copy(copy: Path, display: str) -> None:
    """Make git read an `add --files` copy that came with a `.git` as the copy itself, as
    `--repo` does (UNVAR-259): later phases run git there, and a core.worktree in its config
    would have them read the client's live folder.

    A `.git` that leads out of the copy names the client's own repository, so the add stops
    and names `--repo`, which makes that repository's data part of the copy. One that leads
    nowhere from here (a submodule's folder handed over alone) is kept: git reads nothing
    through it, and the files are what was asked for. So is a config git cannot parse, for
    the same reason: `--files` is how a folder with a broken repository is added. Last, git
    says what it reads the copy as, and anything outside the copy stops the add too."""
    dot = copy / ".git"
    if not os.path.lexists(dot):
        return
    git_dir: Path | None = dot
    if dot.is_symlink() or not dot.is_dir():
        git_dir = _pointed_git_dir(dot)
        if git_dir is not None and not git_dir.is_relative_to(copy.resolve()):
            raise IngestError(f"{display}: {FILES_GIT_OUTSIDE}")
    failed: IngestError | None = None
    # without a HEAD it is no git directory, and a `config` in it is one of the tool's files
    if git_dir is not None and os.path.lexists(git_dir / "HEAD"):
        try:
            _drop_work_tree(git_dir, follow=True)
        except IngestError as exc:  # matters only if git still reads another folder
            failed = exc
    if _reads_outside(copy):
        raise failed or IngestError(f"{display}: {FILES_GIT_READS_OUTSIDE}")


def _copy_local_repo(src: Path, display: str, dest: Path,
                     confine: Path | None = None) -> list[str]:
    """Copy a local repo so that every later git call works on Unvarnish's own copy, and
    return the dependency and build directories it left out (see _dependency_dir_filter).

    A `.git` that is a file (a linked worktree, or a submodule checkout) or a symlink points
    at the client's real git directory; copied as is, the copy's checkout would move the
    HEAD and index of the client's own worktree. Such a repo is copied with its git
    directory made real: the shared directory, then the worktree's own HEAD and index."""
    skipped: list[str] = []
    skip_deps = _dependency_dir_filter(src, skipped)
    dot_git = src / ".git"
    if dot_git.is_dir() and not dot_git.is_symlink():
        shutil.copytree(src, dest, symlinks=True, ignore=skip_deps)
    else:
        try:
            out = git(["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"],
                      cwd=src).splitlines()
            git_dir, common_dir = Path(out[0]), Path(out[1])
        except UntrustedRepoError:
            raise
        except (GitError, IndexError) as exc:
            raise IngestError(f"{display}: its .git points at a git directory that can't be "
                              "read") from exc
        top = src.resolve()
        # `--from-dir` checked this before the copy; the folder may have changed since
        # (UNVAR-245), and what git names now is what would be copied.
        if confine is not None and not all(_git_data_inside(p, top, confine)
                                           for p in (git_dir, common_dir)):
            raise IngestError(f"{RECHECK_FAILED}: {GIT_DIR_OUTSIDE}")
        shutil.copytree(src, dest, symlinks=True,
                        ignore=lambda d, names: (skip_deps(d, names)
                                                 | ({".git"} if Path(d).resolve() == top
                                                    else set())))
        linked = git_dir.resolve() != common_dir.resolve()
        shutil.copytree(common_dir, dest / ".git", symlinks=True,
                        ignore=lambda d, names: (["worktrees"] if linked and Path(d) == common_dir
                                                 else []))
        for name in ("HEAD", "index") if linked else ():
            if (git_dir / name).is_file():
                shutil.copy2(git_dir / name, dest / ".git" / name)
    _drop_work_tree(dest / ".git", follow=confine is None)
    if confine is not None:  # before any git call reads the copy
        _recheck_copy(dest, confine)
    return sorted(skipped)


def load_tool_meta(paths: ToolPaths) -> ToolMeta:
    if not paths.meta_file.exists():
        raise IngestError(f"{paths.meta_file} missing; was the tool added?")
    label = f"tools/{paths.root.name}/tool.yaml"
    data = read_yaml(paths.meta_file, label)  # ConfigError on a syntax error (UNVAR-50)
    if not isinstance(data, dict):
        raise ConfigError([f"{label}: must contain a mapping at top level"])
    try:
        return ToolMeta.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(validation_problems(exc, label)) from exc


def resolve_source_root(eng: Engagement, meta: ToolMeta) -> Path:
    if meta.origin_kind == "link":
        assert meta.source_path is not None
        return Path(meta.source_path) if meta.external else eng.root / meta.source_path
    return eng.tool_paths(meta.name).source
