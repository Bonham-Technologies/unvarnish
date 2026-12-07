"""The duplication scanner's hash sets (UNVAR-136), `inventory/duplication.json`.

Hashes and line ranges only, never code: `compare` joins two tools' sets to count the code
they share without reading either tool's source again."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class FileFingerprints(BaseModel):
    """One file (or one notebook cell) the scanner compared.

    `fingerprints` is one space-separated string, kept compact: each entry is
    `<hash>:<first line>-<last line>` (or `<hash>:<line>`), the hash in hex of a window of
    `gram` tokens (or normalised lines) selected by winnowing, the lines those units span."""

    path: str
    cell: int | None = Field(default=None, exclude_if=lambda v: v is None)
    language: str | None = None
    method: Literal["tokens", "lines"]
    lines: int  # lines compared
    fingerprints: str = ""
    # Lines between the first and last line compared that hold no code, as `<line>` or
    # `<first>-<last>`, space-separated: a join subtracts them to count lines of code.
    gaps: str = ""


class DuplicationInventory(BaseModel):
    tool: str
    min_tokens: int
    min_lines: int
    lines: int = 0  # lines compared, in every file below
    duplicated_lines: int = 0  # of those, lines in at least one clone group
    clone_groups: int = 0
    # Languages compared by normalised lines because no grammar could parse them.
    line_hashed_languages: list[str] = Field(default_factory=list)
    files: list[FileFingerprints] = Field(default_factory=list)
