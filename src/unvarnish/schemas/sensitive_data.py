"""Field names that suggest sensitive data (UNVAR-100): `inventory/sensitive-data.json`.

Name-based only: the sensitive_data scanner matches the names of columns, model fields and
typed-structure properties against a pattern set. It never reads a data value. Data and model
files committed with the code (UNVAR-231) are listed with the names read from them: a CSV or
TSV file's header, a SQLite database's table and column names, nothing else."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SensitiveField(BaseModel):
    """One field whose name matched one data class's pattern."""

    data_class: str  # the pattern set's key, e.g. "contact"
    field: str
    store: str  # the table, model, schema or type that declares the field
    store_kind: str  # "SQL table", "Django model", "TypeScript interface", ...
    persistent: bool  # a table or an ORM model, not an in-memory type
    path: str
    line: int
    # In a macro workbook (UNVAR-181): the VBA module, with `line` then a line within it.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # In an n8n export (UNVAR-232): the node, with `line` then a line within its block.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    matched: str  # the pattern that matched, e.g. "date of birth"


class DataColumn(BaseModel):
    """A header or column name in a data file that matched one data class (UNVAR-231)."""

    data_class: str
    matched: str  # the pattern that matched
    # The name as written, only when it is one word with no digit (a CSV header cell) or a
    # SQLite column; otherwise None, and only the matched term and its class are kept.
    name: str | None = Field(default=None, exclude_if=lambda v: v is None)
    table: str | None = Field(default=None, exclude_if=lambda v: v is None)  # SQLite


class DataTable(BaseModel):
    """A SQLite table: its name and its column names, from the schema alone."""

    name: str
    columns: list[str] = Field(default_factory=list)
    columns_total: int = 0  # before the cap
    note: str | None = Field(default=None, exclude_if=lambda v: v is None)


class DataFile(BaseModel):
    """A data or model file committed with the code (UNVAR-231)."""

    path: str
    kind: str  # "csv", "tsv", "sqlite", "pickle" or "other"
    location: str = "tree"  # "tree", or "history": in git history, not in the working tree
    classification: str | None = None  # the census class of a file in the tree
    bytes: int | None = None  # None for a file only in history
    # The commit that added the file, 12 characters, or "at or before <sha>" in a shallow
    # clone; None with the reason in commit_unknown.
    added_in: str | None = None
    commit_unknown: str | None = None
    columns: int | None = None  # CSV and TSV: the cells in the first line
    header: bool | None = None  # CSV and TSV: whether the first line reads as a header
    matches: list[DataColumn] = Field(default_factory=list)
    tables: list[DataTable] = Field(default_factory=list)  # SQLite
    tables_total: int = 0  # SQLite: before the cap
    note: str | None = None


class SensitiveData(BaseModel):
    tool: str
    # The data classes of the pattern set the scan used, key -> label, in the set's order.
    classes: dict[str, str] = Field(default_factory=dict)
    patterns_overridden: bool = False  # scanners.sensitive_data.patterns changed the set
    fields: list[SensitiveField] = Field(default_factory=list)
    structures_read: int = 0  # tables, models, schemas and types whose field names were read
    files_read: int = 0
    # Files the pass could not parse (Python with a syntax error), by path.
    unparsed: list[str] = Field(default_factory=list)
    # Source files in languages whose structures the pass does not read: language -> files.
    not_read: dict[str, int] = Field(default_factory=dict)
    # Data and model files committed with the code (UNVAR-231), in path order.
    data_files: list[DataFile] = Field(default_factory=list)

    def classes_found(self) -> list[str]:
        """The data classes with at least one field, in the pattern set's order."""
        found = {f.data_class for f in self.fields}
        return [k for k in self.classes if k in found]

    def data_file_classes_found(self) -> list[str]:
        """The data classes a data file's header or schema names match, in the same order."""
        found = {m.data_class for d in self.data_files for m in d.matches}
        return [k for k in self.classes if k in found]

    def all_classes_found(self) -> list[str]:
        """The classes of the fields and of the data files, each once, in the same order."""
        found = {*self.classes_found(), *self.data_file_classes_found()}
        return [k for k in self.classes if k in found]
