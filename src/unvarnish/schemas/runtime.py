"""What it takes to run a tool, read from its code alone (UNVAR-253): `inventory/runtime.json`.

No field can hold the value or the default of an environment variable, and every command is
stored masked (`scanners/command_mask.py`), so the artifact is as safe to share as the
documents made from it."""

from __future__ import annotations

from pydantic import BaseModel, Field


class Place(BaseModel):
    path: str
    line: int

    def location(self) -> str:
        return f"{self.path}:{self.line}"


class EnvVar(BaseModel):
    """An environment variable the code reads by a literal name."""

    name: str
    places: list[Place]
    has_default: bool = False  # some read of it falls back to a value; the value is not kept
    documented: bool = False
    documented_in: list[str] = Field(default_factory=list)  # the files that name it
    # Set by the operating system or the runtime (HOME, PATH ...): never counted undocumented.
    system: bool = False


class RunCommand(BaseModel):
    path: str
    line: int
    kind: str  # "package.json script", "Dockerfile CMD" ...
    name: str = ""  # the script, target, process or service; "" for a Dockerfile's
    command: str = ""  # masked


class Schedule(BaseModel):
    path: str
    line: int
    kind: str  # "GitHub Actions", "Kubernetes CronJob", "crontab" ...
    name: str = ""  # what runs, masked; "" when the code does not say
    expression: str


class HealthSignal(BaseModel):
    """An error-tracking SDK or a logging set-up, by name, where it is declared or used."""

    name: str
    path: str
    line: int | None = None


class RuntimeInventory(BaseModel):
    tool: str
    env: list[EnvVar] = Field(default_factory=list)
    # Reads whose name is computed (`os.environ[key]`): counted, since no name can be listed.
    computed_env_reads: int = 0
    commands: list[RunCommand] = Field(default_factory=list)
    schedules: list[Schedule] = Field(default_factory=list)
    error_tracking: list[HealthSignal] = Field(default_factory=list)
    logging: list[HealthSignal] = Field(default_factory=list)
    healthchecks: list[Place] = Field(default_factory=list)  # Dockerfile HEALTHCHECK

    def undocumented(self) -> list[EnvVar]:
        return [v for v in self.env if not v.documented and not v.system]

    def is_empty(self) -> bool:
        """Whether there is nothing to show: the documents then leave the section out."""
        return not (self.env or self.commands or self.schedules or self.error_tracking
                    or self.logging or self.healthchecks)
