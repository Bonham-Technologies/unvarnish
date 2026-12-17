"""The machine-readable estimate (`run --dry-run --json`) and usage (`cost --json`), schema
version 1 (UNVAR-228; docs/operations.md, "JSON outputs"). Both share one row shape, so a
script can set a run's quote beside its bill. A field is only ever added within a version;
a removed or renamed one raises `schema_version`."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.config import Prices
from unvarnish.schemas.cost import BATCH_RATE, CostEntry, RunOutcome, Usage, priced

REPORT_SCHEMA_VERSION = 1


def _usd(usage: Usage, price: Prices | None, batch: bool) -> float | None:
    if price is None:
        return None
    return round(usage.usd(price) * (BATCH_RATE if batch else 1.0), 6)


class Tokens(BaseModel):
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    total_tokens: int
    usd: float | None  # None: no price is configured for the model

    @classmethod
    def of(cls, usage: Usage, usd: float | None) -> Tokens:
        return cls(input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                   cache_read_tokens=usage.cache_read_tokens,
                   cache_write_tokens=usage.cache_write_tokens, total_tokens=usage.total(),
                   usd=usd)


class Budget(BaseModel):
    max_tokens: int | None


class EstimateRow(BaseModel):
    tool: str
    phase: str
    backend: str | None  # None: no model configured for the phase
    model: str | None
    batch: bool
    estimable: bool  # False: not estimable yet (the token fields and usd are None)
    input_tokens: int | None
    output_tokens: int | None
    cache_read_tokens: int | None
    cache_write_tokens: int | None
    total_tokens: int | None
    usd: float | None
    high: Tokens | None  # the top of the phase's range (extract), else None
    note: str


class EstimateTotals(Tokens):
    high_total_tokens: int
    high_usd: float | None
    complete: bool  # False: a phase could not be estimated yet, so the totals leave it out


class EstimateReport(BaseModel):
    schema_version: int = REPORT_SCHEMA_VERSION
    kind: Literal["estimate"] = "estimate"
    currency: Literal["USD"] = "USD"
    budget: Budget
    would_run: dict[str, list[str]]
    rows: list[EstimateRow]
    totals: EstimateTotals
    unpriced_models: list[str]


class UsageRow(Tokens):
    tool: str
    phase: str
    backend: str
    model: str
    batch: bool
    reasoning_tokens: int  # part of output_tokens, not added to it


class UsageReport(BaseModel):
    schema_version: int = REPORT_SCHEMA_VERSION
    kind: Literal["usage"] = "usage"
    currency: Literal["USD"] = "USD"
    budget: Budget
    rows: list[UsageRow]
    totals: Tokens
    unpriced_models: list[str]
    last_run: RunOutcome | None = Field(default=None)


class PhaseEstimate(BaseModel):
    """One model phase's estimate, as the dry run computed it for its table."""

    tool: str
    phase: str
    backend: str | None
    model: str | None
    batch: bool
    price: Prices | None
    usage: Usage | None
    high: Usage | None
    note: str


def estimate_report(estimates: Iterable[PhaseEstimate], *, would_run: dict[str, list[str]],
                    max_tokens: int | None) -> EstimateReport:
    rows: list[EstimateRow] = []
    total, high_total = Usage(), Usage()
    usd: float | None = 0.0
    high_usd: float | None = 0.0
    complete = True
    unpriced: set[str] = set()
    for e in estimates:
        if e.usage is None:
            complete = False
            rows.append(EstimateRow(
                tool=e.tool, phase=e.phase, backend=e.backend, model=e.model, batch=e.batch,
                estimable=False, input_tokens=None, output_tokens=None, cache_read_tokens=None,
                cache_write_tokens=None, total_tokens=None, usd=None, high=None, note=e.note))
            continue
        row_usd = _usd(e.usage, e.price, e.batch)
        top = e.high or e.usage
        top_usd = _usd(top, e.price, e.batch)
        if e.price is None and e.model is not None:  # no model at all: `config check` says so
            unpriced.add(e.model)
        total, high_total = total + e.usage, high_total + top
        usd = None if usd is None or row_usd is None else usd + row_usd
        high_usd = None if high_usd is None or top_usd is None else high_usd + top_usd
        t = Tokens.of(e.usage, row_usd)
        rows.append(EstimateRow(
            tool=e.tool, phase=e.phase, backend=e.backend, model=e.model, batch=e.batch,
            estimable=True, **t.model_dump(),
            high=Tokens.of(e.high, top_usd) if e.high is not None else None, note=e.note))
    totals = EstimateTotals(**Tokens.of(total, _round(usd)).model_dump(),
                            high_total_tokens=high_total.total(), high_usd=_round(high_usd),
                            complete=complete)
    return EstimateReport(budget=Budget(max_tokens=max_tokens), would_run=would_run, rows=rows,
                          totals=totals, unpriced_models=sorted(unpriced))


def _round(usd: float | None) -> float | None:
    return None if usd is None else round(usd, 6)


def usage_report(entries: Iterable[CostEntry], prices: Prices | dict[str, Prices] | None, *,
                 max_tokens: int | None, last_run: RunOutcome | None) -> UsageReport:
    """The ledger grouped by tool, phase, backend, model and batch, in first-seen order."""
    groups: dict[tuple[str, str, str, str, bool], tuple[Usage, float | None]] = {}
    for e in entries:
        key = (e.tool, e.phase, e.backend, e.model, e.batch)
        price = priced(prices, e.model)
        usage, usd = groups.get(key, (Usage(), 0.0))
        usd = None if usd is None or price is None else usd + e.usd(price)
        groups[key] = (usage + e.usage, usd)
    rows: list[UsageRow] = []
    total = Usage()
    total_usd: float | None = 0.0
    for (tool, phase, backend, model, batch), (usage, usd) in groups.items():
        total = total + usage
        total_usd = None if total_usd is None or usd is None else total_usd + usd
        rows.append(UsageRow(**Tokens.of(usage, _round(usd)).model_dump(), tool=tool,
                             phase=phase, backend=backend, model=model, batch=batch,
                             reasoning_tokens=usage.reasoning_tokens))
    unpriced = sorted({r.model for r in rows if r.usd is None})
    return UsageReport(budget=Budget(max_tokens=max_tokens), rows=rows,
                       totals=Tokens.of(total, _round(total_usd)),
                       unpriced_models=unpriced, last_run=last_run)
