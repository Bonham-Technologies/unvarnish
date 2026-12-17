from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from unvarnish.config import Prices

# What the Message Batches API charges against the synchronous price (UNVAR-94).
BATCH_RATE = 0.5


def priced(prices: Prices | dict[str, Prices] | None, model: str) -> Prices | None:
    """The price that applies to one model: the single price, or that model's entry."""
    if prices is None or isinstance(prices, Prices):
        return prices
    return prices.get(model)


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    # The part of output_tokens a reasoning model spent thinking, when the server reports it
    # (usage.completion_tokens_details.reasoning_tokens; UNVAR-179). Already counted in
    # output_tokens, so it is not added again to the total or the price.
    reasoning_tokens: int = 0

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_read_tokens=self.cache_read_tokens + other.cache_read_tokens,
            cache_write_tokens=self.cache_write_tokens + other.cache_write_tokens,
            reasoning_tokens=self.reasoning_tokens + other.reasoning_tokens,
        )

    def total(self) -> int:
        return (self.input_tokens + self.output_tokens + self.cache_read_tokens
                + self.cache_write_tokens)

    def usd(self, p: Prices) -> float:
        """Cache tokens at their own rates when configured, else at the input rate."""
        read = p.cache_read_per_mtok if p.cache_read_per_mtok is not None else p.input_per_mtok
        write = (p.cache_write_per_mtok if p.cache_write_per_mtok is not None
                 else p.input_per_mtok)
        return (self.input_tokens * p.input_per_mtok + self.output_tokens * p.output_per_mtok
                + self.cache_read_tokens * read + self.cache_write_tokens * write) / 1e6


def tokens_text(usage: Usage) -> str:
    """A phase's spend for its summary line and the run log: the total, and how much of the
    output was reasoning when the server reported any."""
    text = f"{usage.total():,} tokens"
    if usage.reasoning_tokens:
        text += f" ({usage.reasoning_tokens:,} of the output reasoning)"
    return text


class CostEntry(BaseModel):
    tool: str
    phase: str
    backend: str
    model: str
    usage: Usage
    at: datetime
    batch: bool = False  # sent through the Message Batches API: billed at BATCH_RATE

    def usd(self, p: Prices) -> float:
        return self.usage.usd(p) * (BATCH_RATE if self.batch else 1.0)


class CostLedger(BaseModel):
    entries: list[CostEntry] = Field(default_factory=list)

    def total(self) -> Usage:
        acc = Usage()
        for e in self.entries:
            acc = acc + e.usage
        return acc

    def by_phase(self) -> dict[str, Usage]:
        out: dict[str, Usage] = {}
        for e in self.entries:
            out[e.phase] = out.get(e.phase, Usage()) + e.usage
        return out

    def unpriced(self, prices: Prices | dict[str, Prices] | None) -> list[str]:
        return sorted({e.model for e in self.entries if priced(prices, e.model) is None})

    def estimate_usd(self, prices: Prices | dict[str, Prices] | None) -> float | None:
        """Total cost, each entry at its own model's price; None if any model is unpriced."""
        if prices is None or self.unpriced(prices):
            return None
        return sum(e.usd(priced(prices, e.model)) for e in self.entries)  # type: ignore[arg-type]


class RunOutcome(BaseModel):
    """How the latest `unvarnish run` ended (UNVAR-228), in `.unvarnish/last-run.json`.
    A run deletes the file as it starts and writes it as it ends, so a run refused before
    it started (exit 2) leaves none. `stopped_at_cap` is exit 3 and `interrupted` exit 130:
    never both. `counted_tokens` is what the cap counted (cache reads at a tenth)."""

    started_at: datetime
    finished_at: datetime
    exit_code: int | None  # None: the run ended on an unexpected error (a traceback)
    stopped_at_cap: bool
    interrupted: bool
    max_tokens: int | None
    counted_tokens: int
