"""Models Anthropic serves only with 30-day data retention (UNVAR-269).

An organization with zero data retention cannot use them unless Anthropic has approved it, and
the API refuses the request. `config check` says so before a run, from the model's name;
Unvarnish itself blocks nothing."""

from __future__ import annotations

from unvarnish.config import EngagementConfig

RETENTION_URL = "https://platform.claude.com/docs/en/manage-claude/api-and-data-retention"
# "Covered Models" on that page, read on 2026-12-30. Every one of these ids is a pinned
# snapshot, so an exact match is enough.
RETENTION_MODELS = frozenset({
    "claude-opus-5-6",
    "claude-fable-5", "claude-fable-5-1", "claude-fable-5-2",
    "claude-mythos-5", "claude-mythos-5-1", "claude-mythos-5-2",
})
MODEL_NOTICE = ("backend {name!r}, model {model}: the provider requires 30-day data retention "
                "for this model unless it has approved your organization to use it with zero "
                "data retention ({url})")
# What the 400 says, whatever the model: the list above can be out of date, the API is not.
REFUSED = "must have data retention enabled"


def retention_notes(config: EngagementConfig) -> list[str]:
    """One note for each such model the engagement names on an Anthropic backend."""
    refs = [config.models.default, *config.models.phases.values(),
            config.models.refusal_fallback]
    used = dict.fromkeys((r.backend, r.model) for r in refs if r is not None)
    return [MODEL_NOTICE.format(name=name, model=model, url=RETENTION_URL)
            for name, model in used
            if model in RETENTION_MODELS and (cfg := config.backends.get(name)) is not None
            and cfg.type == "anthropic"]


def refused_for_retention(message: str) -> bool:
    return REFUSED in message.lower()


def refusal_reason(model: str) -> str:
    return f"{model} needs 30-day data retention: {RETENTION_URL}"


def not_found_reason(model: str) -> str | None:
    """The API answers "not found" for a Mythos model both to an organization without access
    and to one without the retention."""
    if model not in RETENTION_MODELS or not model.startswith("claude-mythos-"):
        return None
    return (f"check that your organization has access to {model} and has the 30-day data "
            f"retention it needs: {RETENTION_URL}")
