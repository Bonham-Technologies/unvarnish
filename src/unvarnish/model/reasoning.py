"""Reasoning ("thinking") models on OpenAI-compatible servers (UNVAR-179).

A reasoning model thinks before it answers. vLLM started with a reasoning parser returns the
thinking in the message's `reasoning` field (`reasoning_content` before vLLM renamed it), and
Ollama's OpenAI-compatible endpoint uses `reasoning`; without a parser the thinking arrives
inline, as a `<think>...</think>` block at the start of `content`. The thinking is never the
answer: it is split off here before JSON is looked for, so braces in it are not parsed, and
before the response cache keeps the reply, so it is never cached."""

from __future__ import annotations

import re
from typing import Literal

ReasoningMode = Literal["off", "default"]

THINK_OPEN_RE = re.compile(r"\s*<think\s*>", re.IGNORECASE)
THINK_CLOSE_RE = re.compile(r"</think\s*>", re.IGNORECASE)
# What an answer starts with in structured output: a JSON object or array, or a code fence.
ANSWER_START_RE = re.compile(r"\s*(?:\{|\[|```)")

# `reasoning: off`: the documented switches, sent together because the backend cannot tell
# which server it talks to, and each server ignores the field it does not know. vLLM applies
# chat_template_kwargs to the chat template (Qwen3 and others read enable_thinking); Ollama's
# OpenAI-compatible endpoint reads reasoning_effort, where "none" asks a model that can only
# think or not to not think (newer vLLM maps "none" to enable_thinking false as well).
REASONING_OFF_BODY: dict[str, object] = {
    "chat_template_kwargs": {"enable_thinking": False},
    "reasoning_effort": "none",
}

# model selftest warns when reasoning took more than this share of the output tokens.
REASONING_WARN_SHARE = 0.5


def split_reasoning(text: str) -> tuple[str, str]:
    """(answer, reasoning) of a reply's text.

    Leading `<think>` blocks, in any letter case, are reasoning; an opened block that never
    closes (the allowance ran out while thinking) makes the whole text reasoning. A chat
    template that opens the block itself (DeepSeek-R1, QwQ) sends only `</think>`: the text
    before it is reasoning when the text after it starts like structured output (`{`, `[` or a
    code fence). A think tag anywhere else is part of the answer: a finding may quote one."""
    reasoning: list[str] = []
    rest = text
    while m := THINK_OPEN_RE.match(rest):
        close = THINK_CLOSE_RE.search(rest, m.end())
        if close is None:
            reasoning.append(rest[m.end():])
            return "", "\n".join(reasoning)
        reasoning.append(rest[m.end():close.start()])
        rest = rest[close.end():]
    if not reasoning:
        close = THINK_CLOSE_RE.search(rest)
        if (close is not None and not ANSWER_START_RE.match(rest[:close.start()])
                and ANSWER_START_RE.match(rest, close.end())):
            reasoning.append(rest[:close.start()])
            rest = rest[close.end():]
    if not reasoning:
        return text, ""
    return rest.lstrip(), "\n".join(r.strip() for r in reasoning).strip()


def merge_body(reasoning: ReasoningMode, extra_body: dict | None) -> dict | None:
    """The extra fields to send: the reasoning switch, if any, under the backend's own
    `extra_body`, which wins on a conflicting key (a nested dict is merged key by key)."""
    if reasoning != "off":
        return extra_body
    body: dict = {k: (dict(v) if isinstance(v, dict) else v)
                  for k, v in REASONING_OFF_BODY.items()}
    for key, value in (extra_body or {}).items():
        if isinstance(value, dict) and isinstance(body.get(key), dict):
            body[key] = {**body[key], **value}
        else:
            body[key] = value
    return body


def reasoning_only_message(backend: str | None, stop_reason: str | None) -> str:
    """Why a reply that holds reasoning and no answer failed, and what to change."""
    name = backend or "<name>"
    if stop_reason in ("max_tokens", "length"):
        cause = "the model's reasoning used the whole output allowance and left no answer"
    else:
        cause = "the model returned reasoning and no answer"
    return (f"{cause}; set backends.{name}.reasoning: off, or raise max tokens (a larger "
            "capabilities.context_window, if the server has one)")


class ReasoningOnlyError(ValueError):
    """A reply with reasoning and an empty answer: not a truncated answer."""
