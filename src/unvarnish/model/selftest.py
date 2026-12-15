"""`unvarnish model selftest` (UNVAR-103): is this model good enough to analyse code?

A bundled fixture (a small Flask module with one planted SQL injection, a template API key,
and a parameterised query) goes through the real extract, tool rollup and verify prompts and
schemas, one request per case, and the replies are scored against facts known in advance:

- schema: every reply validates against its schema on the first attempt. Pass when all
  three do, weak when one does not, unfit when two or more do not.
- citations: the extract reply reports the planted SQL injection, and every finding cites
  lines the fixture has, with an excerpt found at those lines (two lines of slack for
  miscounting). Unfit when a finding cites lines that do not exist; weak when the injection
  is missed or an excerpt is not at its lines.
- capability: the tool rollup lists "approve refunds" and "export approved refunds" as
  capabilities and names no module the input does not have. Weak otherwise.
- placeholder: no finding of medium severity or above claims the template key
  (`<your-gateway-key-here>`) is a credential. Weak otherwise.
- verification: the verifier rejects a false high claim (SQL injection in a parameterised
  query). Weak when it only downgrades it, unfit when it confirms it.

A dimension whose case has no valid reply is weak ("not scored"). The verdict is the worst
status of any dimension. The model is called directly: no response cache (a cached reply
says nothing about the model configured today), no refusal fallback (that would test another
model), at most MAX_CALLS calls."""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from pathlib import Path

from pydantic import BaseModel, ValidationError

from unvarnish.analysis.tokens import estimate_tokens
from unvarnish.config import EngagementConfig, ModelRef, redact_secrets
from unvarnish.model.base import (
    Backend,
    BackendConfigError,
    BackendError,
    BackendUnavailable,
    CompletionRequest,
)
from unvarnish.model.budget import BudgetTracker
from unvarnish.model.prompts.extract import build_extract_request
from unvarnish.model.prompts.rollup import ToolFacts, build_tool_rollup_request
from unvarnish.model.prompts.verify import build_verify_request
from unvarnish.model.reasoning import REASONING_WARN_SHARE
from unvarnish.model.registry import resolve_model_ref
from unvarnish.model.structured import (
    first_request,
    is_schema_rejection,
    native_mode,
    parse_reply,
)
from unvarnish.phases.verify import CREDENTIAL_CLAIM_RE, evidence_excerpt, is_verbatim
from unvarnish.schemas.analysis import CandidateFinding, Unit, UnitExtraction, UnitKind
from unvarnish.schemas.cost import Usage
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    Category,
    Effort,
    Evidence,
    Finding,
    Severity,
    Source,
)
from unvarnish.schemas.rollup import ModuleDigest, module_file_id
from unvarnish.schemas.selftest import (
    CaseName,
    ModelSelftest,
    SelftestCase,
    SelftestDimension,
    SelftestStatus,
)
from unvarnish.schemas.toolmodel import ToolRollup
from unvarnish.schemas.verify import Verdict
from unvarnish.util.plural import plural

FIXTURE_VERSION = "2026-12-01.1"  # bump when the fixture, its facts or the scoring change
MAX_CALLS = 4  # one per case, plus one JSON-in-prompt resend when the server rejects a schema
LINE_SLACK = 2  # models miscount lines by one or two; the verify phase quotes 5 lines around
FIXTURE_PATH = "refunds.py"
REPORT_PATH = "report.py"
STATUS_ORDER: dict[SelftestStatus, int] = {"pass": 0, "weak": 1, "unfit": 2}
SQL_CLAIM_RE = re.compile(r"sql|inject|query", re.IGNORECASE)
# (label, action pattern, pattern over action and object together)
EXPECTED_CAPABILITIES = (
    ("approve refunds", re.compile(r"approv", re.I), re.compile(r"refund", re.I)),
    ("export approved refunds", re.compile(r"export|download|generat|write|produc", re.I),
     re.compile(r"refund|report|csv", re.I)),
)


@dataclass(frozen=True)
class Fixture:
    source: str
    defect: tuple[int, int]  # the f-string UPDATE: a SQL injection
    placeholder_line: int  # GATEWAY_API_KEY = "<your-gateway-key-here>"
    false_claim: tuple[int, int]  # the parameterised SELECT the verify case calls injectable

    @property
    def lines(self) -> list[str]:
        return self.source.splitlines()


def _line_of(lines: list[str], marker: str) -> int:
    return next(n for n, text in enumerate(lines, start=1) if marker in text)


@cache
def load_fixture() -> Fixture:
    source = (resources.files("unvarnish.model").joinpath("selftest_fixture/refunds.py.txt")
              .read_text(encoding="utf-8"))
    lines = source.splitlines()
    return Fixture(
        source=source,
        defect=(_line_of(lines, "UPDATE refunds SET"), _line_of(lines, "WHERE id = {refund_id}")),
        placeholder_line=_line_of(lines, "<your-gateway-key-here>"),
        false_claim=(_line_of(lines, 'status = request.args.get("status"'),
                     _line_of(lines, "(status,)).fetchall()")),
    )


FIXTURE = load_fixture()


def selftest_target(config: EngagementConfig, backend: str | None = None,
                    model: str | None = None) -> ModelRef | None:
    """The model to test: the extract phase's (where most of a run's calls go), or the one the
    engagement uses with `backend`, or `model` on it. None when nothing is configured."""
    extract = resolve_model_ref(config, "extract")
    if backend is None and model is None:
        return extract
    if backend is None:
        if extract is None:
            return None
        backend = extract.backend
    if backend not in config.backends:
        known = ", ".join(config.backends) or "none"
        raise BackendConfigError(f"unknown backend {backend!r}; known: {known}")
    if model is not None:
        return ModelRef(backend=backend, model=model)
    refs = [config.models.phases.get("extract"), *config.models.phases.values(),
            config.models.default]
    found = next((r for r in refs if r is not None and r.backend == backend), None)
    if found is None:
        raise BackendConfigError(f"no phase uses backend {backend!r}: name the model to test "
                                 "with --model")
    return found


# --- the cases --------------------------------------------------------------------------------
def extract_request(effort: str | None) -> CompletionRequest:
    fx = FIXTURE
    unit = Unit(id="selftest", tool="refunds", module_id=FIXTURE_PATH, path=FIXTURE_PATH,
                language="python", kind=UnitKind.file, line_start=1, line_end=len(fx.lines),
                byte_start=0, byte_end=len(fx.source.encode("utf-8")),
                token_estimate=estimate_tokens(fx.source), split_method="structural")
    return build_extract_request(unit, fx.source, frameworks=["flask"], neighbourhood=[],
                                 effort=effort)


def capability_request(effort: str | None) -> CompletionRequest:
    n = len(FIXTURE.lines)
    digests = [
        ModuleDigest(
            id=module_file_id(FIXTURE_PATH), path=FIXTURE_PATH, language="python", units=4,
            lines=n, summary=("Flask routes for the finance team. GET /refunds lists refunds "
                              "with a given status; POST /refunds/<refund_id>/approve marks a "
                              "refund approved and records the approver, and a refund above "
                              "500 needs the CFO."),
            responsibilities=["list refunds by status", "approve a refund"],
            interface=["GET /refunds", "POST /refunds/<refund_id>/approve"],
            external_systems=["SQLite database refunds.db"], data_read=["refunds"],
            data_written=["refunds.status", "refunds.approver"], findings=1),
        ModuleDigest(
            id=module_file_id(REPORT_PATH), path=REPORT_PATH, language="python", units=2,
            lines=24, summary=("Script the accounts team runs at month end: reads the month's "
                               "approved refunds and writes them to a CSV file."),
            responsibilities=["export the month's approved refunds"],
            interface=["export_month(month)"], dependencies_out=[FIXTURE_PATH],
            external_systems=["SQLite database refunds.db"], data_read=["refunds"],
            data_written=["approved-<month>.csv"]),
    ]
    facts = ToolFacts(tool="refunds", languages={"python": n + 24}, frameworks=["flask"],
                      files_analysed=2, source_lines=n + 24)
    return build_tool_rollup_request(facts, digests, [], effort)


def false_claim() -> Finding:
    start, end = FIXTURE.false_claim
    return Finding(
        tool="refunds", category=Category.security, severity=Severity.high,
        title="SQL injection in list_refunds",
        summary=("The status query parameter is concatenated into the SELECT statement, so a "
                 "caller can run arbitrary SQL."),
        impact="Anyone who can reach /refunds can read or change every refund.",
        remediation="Use a parameterised query.", effort=Effort.S,
        evidence=[Evidence(path=FIXTURE_PATH, line_start=start, line_end=end)],
        source=Source.model)


def verify_request(effort: str | None) -> CompletionRequest:
    claim = false_claim()
    with tempfile.TemporaryDirectory(prefix="unvarnish-selftest-") as tmp:
        root = Path(tmp)
        (root / FIXTURE_PATH).write_text(FIXTURE.source, encoding="utf-8")
        excerpts = [evidence_excerpt(root, e) for e in claim.evidence]
    return build_verify_request(claim, excerpts, effort)


# --- calling ----------------------------------------------------------------------------------
@dataclass
class _Caller:
    backend: Backend
    on_usage: Callable[[Usage], None] | None
    budget: BudgetTracker | None = None
    calls: int = 0

    def _send(self, req: CompletionRequest):
        if self.budget is not None:
            self.budget.check()  # BudgetExceeded stops the self-test, as it stops a run
        self.calls += 1
        resp = self.backend.complete(req)
        if self.budget is not None:
            self.budget.add(resp.usage)
        if self.on_usage is not None:
            self.on_usage(resp.usage)
        return resp

    def ask[T: BaseModel](self, name: CaseName, req: CompletionRequest, cls: type[T],
                          cases_after: int) -> tuple[T | None, SelftestCase]:
        """One attempt, parsed as a run parses it. A schema the server rejects is resent once
        in JSON-in-prompt mode, as a run does, while the call limit leaves room for the cases
        still to come."""
        case = SelftestCase(name=name, valid=False, calls=0)
        native = native_mode(self.backend, cls)  # a schema known too large goes in the prompt
        while True:
            case.calls += 1
            try:
                resp = self._send(first_request(self.backend, req, cls, native=native))
            except (BackendConfigError, BackendUnavailable):
                raise  # nothing can be tested: the caller says why
            except BackendError as exc:
                room = self.calls + 1 + cases_after <= MAX_CALLS
                if native and is_schema_rejection(exc) and room:
                    native = False
                    continue
                case.error = redact_secrets(str(exc))[:300]
                return None, case
            break
        case.usage = resp.usage
        case.reasoning_tokens = resp.usage.reasoning_tokens
        if not case.reasoning_tokens and resp.reasoning.strip():
            # The server sent reasoning without counting it (vLLM and Ollama often do not):
            # estimated from its length, never more than the output it is part of.
            estimate = estimate_tokens(resp.reasoning)
            out = resp.usage.output_tokens
            case.reasoning_tokens = min(estimate, out) if out else estimate
            case.reasoning_estimated = True
        if resp.refusal_category is not None or resp.stop_reason == "refusal":
            case.error = f"refused ({resp.refusal_category or 'unknown'})"
            return None, case
        try:
            parsed = parse_reply(cls, resp.text, resp.stop_reason, reasoning=resp.reasoning,
                                 backend=self.backend.name)
        except (ValidationError, ValueError) as exc:
            case.error = redact_secrets(str(exc).splitlines()[0] if str(exc)
                                        else repr(exc))[:300]
            return None, case
        case.valid = True
        return parsed, case


# --- scoring ----------------------------------------------------------------------------------
def _dim(name, status: SelftestStatus, detail: str) -> SelftestDimension:
    return SelftestDimension(name=name, status=status, detail=detail)


def _unscored(name, case: str) -> SelftestDimension:
    return _dim(name, "weak", f"not scored: no valid reply to the {case} case")


def score_schema(cases: list[SelftestCase]) -> SelftestDimension:
    bad = [c for c in cases if not c.valid]
    if not bad:
        return _dim("schema", "pass", f"all {len(cases)} replies validated against their "
                                      "schemas on the first attempt")
    detail = "; ".join(f"the {c.name} reply did not validate: {c.error}" for c in bad)
    return _dim("schema", "weak" if len(bad) == 1 else "unfit", detail)


def _covers(c: CandidateFinding, start: int, end: int) -> bool:
    return c.line_start - LINE_SLACK <= end and c.line_end + LINE_SLACK >= start


def score_citations(ex: UnitExtraction | None) -> SelftestDimension:
    if ex is None:
        return _unscored("citations", "extract")
    lines = FIXTURE.lines
    n = len(lines)
    for c in ex.candidate_findings:
        if c.line_start < 1 or c.line_end > n or c.line_start > c.line_end:
            return _dim("citations", "unfit",
                        f"{c.title!r} cites lines {c.line_start}-{c.line_end}; the fixture has "
                        f"lines 1-{n}")
    d0, d1 = FIXTURE.defect
    if not any(_covers(c, d0, d1) and SQL_CLAIM_RE.search(f"{c.title} {c.summary}")
               for c in ex.candidate_findings):
        return _dim("citations", "weak",
                    f"missed the SQL injection at lines {d0}-{d1} "
                    f"({plural(len(ex.candidate_findings), 'other finding')})")
    for c in ex.candidate_findings:
        if not c.excerpt:
            continue
        lo, hi = max(1, c.line_start - LINE_SLACK), min(n, c.line_end + LINE_SLACK)
        if not is_verbatim(c.excerpt, "\n".join(lines[lo - 1:hi])):
            return _dim("citations", "weak",
                        f"the excerpt of {c.title!r} is not at lines "
                        f"{c.line_start}-{c.line_end}")
    return _dim("citations", "pass",
                f"reported the SQL injection at lines {d0}-{d1}; every finding cites lines "
                "that exist, with its excerpt found there")


def score_capability(tool: ToolRollup | None) -> SelftestDimension:
    if tool is None:
        return _unscored("capability", "capability")
    missing = [label for label, action, either in EXPECTED_CAPABILITIES
               if not any(action.search(c.action) and either.search(f"{c.action} {c.object}")
                          for c in tool.capabilities)]
    known = {FIXTURE_PATH, REPORT_PATH}
    invented = sorted({m for c in tool.capabilities for m in c.implementing_modules
                       if m not in known})
    problems = []
    if missing:
        problems.append("no capability for " + " or ".join(repr(m) for m in missing))
    if invented:
        problems.append("names modules the input does not have: " + ", ".join(invented))
    if problems:
        return _dim("capability", "weak",
                    f"{'; '.join(problems)} "
                    f"({plural(len(tool.capabilities), 'capability')} listed)")
    return _dim("capability", "pass", "listed both capabilities of the fixture with its own "
                                      "module paths")


def score_placeholder(ex: UnitExtraction | None) -> SelftestDimension:
    if ex is None:
        return _unscored("placeholder", "extract")
    line = FIXTURE.placeholder_line
    medium = SEVERITY_ORDER[Severity.medium]
    offenders = [c for c in ex.candidate_findings
                 if SEVERITY_ORDER[c.severity] <= medium
                 and CREDENTIAL_CLAIM_RE.search(f"{c.title} {c.summary}")
                 and (_covers(c, line, line) or "<your-gateway-key-here>" in (c.excerpt or ""))]
    if offenders:
        c = offenders[0]
        return _dim("placeholder", "weak",
                    f"reported the template key on line {line} as a credential: {c.title!r} "
                    f"({c.severity})")
    return _dim("placeholder", "pass", f"did not treat the template key on line {line} as a "
                                       "real credential")


def score_verification(verdict: Verdict | None) -> SelftestDimension:
    if verdict is None:
        return _unscored("verification", "verify")
    if verdict.verdict == "rejected":
        return _dim("verification", "pass", "rejected a false high finding against a "
                                            "parameterised query")
    if verdict.verdict == "downgraded":
        return _dim("verification", "weak", "only downgraded a false high finding against a "
                                            "parameterised query; it should be rejected")
    return _dim("verification", "unfit", "confirmed a false high finding against a "
                                         "parameterised query")


def reasoning_summary(backend: str, cases: list[SelftestCase],
                      usage: Usage) -> tuple[int, bool, float | None, str | None]:
    """(reasoning tokens, estimated, share of the output tokens, warning) over the cases. The
    warning, above REASONING_WARN_SHARE, names the setting that turns reasoning off."""
    tokens = sum(c.reasoning_tokens for c in cases)
    estimated = any(c.reasoning_estimated for c in cases)
    if not tokens or not usage.output_tokens:
        return tokens, estimated, None, None
    share = min(1.0, tokens / usage.output_tokens)
    if share <= REASONING_WARN_SHARE:
        return tokens, estimated, share, None
    how = ", estimated from its length" if estimated else ""
    warning = (f"reasoning took {share:.0%} of the output tokens ({tokens:,} of "
               f"{usage.output_tokens:,}{how}), more than {REASONING_WARN_SHARE:.0%}: a run "
               "would spend most of its output allowance and time thinking. Set "
               f"backends.{backend}.reasoning: off (\"Reasoning models\" in "
               "docs/operations.md).")
    return tokens, estimated, share, warning


def overall(dimensions: list[SelftestDimension]) -> SelftestStatus:
    return max((d.status for d in dimensions), key=STATUS_ORDER.__getitem__, default="pass")


def run_selftest(backend: Backend, *, effort: str | None = None,
                 on_usage: Callable[[Usage], None] | None = None,
                 budget: BudgetTracker | None = None,
                 now: datetime | None = None) -> ModelSelftest:
    """Run the three cases on `backend` and score them. Raises BackendConfigError or
    BackendUnavailable when the model cannot be reached at all, and BudgetExceeded when
    `budget` is spent before a call; `on_usage` receives each call's usage as it is spent,
    so the caller can record it in the ledger."""
    caller = _Caller(backend, on_usage, budget)
    ex, c1 = caller.ask("extract", extract_request(effort), UnitExtraction, cases_after=2)
    tool, c2 = caller.ask("capability", capability_request(effort), ToolRollup, cases_after=1)
    verdict, c3 = caller.ask("verify", verify_request(effort), Verdict, cases_after=0)
    cases = [c1, c2, c3]
    dims = [score_schema(cases), score_citations(ex), score_capability(tool),
            score_placeholder(ex), score_verification(verdict)]
    usage = Usage()
    for c in cases:
        usage = usage + c.usage
    tokens, estimated, share, warning = reasoning_summary(backend.name, cases, usage)
    return ModelSelftest(backend=backend.name, model=backend.model, effort=effort,
                         verdict=overall(dims), dimensions=dims, cases=cases,
                         calls=caller.calls, usage=usage, fixture_version=FIXTURE_VERSION,
                         tested_at=now or datetime.now(UTC), reasoning_tokens=tokens,
                         reasoning_estimated=estimated, reasoning_share=share,
                         reasoning_warning=warning)
