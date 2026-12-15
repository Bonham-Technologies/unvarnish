"""UNVAR-186: the extract estimate is a range whose top covers what a real run spent.

The ESCAPESUITE case-study run (UNVAR-174) used 18.97M extract tokens against a 13.4M dry-run
estimate. The run's own ledger is kept outside the repo, so the fixture is derived from the
totals the ticket reports, not read from the ledger. The units are shaped to reproduce the
recorded dry run, so what the test pins is the top of the range: `HIGH_FACTORS["extract"]`
must cover the recorded overrun without being so wide that it says nothing.
"""
import json
import re
from pathlib import Path

from typer.testing import CliRunner

from tests.conftest import model_config
from unvarnish.cli import app
from unvarnish.config import EngagementConfig
from unvarnish.engagement import Engagement
from unvarnish.model.estimate import estimate_extract, estimate_high
from unvarnish.schemas.analysis import Unit, UnitKind, UnitsIndex
from unvarnish.schemas.cost import Usage

RECORDED = json.loads((Path(__file__).parent / "fixtures" / "usage"
                       / "escapesuite-unvar174.json").read_text(encoding="utf-8"))
runner = CliRunner()


def _recorded_index() -> UnitsIndex:
    """Units shaped like the recorded run: as many as it had, with source tokens that give the
    recorded dry-run estimate under the estimator's constants at the time of the run."""
    n = RECORDED["units"]
    at_run = RECORDED["estimator_at_run"]
    per_unit = sum(at_run.values())
    source = (RECORDED["dry_run"]["extract_tokens"] - n * per_unit) // n
    units = [Unit(id=f"u{i}", tool="escapesuite", module_id=f"m{i}", path=f"src/f{i}.ts",
                  language="typescript", kind=UnitKind.function, line_start=1, line_end=2,
                  byte_start=0, byte_end=1, token_estimate=source, split_method="structural")
             for i in range(n)]
    return UnitsIndex(tool="escapesuite", unit_tokens=8000, units=units,
                      modules={u.path: [u.id] for u in units})


def test_extract_range_covers_the_recorded_run():
    est = estimate_extract(_recorded_index(), cached_system=True)
    recorded_estimate = RECORDED["dry_run"]["extract_tokens"]
    actual = RECORDED["actual"]["extract_tokens"]
    # The low end is the estimator as it was: it still reproduces the recorded dry run.
    assert abs(est.total() - recorded_estimate) / recorded_estimate < 0.05
    high = estimate_high("extract", est)
    assert high is not None
    # The range holds the actual, and its top is not so wide that it says nothing.
    assert est.total() < actual <= high.total() <= actual * 1.15
    # With the other phases' point estimates, the top also covers the run's total.
    others = RECORDED["dry_run"]["total_tokens"] - recorded_estimate
    assert high.total() + others >= RECORDED["actual"]["total_tokens"]


def test_the_top_scales_every_kind_of_token():
    est = Usage(input_tokens=1000, cache_read_tokens=2000, cache_write_tokens=100,
                output_tokens=700)
    high = estimate_high("extract", est)
    assert high is not None
    for field in ("input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens"):
        assert getattr(high, field) > getattr(est, field), field
    assert estimate_high("extract", Usage()) == Usage()


def test_other_phases_keep_a_point_estimate():
    est = Usage(input_tokens=1000, output_tokens=100)
    for phase in ("rollup_modules", "rollup_tool", "verify", "render"):
        assert estimate_high(phase, est) is None, phase


def test_dry_run_shows_the_extract_range(tmp_path, synthetic_repo, fake_llm):
    eng = Engagement.create(tmp_path / "e", client="Acme")
    eng.config = EngagementConfig.model_validate({
        **eng.config.model_dump(), **model_config(fake_llm),
        "budget": {"prices": {"input_per_mtok": 2.0, "output_per_mtok": 10.0}},
    })
    eng.save_config()
    r = runner.invoke(app, ["add", "bot", "--repo", str(synthetic_repo), "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["run", "--dry-run", "-e", str(eng.root)], env={"COLUMNS": "250"})
    assert r.exit_code == 0, r.output
    m = re.search(r"│\s*extract\s*│\s*estimate\s*│\s*≈ ([\d,]+) tokens \(≈ USD ([\d,.]+)\), "
                  r"up to ([\d,]+) tokens \(≈ USD ([\d,.]+)\)", r.output)
    assert m, r.output
    low, low_usd, high, high_usd = (float(g.replace(",", "")) for g in m.groups())
    assert high > low and high_usd > low_usd
    # Phases without a range show one figure, as before.
    assert not re.search(r"│\s*verify\s*│\s*estimate\s*│[^│]*up to", r.output)
