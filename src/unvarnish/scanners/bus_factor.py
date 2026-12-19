from __future__ import annotations

from unvarnish.render.markdown import plain_text
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.util.plural import plural


class BusFactorScanner:
    name = "bus_factor"
    category = Category.process

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.git.available:
            return []
        # both checks run: who wrote the code, and whether anyone else saw it land (UNVAR-234)
        return self._concentration(ctx) + self._review(ctx)

    def _concentration(self, ctx: ScanContext) -> list[Finding]:
        g = ctx.git
        if g.commit_count < 2 or not g.authors:
            return []
        threshold = float(ctx.options.get("single_author_share", 0.9))
        top = g.authors[0]
        # author names are the repository's: plain text, never Markdown (UNVAR-192)
        shares = ", ".join(f"{plain_text(a.name)} {a.share:.0%}" for a in g.authors[:5])
        evidence = [Evidence(path=".",
                             note=(f"{plural(g.commit_count, 'commit')}; "
                                   f"shares by changed lines: {shares}"))]

        if top.share > threshold:
            return [Finding(
                tool=ctx.tool, category=self.category, severity=Severity.high,
                title="Single-author concentration",
                summary=(f"{plain_text(top.name)} authored {top.share:.0%} of all changed lines "
                         f"across {plural(g.commit_count, 'commit')}; "
                         f"{plural(len(g.authors), 'author')} in total "
                         f"(threshold {threshold:.0%})."),
                impact=("Knowledge of how this tool works lives with one person. If they leave "
                        "or are unavailable, nobody can safely change or operate it."),
                remediation=("Pair a second maintainer with the author now and document the "
                             "design before handover."),
                evidence=evidence, source=Source.scanner, scanner=self.name,
                **rule_effort(ctx, self.name, "single_author"),
            )]
        if g.bus_factor == 1 and len(g.authors) > 1:
            return [Finding(
                tool=ctx.tool, category=self.category, severity=Severity.medium,
                title="Low bus factor",
                summary=(f"One author ({plain_text(top.name)}, {top.share:.0%}) accounts for at "
                         f"least 80% of changes; {plural(len(g.authors), 'author')} in total."),
                impact="Most knowledge of the tool sits with one person.",
                remediation=("Spread ownership through reviews and shared on-call before "
                             "relying on this tool."),
                evidence=evidence, source=Source.scanner, scanner=self.name,
                **rule_effort(ctx, self.name, "low_bus_factor"),
            )]
        return []

    def _review(self, ctx: ScanContext) -> list[Finding]:
        """Landings on the default branch with no trace of review in the history (UNVAR-234):
        low under `min_reviewed_share`, medium when AI-co-authored landings are among the
        unreviewed ones. Nothing for a git.json without the review trail, a shallow clone or
        fewer than `min_landings` landings."""
        r = ctx.git.review
        min_share = float(ctx.options.get("min_reviewed_share", 0.5))
        min_landings = int(ctx.options.get("min_landings", 10))
        if r is None or r.shallow or not r.landed or r.landed < min_landings:
            return []
        share = r.reviewed / r.landed
        if share >= min_share:
            return []
        summary = (f"{r.reviewed} of {plural(r.landed, 'landing')} on the default branch show "
                   f"review in the history ({share:.0%}, threshold {min_share:.0%}): "
                   f"{r.pr_landed} landed through a pull request, {r.second_identity} with a "
                   "second person (a committer, merger or review trailer other than the "
                   "author).")
        if r.ai_unreviewed:
            summary += (f" {plural(r.ai_unreviewed, 'AI-co-authored landing')} "
                        f"{'shows' if r.ai_unreviewed == 1 else 'show'} no review.")
        if r.bot_landed:
            summary += f" {plural(r.bot_landed, 'bot landing')} left out."
        return [Finding(
            tool=ctx.tool, category=self.category,
            severity=Severity.medium if r.ai_unreviewed else Severity.low,
            title="Little review trail in the history",
            summary=summary,
            impact=("Nothing in the history shows that a second person saw most changes before "
                    "they reached the default branch, so mistakes, AI-written code included, "
                    "go straight to the code people run. Reviews done on the hosting platform "
                    "that leave no merge commit or trailer leave no trace here: confirm with "
                    "the team before relying on this."),
            remediation=("Protect the default branch: require a pull request with one approval "
                         "for every change, and keep the merge commits that record it."),
            evidence=[Evidence(path=".", note=(
                f"{plural(r.landed, 'landing')} on HEAD's first-parent line: "
                f"{r.pr_landed} pull request, {r.second_identity} second person, "
                f"{r.ai_landed} AI-co-authored"))],
            source=Source.scanner, scanner=self.name,
            **rule_effort(ctx, self.name, "unreviewed_history"),
        )]
