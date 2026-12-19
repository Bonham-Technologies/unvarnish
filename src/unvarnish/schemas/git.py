from __future__ import annotations

from datetime import date, datetime

from pydantic import BaseModel, Field


class AuthorStats(BaseModel):
    name: str
    email: str
    commits: int
    lines_changed: int
    share: float


class CommitInfo(BaseModel):
    sha: str
    date: datetime
    author: str
    lines_added: int
    lines_deleted: int
    files: int
    message_head: str


class WeeklyBucket(BaseModel):
    week_start: date
    commits: int
    lines_changed: int


class ChurnEntry(BaseModel):
    path: str
    changes: int
    lines_changed: int


class AiFingerprints(BaseModel):
    files: list[str] = Field(default_factory=list)
    coauthor_trailers: dict[str, int] = Field(default_factory=dict)
    message_patterns: int = 0


class ReviewStats(BaseModel):
    """How changes reached the default branch, read from history alone (UNVAR-234).

    A landing is a commit on HEAD's first-parent line. It is a pull request landing when it is
    a merge (not a back-merge) or a squash whose subject ends `(#n)`, and it has a second
    identity when its committer, its merger or a Reviewed-by, Approved-by or Acked-by trailer
    names someone other than its authors. Bot-authored landings are counted apart and left out
    of every other count. Reviews done on a hosting platform that leave no merge commit or
    trailer are invisible here, so the counts are a floor on review, never proof of none."""

    landed: int = 0  # human landings
    pr_landed: int = 0
    second_identity: int = 0
    reviewed: int = 0  # a pull request landing or a second identity
    ai_landed: int = 0  # AI-co-authored: a trailer on the landing or its merged side
    ai_unreviewed: int = 0  # neither a pull request landing nor a second identity
    # AI-co-authored with no second person (a pull request merged by its own author counts)
    ai_without_second: int = 0
    bot_landed: int = 0
    shallow: bool = False  # a shallow clone: older landings are missing

    def _share(self, n: int) -> float | None:
        return n / self.landed if self.landed else None

    @property
    def reviewed_share(self) -> float | None:
        return self._share(self.reviewed)

    @property
    def pr_share(self) -> float | None:
        return self._share(self.pr_landed)

    @property
    def second_share(self) -> float | None:
        return self._share(self.second_identity)


class GitStats(BaseModel):
    tool: str
    available: bool
    reason: str | None = None
    commit_count: int = 0
    first_commit: datetime | None = None
    last_commit: datetime | None = None
    active_days: int = 0
    authors: list[AuthorStats] = Field(default_factory=list)  # humans only
    bots: list[AuthorStats] = Field(default_factory=list)
    bus_factor: int | None = None
    top_author_share: float | None = None
    large_commits: list[CommitInfo] = Field(default_factory=list)
    large_commit_threshold: int = 2000
    weekly_velocity: list[WeeklyBucket] = Field(default_factory=list)
    churn_hotspots: list[ChurnEntry] = Field(default_factory=list)
    ai_fingerprints: AiFingerprints = Field(default_factory=AiFingerprints)
    # None without history, or in a git.json written before the review trail (UNVAR-234).
    review: ReviewStats | None = None
