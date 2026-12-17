"""Response models of the read-only Risk Monitoring API (Phase 4C.4).

Strict and frozen (``extra="forbid"``). The models have no field that could carry SQL text, parameters, result values,
PII, credentials or tokens; event metadata is a flat object of counts and fixed codes only. Scores, levels and the
score breakdown are the Phase 4C.2 assessments, re-used as they are. Timestamps are ISO-8601 UTC with a trailing ``Z``.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.risk import LevelName, RiskAssessmentAdminResponse

EventTypeName = Literal[
    "QUERY_SUCCESS", "QUERY_DENIED", "SENSITIVE_DATA_ACCESS", "BULK_DATA_REQUEST", "UNUSUAL_ACCESS_TIME",
    "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE",
]
SeverityName = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RoleName = Literal["Admin", "Support", "Analyst"]
ActionName = Literal["ALLOW", "FULL_MASK_FLOOR", "BLOCK", "REFUSE"]
OutcomeName = Literal["ALLOWED", "BLOCKED", "REFUSED"]


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PeriodInfo(_Response):
    start: str
    end: str
    range: str | None = Field(description="The preset (24h, 7d, ...) or null for explicit dates")
    bucket: Literal["hour", "day"]


class ScoringInfo(_Response):
    policy_version: str | None = Field(description="Null only when there are no monitored users")
    window_start: str | None
    window_end: str | None


class UserCounts(_Response):
    total_monitored: int
    low: int
    medium: int
    high: int
    average_score: float | None = Field(description="Mean of the current scores; null when nobody is monitored")


class CountItem(_Response):
    name: str
    count: int


class ActivityPoint(_Response):
    bucket: str = Field(description="Start of the hour/day (UTC)")
    total: int
    counts: dict[str, int] = Field(description="Events of this bucket by type (types with no events are absent)")


class EventTotals(_Response):
    total: int
    by_type: list[CountItem]
    by_severity: list[CountItem]
    activity: list[ActivityPoint]


class LeaderboardEntry(_Response):
    user_id: int
    username: str
    role: RoleName | None = Field(description="Current role; null for an actor that no longer exists")
    risk_score: int = Field(ge=0, le=100)
    risk_level: LevelName
    last_activity_at: str | None = Field(description="Newest event inside the scoring window")
    eligible_events: int = Field(ge=0, description="Events inside the scoring window, before de-duplication")


class EnforcementEntry(_Response):
    execution_id: str
    occurred_at: str
    actor_id: int
    username: str
    role: RoleName
    connection_name: str | None
    action: ActionName
    outcome: OutcomeName = Field(description="BLOCKED/REFUSED: the query was not run. ALLOWED: it passed enforcement")
    risk_level: LevelName | None = Field(description="Level at decision time; null when the assessment failed")
    risk_score: int | None = Field(ge=0, le=100, description="Score at decision time, as stored in the audit row")
    reason: str
    query_outcome: Literal["success", "failure"]
    error_code: str | None


class EnforcementSummary(_Response):
    blocked: int
    refused: int
    full_mask: int
    recent_blocks: list[EnforcementEntry]


class OverviewResponse(_Response):
    generated_at: str
    period: PeriodInfo
    scoring: ScoringInfo
    users: UserCounts
    events: EventTotals
    high_risk_users: list[LeaderboardEntry]
    enforcement: EnforcementSummary


class _Page(_Response):
    total: int
    page: int
    page_size: int
    total_pages: int


class LeaderboardResponse(_Page):
    items: list[LeaderboardEntry]
    scoring: ScoringInfo


class EventEntry(_Response):
    event_id: str
    event_type: EventTypeName
    severity: SeverityName
    actor_id: int
    username: str
    role: RoleName
    connection_name: str | None
    occurred_at: str
    execution_id: str | None
    description: str
    metadata: dict[str, int | str | list[str]]


class EventListResponse(_Page):
    items: list[EventEntry]
    period: PeriodInfo


class EnforcementListResponse(_Page):
    items: list[EnforcementEntry]
    period: PeriodInfo


class UserIdentity(_Response):
    user_id: int
    username: str
    role: RoleName | None
    is_active: bool | None


class UserRiskDetailResponse(_Response):
    user: UserIdentity
    assessment: RiskAssessmentAdminResponse
    last_activity_at: str | None


__all__ = [
    "ActivityPoint", "CountItem", "EnforcementEntry", "EnforcementListResponse", "EnforcementSummary", "EventEntry",
    "EventListResponse", "EventTotals", "LeaderboardEntry", "LeaderboardResponse", "OverviewResponse", "PeriodInfo",
    "ScoringInfo", "UserCounts", "UserIdentity", "UserRiskDetailResponse",
]
