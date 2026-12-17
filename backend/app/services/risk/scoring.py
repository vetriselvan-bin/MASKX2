"""The risk scoring engine (Phase 4C.2): a PURE function from persisted risk events to an explainable assessment.

``compute_assessment(actor_id, username, events, policy, now)`` has no I/O, no clock, no randomness and no global
state: the same events, policy and ``now`` always give the same result (order of the input does not matter). It reads
only the six safe columns of :class:`ScoredEvent` (plus, since 4C.6.1.0, its closed ``exposure`` label, which the engine
does not use yet) - never event metadata, SQL, parameters or values.

Interpretation of events (see ``scoring_policy`` for the numbers)
    1. Isolation: only events whose ``actor_id`` equals the assessed actor are looked at. The grouping key is the
       authenticated numeric identity, never a username (usernames are snapshots and can be reused or renamed).
    2. Window: events with ``window_start <= occurred_at <= window_end`` (``window_end`` is ``now``); an event from the
       future (clock skew) is not eligible. Naive timestamps are the metadata database's UTC; aware ones are converted.
    3. Eligible events: in-window events of a known type for this actor; ``total_eligible_events`` counts them before
       de-duplication, ``unique_event_count`` after.
    4. Deduplication by the stable ``event_id`` (the earliest copy wins). Within a signal an EXECUTION is also counted
       once, so two events describing the same execution can never count twice for that signal.
    5. Each signal is binary and contributes its weight at most once per window - ten bulk events score the same as
       one. Different signals add up (they are different evidence; the default weights sum to exactly 100), then the
       total is capped at 100. QUERY_SUCCESS is never a penalty; a single QUERY_DENIED is never "repeated" denial.
    6. Baseline signals (UNUSUAL_ACCESS_PATTERN / _TIME) are NOT_EVALUATED unless the policy says a baseline detector
       exists; a persisted event of that type is evidence and triggers the signal, absence never does.

The result carries the ids of the events behind every point and a reason for every signal. Scores never grant
anything; they can only inform later, restrictive decisions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable
from enum import Enum

from app.services.risk.exposure import SensitiveExposure
from app.services.risk.scoring_policy import (
    BASELINE_SIGNALS,
    MAX_SCORE,
    RiskLevel,
    RiskScoringPolicy,
    RiskSignal,
)

# event_type value -> the signal it is evidence for. QUERY_SUCCESS is deliberately absent: it never scores.
_SIGNAL_OF_EVENT = {
    "BULK_DATA_REQUEST": RiskSignal.BULK_DATA_REQUEST,
    "SENSITIVE_DATA_ACCESS": RiskSignal.SENSITIVE_DATA_ACCESS,
    "QUERY_DENIED": RiskSignal.REPEATED_QUERY_DENIED,
    "UNUSUAL_ACCESS_PATTERN": RiskSignal.UNUSUAL_ACCESS_PATTERN,
    "UNUSUAL_ACCESS_TIME": RiskSignal.UNUSUAL_ACCESS_TIME,
}
KNOWN_EVENT_TYPES = frozenset(_SIGNAL_OF_EVENT) | {"QUERY_SUCCESS", "AUTHORIZATION_FAILURE"}


class SignalStatus(str, Enum):
    TRIGGERED = "TRIGGERED"
    NOT_TRIGGERED = "NOT_TRIGGERED"
    NOT_EVALUATED = "NOT_EVALUATED"  # no baseline exists to judge it against: not "zero", not "fine" - unknown


@dataclass(frozen=True)
class ScoredEvent:
    """The only facts the engine may use about a persisted event."""

    event_id: str
    event_type: str
    occurred_at: datetime  # naive = UTC (how the metadata DB stores it), aware = converted to UTC
    execution_id: str | None
    actor_id: int
    actor_username: str
    # Phase 4C.6.1.0: the CLOSED exposure classification of a SENSITIVE_DATA_ACCESS event (``None`` for every other
    # type). It is evidence only - the engine does not read it yet (scoring semantics 1 is unchanged) - and it is the
    # ONLY thing derived from the event metadata that ever reaches this layer: the metadata itself never does.
    exposure: SensitiveExposure | None = None

    def __repr__(self) -> str:
        return f"ScoredEvent(type={self.event_type})"


@dataclass(frozen=True)
class SignalResult:
    signal: RiskSignal
    status: SignalStatus
    weight: int  # the policy weight of the signal
    contribution: int  # points actually added (0 unless TRIGGERED)
    event_ids: tuple[str, ...]  # the events behind the contribution, oldest first
    reason: str  # explanation for administrators (may mention counts and thresholds)


@dataclass(frozen=True)
class RiskAssessment:
    actor_id: int
    username: str  # snapshot from the newest eligible event, else the supplied name
    score: int
    level: RiskLevel
    window_start: datetime  # timezone-aware UTC
    window_end: datetime
    total_eligible_events: int
    unique_event_count: int
    signals: tuple[SignalResult, ...]  # one per policy signal, fixed order
    contributing_event_ids: tuple[str, ...]  # union over triggered signals, oldest first
    reasons: tuple[str, ...]  # administrator explanations of every triggered / not evaluated signal
    policy_version: str
    calculated_at: datetime  # timezone-aware UTC
    # The exact policy snapshot this assessment was computed with (Phase 4C.5). It is what makes a decision
    # self-consistent when an administrator activates another version between the computation and its use: the
    # consumer validates the assessment against ITS OWN policy, not against whatever is active a moment later.
    policy: RiskScoringPolicy | None = field(default=None, repr=False, compare=False)

    def signal(self, signal: RiskSignal) -> SignalResult:
        return next(s for s in self.signals if s.signal is signal)

    def __repr__(self) -> str:  # ids and numbers only
        return f"RiskAssessment(actor_id={self.actor_id}, score={self.score}, level={self.level.value})"


def total_score(contributions: Iterable[int]) -> int:
    """The score rule, in ONE place: the sum of the contributions of the triggered signals, capped at ``MAX_SCORE``.
    ``compute_assessment`` and the administrator's preview both use it, so a simulation can never disagree with the
    engine."""
    return min(MAX_SCORE, sum(contributions))


def to_utc(moment: datetime) -> datetime:
    """Aware UTC from an aware (converted) or naive (assumed UTC, the metadata DB convention) datetime."""
    if type(moment) is not datetime:
        raise ValueError("not a datetime")
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _valid_event(e: object) -> bool:
    return (
        type(e) is ScoredEvent and type(e.event_id) is str and bool(e.event_id) and type(e.event_type) is str
        and type(e.actor_id) is int and type(e.occurred_at) is datetime
        and (e.execution_id is None or type(e.execution_id) is str)
    )


def _burst_members(times: list[datetime], threshold: int, span) -> set[int]:
    """Indexes (into the time-sorted list) covered by any run of ``threshold`` consecutive entries within ``span``."""
    covered: set[int] = set()
    for i in range(0, len(times) - threshold + 1):
        if times[i + threshold - 1] - times[i] <= span:
            covered.update(range(i, i + threshold))
    return covered


def compute_assessment(
    actor_id: int,
    username: str,
    events: list[ScoredEvent] | tuple[ScoredEvent, ...],
    policy: RiskScoringPolicy,
    now: datetime,
) -> RiskAssessment:
    if type(actor_id) is not int or actor_id < 1 or type(username) is not str:
        raise ValueError("invalid actor")
    if type(now) is not datetime or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")  # never guess a zone
    window_end = to_utc(now)
    window_start = window_end - policy.window

    # 1-3: isolate the actor, keep the window, drop what cannot be evidence (unknown shapes are ignored, not guessed at)
    eligible: list[tuple[datetime, ScoredEvent]] = []
    for e in events:
        if not _valid_event(e) or e.actor_id != actor_id or e.event_type not in KNOWN_EVENT_TYPES:
            continue
        when = to_utc(e.occurred_at)
        if window_start <= when <= window_end:
            eligible.append((when, e))
    eligible.sort(key=lambda p: (p[0], p[1].event_id))  # deterministic whatever the input order

    # 4: stable-id deduplication, earliest copy wins
    unique: list[tuple[datetime, ScoredEvent]] = []
    seen: set[str] = set()
    for when, e in eligible:
        if e.event_id not in seen:
            seen.add(e.event_id)
            unique.append((when, e))

    name = unique[-1][1].actor_username if unique else username
    by_signal: dict[RiskSignal, list[tuple[datetime, ScoredEvent]]] = {s: [] for s in RiskSignal}
    for when, e in unique:
        signal = _SIGNAL_OF_EVENT.get(e.event_type)
        if signal is not None:
            by_signal[signal].append((when, e))

    results: list[SignalResult] = []
    explained: set[RiskSignal] = set()  # signals that appear in ``reasons``
    for signal in RiskSignal:
        weight = policy.weight(signal)
        items = by_signal[signal]
        # one execution counts once within a signal (earliest event of that execution)
        executions: dict[str, tuple[datetime, ScoredEvent]] = {}
        for when, e in items:
            executions.setdefault(e.execution_id or f"event:{e.event_id}", (when, e))
        distinct = sorted(executions.values(), key=lambda p: (p[0], p[1].event_id))

        if signal is RiskSignal.REPEATED_QUERY_DENIED:
            threshold = policy.denied_repeat_threshold
            covered = _burst_members([w for w, _ in distinct], threshold, policy.denied_repeat_span)
            if covered:
                ids = tuple(distinct[i][1].event_id for i in sorted(covered))
                res = SignalResult(signal, SignalStatus.TRIGGERED, weight, weight, ids,
                                   f"{len(distinct)} denied queries in the window, at least {threshold} of them within "
                                   f"{int(policy.denied_repeat_span.total_seconds() // 60)} minutes (+{weight}).")
            else:
                if distinct:
                    explained.add(signal)  # explains why denials were seen but not counted as repeated
                res = SignalResult(signal, SignalStatus.NOT_TRIGGERED, weight, 0, (),
                                   f"{len(distinct)} denied queries in the window; fewer than {threshold} within "
                                   f"{int(policy.denied_repeat_span.total_seconds() // 60)} minutes, so not repeated.")
        elif distinct:
            ids = tuple(e.event_id for _, e in distinct)
            label = signal.value.replace("_", " ").lower()
            res = SignalResult(signal, SignalStatus.TRIGGERED, weight, weight, ids,
                               f"{len(distinct)} {label} event(s) in the window (counted once, +{weight}).")
        elif signal in BASELINE_SIGNALS and signal not in policy.evaluated_baseline_signals:
            res = SignalResult(signal, SignalStatus.NOT_EVALUATED, weight, 0, (),
                               "Not evaluated: no baseline detection is available, so no points are assigned.")
        else:
            res = SignalResult(signal, SignalStatus.NOT_TRIGGERED, weight, 0, (), "No matching events in the window.")
        if res.status is not SignalStatus.NOT_TRIGGERED:
            explained.add(signal)
        results.append(res)

    score = total_score(r.contribution for r in results)
    order = {e.event_id: (w, e.event_id) for w, e in unique}
    contributing = sorted({i for r in results for i in r.event_ids}, key=lambda i: order[i])
    reasons = tuple(f"{r.signal.value}: {r.reason}" for r in results if r.signal in explained)
    return RiskAssessment(
        actor_id=actor_id,
        username=name,
        score=score,
        level=policy.level_for(score),
        window_start=window_start,
        window_end=window_end,
        total_eligible_events=len(eligible),
        unique_event_count=len(unique),
        signals=tuple(results),
        contributing_event_ids=tuple(contributing),
        reasons=reasons,
        policy_version=policy.version,
        calculated_at=window_end,
        policy=policy,
    )


__all__ = [
    "KNOWN_EVENT_TYPES",
    "RiskAssessment",
    "ScoredEvent",
    "SignalResult",
    "SignalStatus",
    "compute_assessment",
    "to_utc",
    "total_score",
]
