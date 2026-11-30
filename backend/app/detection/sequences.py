"""Attack chains: a sequence of steps, in order, from the same address, account or host within a time window.

    {"steps": [{"label": "failed sign-ins", "count": 5, "when": {...}},
               {"label": "a successful sign-in", "when": {...}}],
     "window_minutes": 30, "group_by": "source_ip"}

Each step is a condition tree (as in custom.py) that must match `count` times (default 1) before the next step can
start. A step only counts events that come after the events of the step before. The whole chain must fit in the
window. One step alone is often routine; the same steps in this order, close together, usually are not.

Pure Python. The way a condition tree is tested is passed in, so this module does not depend on custom.py.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Callable

from app.domain import Detection, Event

MAX_STEPS = 6
MIN_STEPS = 2
MAX_STEP_COUNT = 1000
SEQUENCE_GROUP_BY = ("source_ip", "username", "host")
MAX_LABEL_LENGTH = 80


def find_chain(events: list[Event], steps: list[dict], window: timedelta,
               matcher: Callable[[dict, Event], bool], anchor_ids: set) -> list[list[Event]] | None:
    """The earliest complete chain that contains at least one anchor (a newly ingested) event, as one list of events
    per step, or None. `events` must be sorted by time."""
    n = len(events)
    for start in range(n):
        if not matcher(steps[0]["when"], events[start]):
            continue
        stage, taken = 0, [[] for _ in steps]
        for e in events[start:]:
            if e.timestamp - events[start].timestamp > window:
                break
            if matcher(steps[stage]["when"], e):
                taken[stage].append(e)
                if len(taken[stage]) >= steps[stage].get("count", 1):
                    stage += 1
                    if stage == len(steps):
                        break
        if stage == len(steps) and any(e.id in anchor_ids for part in taken for e in part):
            return taken
    return None


def _group_key(event: Event, group_by: str) -> str | None:
    return getattr(event, group_by, None) or None


def evaluate_sequence(rule_id: str, steps: list[dict], window_minutes: int, group_by: str,
                      new_events: list[Event], history, event_types, matcher, *, severity, label: str,
                      description: str) -> list[Detection]:
    """Look for the chain around the newly ingested events, one group (address, account or host) at a time."""
    window = timedelta(minutes=window_minutes)
    relevant = lambda e: any(matcher(s["when"], e) for s in steps)  # noqa: E731
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in new_events:
        key = _group_key(e, group_by)
        if key is not None and relevant(e):
            groups[key].append(e)
    out: list[Detection] = []
    for value, fresh in groups.items():
        lo, hi = min(e.timestamp for e in fresh) - window, max(e.timestamp for e in fresh)
        scope = {group_by: value} if group_by in ("source_ip", "username") else {}
        seen = history.events_in_window(event_types, lo, hi, **scope)
        seen = [e for e in seen if _group_key(e, group_by) == value and relevant(e)]
        seen.sort(key=lambda e: (e.timestamp, e.id or 0))
        parts = find_chain(seen, steps, window, matcher, {e.id for e in fresh})
        if parts is None:
            continue
        chain = [e for part in parts for e in part]
        ip = value if group_by == "source_ip" else next((e.source_ip for e in chain if e.source_ip), None)
        user = value if group_by == "username" else next((e.username for e in chain if e.username), None)
        started, ended = min(e.timestamp for e in chain), max(e.timestamp for e in chain)
        minutes = max(1, round((ended - started).total_seconds() / 60))
        story = " -> ".join((f"{len(p)}x " if len(p) > 1 else "") + (s.get("label") or f"step {i + 1}")
                            for i, (s, p) in enumerate(zip(steps, parts)))
        detection = Detection(
            rule_id=rule_id, rule_name=label, severity=severity,
            description=f"{description.rstrip('. ')}. Sequence: {story}, within {minutes} minute"
                        f"{'' if minutes == 1 else 's'} ({len(chain)} events).",
            events=chain, source_ip=ip, username=user, occurrences=len(chain), window_minutes=window_minutes,
            key=f"{rule_id}|{group_by}:{value}|{started.isoformat(timespec='minutes')}")
        out.append(detection)
    return out
