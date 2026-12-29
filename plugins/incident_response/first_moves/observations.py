"""Observation profiles: how late, and how completely, evidence can be seen.

An event happening does not mean anyone can query it yet. The optional pack file
observation_constraints.json records, per observation path, what is known about
logging, coverage and delay. This module reads it for other code:

    profiles(pack)  the usable profiles, every field present, unknown as None
    check(pack)     (invalid values, preparation gaps), both advisory
    response_gap(pack)  how many responses each collection option leaves time for
    annotate(card, ...)  what the delay means for the check on a finished card

First Moves does not use the profiles to assess or contain, and they are not sent
to the model. annotate runs after every decision on the card is made. Rules for anyone reading them:

- None means unknown. It is never zero; a real zero is 0.
- planning_seconds is a planning figure, not a maximum. Read basis and qualifier.
- Stages are not one serial pipeline. Do not add them together, and do not add a
  stage to event_to_queryable or event_to_alert_delivered, which are totals.
"""

from __future__ import annotations

import math
import re
from datetime import UTC, date, datetime, timedelta
from typing import Any

FILE_NAME = "observation_constraints.json"
KEY = "observation_constraints"
SCHEMA_VERSION = 1
STAGES = (
    "event_generation",
    "collection",
    "query_visibility",
    "detection_evaluation",
    "delivery",
    "event_to_queryable",
    "event_to_alert_delivered",
)
BASES = ("measured", "documented", "estimated", "unknown")
NEED_BASES = ("reported", "measured", "assumed")
LOGGING = ("enabled", "disabled", "unknown")
TEXT_FIELDS = (
    "source",
    "scope",
    "coverage_notes",
    "owner_contact",
    "evidence_reference",
)


def profiles(pack: dict[str, Any]) -> list[dict[str, Any]]:
    """Usable profiles in one shape. Invalid values read as unknown."""
    return _read(pack)[0]


def check(pack: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Values that are wrong, and facts still to collect. Neither blocks advice."""
    found, invalid = _read(pack)
    if pack.get(KEY) is None and not invalid:
        return [], [
            "no observation profiles; optional, they record how late evidence arrives"
        ]
    return invalid + _needs(pack, found)[2], _gaps(pack, found)


def response_gap(pack: dict[str, Any]) -> dict[str, Any] | None:
    """For each path and overall, the responses each option leaves time for.

    A response is in time when event_to_queryable_seconds plus the time to check
    and act is less than the time the attacker left. Shipped examples are used only
    while the pack has no profile of its own.
    """
    found, _ = _read(pack)
    needs, act, _ = _needs(pack, found)
    own = [p for p in found if not p["example"]]
    used = own or found
    paths = []
    for p in used:
        mine = [n for n in needs if n["profile_id"] == p["profile_id"]]
        if act is None or not mine or not p["options"]:
            continue
        rows = []
        for option in p["options"]:
            delay = option["event_to_queryable_seconds"]
            fits = [
                n["need_id"]
                for n in mine
                if delay is not None and delay + act < n["seconds_available"]
            ]
            rows.append({**option, "in_time": None if delay is None else fits})
        paths.append(
            {
                "profile_id": p["profile_id"],
                "needs": [n["need_id"] for n in mine],
                "options": rows,
            }
        )
    if not paths:
        return None
    reported = {n["need_id"] for n in needs if n["basis"] != "assumed"}
    return {
        "example": not own,
        "check_and_act_seconds": act,
        "paths": paths,
        "overall": _overall(paths, None),
        "overall_without_assumed_timing": _overall(paths, reported),
    }


_EVENT_TIME = re.compile(
    r"(?<!\d)(\d{4}-\d\d-\d\d)(?:[T ]|\s+time=\"?)(\d\d:\d\d(?::\d\d)?)"
    r"(?:\.\d+)?\s?(Z|[+-]\d\d:?\d\d)"
)


def annotate(
    card: dict[str, Any],
    pack: dict[str, Any],
    evidence: str,
    now: datetime,
    prior_card: dict[str, Any] | None = None,
) -> None:
    """Say on the check how late its evidence arrives. Changes no decision."""
    prior = (prior_card or {}).get("fastest_check")
    seen = prior.get("observation") if isinstance(prior, dict) else None
    until = seen.get("not_before") if isinstance(seen, dict) else None
    if isinstance(until, str) and isinstance(card.get("branch"), dict):
        try:
            early = now < datetime.fromisoformat(until)
        except (TypeError, ValueError):
            early = False
        if early:
            card["branch"]["early_check"] = (
                "You ran the last check before its evidence was due "
                f"({_clock(datetime.fromisoformat(until))}). If it found nothing, that "
                "proves nothing: run it again then"
            )
    check = card.get("fastest_check")
    if isinstance(check, dict) and check.get("result_from") != "org":
        check["observation"] = _visibility(card, check, pack, evidence, now)


def _visibility(
    card: dict[str, Any],
    check: dict[str, Any],
    pack: dict[str, Any],
    evidence: str,
    now: datetime,
) -> dict[str, Any]:
    profile = _path_for(card, check, pack)
    out: dict[str, Any] = {
        "state": "unknown",
        "profile_id": None,
        "delay_seconds": None,
        "basis": "unknown",
        "example": False,
        "not_before": None,
    }
    if profile is None:
        out["text"] = (
            "Delay: not recorded for this path. An empty result may only mean the "
            "evidence has not arrived"
        )
        return out
    total = profile["timing"]["event_to_queryable"]
    delay = total["planning_seconds"]
    out.update(
        profile_id=profile["profile_id"],
        delay_seconds=delay,
        basis=total["basis"],
        example=profile["example"],
    )
    path = profile["source"] or profile["profile_id"]
    tool_id = profile["query_destination"]["tool_id"]
    if tool_id and not check.get("tool_id"):
        path += f" in {tool_id}"
    sample = " [SAMPLE DATA, not your network]" if profile["example"] else ""
    if profile["logging_status"] == "disabled":
        out["state"] = "logging_off"
        out["text"] = (
            f"LOGGING IS OFF for {path}: this check will find nothing. Use another "
            f"source{sample}"
        )
        return out
    if delay is None:
        out["text"] = (
            f"Delay: nobody has timed {path}. An empty result may only mean the "
            f"evidence has not arrived{sample}"
        )
        return out
    basis = "no basis given" if total["basis"] == "unknown" else total["basis"]
    behind = f"about {_span(delay)} ({basis}) for {path}"
    try:
        wait = timedelta(seconds=delay)
        visible = now - wait
        latest = _latest_event(evidence, now)
        due = latest + wait if latest else None
    except OverflowError:
        out["text"] = f"Delay: {behind}. An empty result proves nothing{sample}"
        return out
    if due and now < due:
        out["state"] = "too_early"
        out["not_before"] = due.astimezone(UTC).isoformat()
        out["text"] = (
            f"TOO EARLY: evidence is delayed {behind}. The alert's latest event is due "
            f"{_clock(due)}, in {_span((due - now).total_seconds())}. An empty result "
            f"before then proves nothing, so run it again then{sample}"
        )
        return out
    out["state"] = "behind"
    out["text"] = (
        f"Delay: {behind}. An empty result says nothing about activity after "
        f"{_clock(visible)}"
        + (
            ""
            if latest
            else ". The times in the alert are later than this clock, so its events "
            "cannot be in the log yet. Check those times"
            if _event_times(evidence)
            else ". The alert gives no time with a zone, so check whether its own "
            "events are later than that"
        )
        + sample
    )
    return out


def _path_for(
    card: dict[str, Any], check: dict[str, Any], pack: dict[str, Any]
) -> dict[str, Any] | None:
    """The path a check reads. Where several fit, the slowest or least known."""
    found = profiles(pack)
    found = [p for p in found if not p["example"]] or found
    query = f"{check.get('query') or ''}\n{check.get('question') or ''}".lower()
    subjects = {card.get("system_id")}
    for system in pack["systems"].get("systems", []):
        names = [system.get("system_id"), *(system.get("hostnames") or [])]
        if any(
            re.search(rf"(?<![\w-]){re.escape(str(n).lower())}(?![\w-])", query)
            for n in names
            if n
        ):
            subjects.add(system.get("system_id"))
    tool_id = check.get("tool_id")
    if tool_id:
        found = [p for p in found if p["query_destination"]["tool_id"] == tool_id]
    named = [p for p in found if subjects & set(p["system_ids"])]
    fits = named or ([p for p in found if not p["system_ids"]] if tool_id else [])
    exact = [
        p
        for p in fits
        if p["query_destination"]["dataset"]
        and p["query_destination"]["dataset"].lower() in query
    ]

    def slowness(p: dict[str, Any]) -> float:
        seconds = p["timing"]["event_to_queryable"]["planning_seconds"]
        return math.inf if seconds is None else seconds

    return max(exact or fits, key=slowness, default=None)


def _latest_event(text: str, now: datetime) -> datetime | None:
    """The latest time in the evidence that carries a zone and is not in the future."""
    return max((at for at in _event_times(text) if at <= now), default=None)


def _event_times(text: str) -> list[datetime]:
    times = []
    for day, clock, zone in _EVENT_TIME.findall(text):
        try:
            at = datetime.fromisoformat(f"{day}T{clock}{zone}")
        except ValueError:
            continue
        times.append(at)
    return times


def _clock(at: datetime) -> str:
    return f"{at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def _span(seconds: float) -> str:
    if seconds < 90:
        return f"{math.ceil(seconds)} seconds"
    if seconds < 5400:
        return f"{math.ceil(seconds / 60)} minutes"
    return f"{math.ceil(seconds / 360) / 10:g} hours"


def _overall(paths: list[dict[str, Any]], only: set[str] | None) -> list[dict]:
    """Totals per option, over the paths that all offer it with a known delay.

    The first option listed is today's; "stalled" is what it leaves too late.
    """

    def keep(ids: list[str]) -> list[str]:
        return [i for i in ids if only is None or i in only]

    shared = [
        o["option_id"]
        for o in paths[0]["options"]
        if all(
            any(
                x["option_id"] == o["option_id"] and x["in_time"] is not None
                for x in p["options"]
            )
            for p in paths
        )
    ]
    total = sum(len(keep(p["needs"])) for p in paths)
    rows: list[dict[str, Any]] = []
    for oid in shared:
        fits = sum(
            len(keep(o["in_time"]))
            for p in paths
            for o in p["options"]
            if o["option_id"] == oid
        )
        first = rows[0]["in_time"] if rows else fits
        rows.append(
            {
                "option_id": oid,
                "total": total,
                "in_time": fits,
                "stalled_today": total - first,
                "unlocked": fits - first,
            }
        )
    return rows


def render_gap(gap: dict[str, Any]) -> list[str]:
    """The response gap as plain lines for check_pack."""
    out = ["", "Can we respond in time?"]
    if gap["example"]:
        out.append("  SAMPLE DATA: the delays and costs are invented, not yours")
    labels = {o["option_id"]: o["label"] for p in gap["paths"] for o in p["options"]}
    for row in gap["overall"]:
        line = f"  {labels[row['option_id']]}: {row['in_time']} of {row['total']}"
        if row["unlocked"]:
            share = round(100 * row["unlocked"] / row["stalled_today"])
            line += f", unlocks {row['unlocked']} of {row['stalled_today']} stalled"
            line += f" ({share}%)"
        out.append(line)
    out.append("  By path, in the same order:")
    for p in gap["paths"]:
        counts = [
            "?" if o["in_time"] is None else str(len(o["in_time"]))
            for o in p["options"]
        ]
        out.append(f"    {p['profile_id']}: {' > '.join(counts)} of {len(p['needs'])}")
    return out


def _needs(
    pack: dict[str, Any], found: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], float | None, list[str]]:
    """Usable response needs, the time to check and act, and what is wrong."""
    raw = pack.get(KEY)
    if not isinstance(raw, dict) or raw.get("schema_version") != SCHEMA_VERSION:
        return [], None, []
    invalid: list[str] = []
    act = raw.get("check_and_act_seconds")
    if act is not None and not _is_delay(act):
        invalid.append("check_and_act_seconds must be a number, 0 or more")
        act = None
    entries = raw.get("response_needs")
    if entries is not None and not isinstance(entries, list):
        return [], act, [*invalid, "response_needs must be a list"]
    known = {p["profile_id"] for p in found}
    needs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, entry in enumerate(entries or [], 1):
        entry = entry if isinstance(entry, dict) else {}
        nid, pid = entry.get("need_id"), entry.get("profile_id")
        label = f"response need {nid if isinstance(nid, str) else n}"
        if not isinstance(nid, str) or not nid or nid in seen:
            invalid.append(f"{label}: needs its own need_id; skipped")
        elif not isinstance(pid, str) or pid not in known:
            invalid.append(f"{label}: {pid} is not a profile_id; skipped")
        elif not _is_delay(entry.get("seconds_available")):
            invalid.append(f"{label}: seconds_available must be 0 or more; skipped")
        elif entry.get("basis") not in NEED_BASES:
            invalid.append(
                f"{label}: basis must be one of {', '.join(NEED_BASES)}; skipped"
            )
        else:
            seen.add(nid)
            needs.append(entry)
    return needs, act, invalid


def _read(pack: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    invalid: list[str] = []
    if pack.get("_observation_error"):
        return [], [str(pack["_observation_error"])]
    raw = pack.get(KEY)
    if raw is None:
        return [], []
    if not isinstance(raw, dict):
        return [], [f"{FILE_NAME} must be a JSON object"]
    version = raw.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        return [], [f"schema_version must be {SCHEMA_VERSION}; nothing was read"]
    entries = raw.get("profiles", [])
    if not isinstance(entries, list):
        return [], ["profiles must be a list"]
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            invalid.append(f"profile {n}: must be an object; skipped")
            continue
        pid = entry.get("profile_id")
        if not isinstance(pid, str) or not pid.strip():
            invalid.append(f"profile {n}: no profile_id; skipped")
            continue
        if pid in seen:
            invalid.append(f"profile {pid}: profile_id used twice; second one skipped")
            continue
        seen.add(pid)
        found.append(_normalise(pid, entry, pack, invalid))
    return found, invalid


def _normalise(
    pid: str, entry: dict[str, Any], pack: dict[str, Any], invalid: list[str]
) -> dict[str, Any]:
    def bad(what: str) -> None:
        invalid.append(f"profile {pid}: {what}")

    def text(holder: dict[str, Any], key: str, label: str) -> str | None:
        value = holder.get(key)
        if value is None or isinstance(value, str):
            return (value or "").strip() or None
        bad(f"{label} must be text")
        return None

    def texts(key: str) -> list[str]:
        value = entry.get(key)
        if value is None:
            return []
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return list(value)
        bad(f"{key} must be a list of text")
        return []

    out: dict[str, Any] = {"profile_id": pid, "example": entry.get("example") is True}
    for key in TEXT_FIELDS:
        out[key] = text(entry, key, key)

    destination = entry.get("query_destination")
    if destination is not None and not isinstance(destination, dict):
        bad("query_destination must be an object")
    destination = destination if isinstance(destination, dict) else {}
    out["query_destination"] = {
        key: text(destination, key, f"query_destination {key}")
        for key in ("tool_id", "dataset")
    }
    out["system_ids"] = texts("system_ids")
    out["operating_conditions"] = texts("operating_conditions")

    status = entry.get("logging_status", "unknown")
    if status not in LOGGING:
        bad(f"logging_status must be one of {', '.join(LOGGING)}")
        status = "unknown"
    out["logging_status"] = status

    reviewed = text(entry, "reviewed_at", "reviewed_at")
    if reviewed:
        try:
            date.fromisoformat(reviewed[:10])
        except ValueError:
            bad("reviewed_at must be a date such as 2026-12-28")
            reviewed = None
    out["reviewed_at"] = reviewed

    owners = pack.get("contacts", {}).get("owners") or {}
    out["owner"] = owners.get(out["owner_contact"]) if out["owner_contact"] else None

    timing = entry.get("timing")
    if timing is not None and not isinstance(timing, dict):
        bad("timing must be an object")
    timing = timing if isinstance(timing, dict) else {}
    for stage in timing:
        if stage not in STAGES and not str(stage).startswith("_"):
            bad(f"timing {stage} is not one of {', '.join(STAGES)}")
    setting = entry.get("current_setting")
    if setting is not None and not isinstance(setting, dict):
        bad("current_setting must be an object")
    out["current_setting"] = setting if isinstance(setting, dict) else None
    out["options"] = _options(entry.get("options"), bad, text)
    out["timing"] = {s: _delay(timing.get(s), s, bad, text) for s in STAGES}
    return out


def _options(value: Any, bad: Any, text: Any) -> list[dict[str, Any]]:
    """Ways to run this path, today's first."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(o, dict) for o in value):
        bad("options must be a list of objects, today's setting first")
        return []
    out: list[dict[str, Any]] = []
    for option in value:
        oid = option.get("option_id")
        if not isinstance(oid, str) or not oid or oid in {o["option_id"] for o in out}:
            bad("every option needs its own option_id")
            continue
        row: dict[str, Any] = {
            "option_id": oid,
            "label": text(option, "label", f"option {oid} label") or oid,
        }
        for key in ("event_to_queryable_seconds", "relative_cost"):
            number = option.get(key)
            if number is not None and not _is_delay(number):
                bad(f"option {oid}: {key} must be a number, 0 or more, or null")
                number = None
            row[key] = number
        row["basis"] = option.get("basis", "unknown")
        if row["basis"] not in BASES:
            bad(f"option {oid}: basis must be one of {', '.join(BASES)}")
            row["basis"] = "unknown"
        out.append(row)
    return out


def _delay(value: Any, stage: str, bad: Any, text: Any) -> dict[str, Any]:
    if value is not None and not isinstance(value, dict):
        bad(f"timing {stage} must be an object with planning_seconds and basis")
    value = value if isinstance(value, dict) else {}
    seconds = value.get("planning_seconds")
    if seconds is not None and not _is_delay(seconds):
        bad(f"timing {stage}: planning_seconds must be a number, 0 or more, or null")
        seconds = None
    basis = value.get("basis", "unknown")
    if basis not in BASES:
        bad(f"timing {stage}: basis must be one of {', '.join(BASES)}")
        basis = "unknown"
    return {
        "planning_seconds": seconds,
        "basis": basis,
        "qualifier": text(value, "qualifier", f"timing {stage} qualifier"),
        "notes": text(value, "notes", f"timing {stage} notes"),
    }


def _is_delay(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return value >= 0 and (isinstance(value, int) or math.isfinite(value))


def _gaps(pack: dict[str, Any], found: list[dict[str, Any]]) -> list[str]:
    gaps: list[str] = []
    tools = {t.get("tool_id") for t in pack["tools"].get("query_tools", [])}
    systems = {s.get("system_id") for s in pack["systems"].get("systems", [])}
    covered = set()
    examples = [p["profile_id"] for p in found if p["example"]]
    if examples:
        gaps.append(
            f"{len(examples)} shipped examples with invented values; replace or delete "
            f"them: {', '.join(examples)}"
        )
    for p in found:
        pid = p["profile_id"]
        if p["example"]:
            continue
        tool_id = p["query_destination"]["tool_id"]
        covered.add(tool_id)
        if not tool_id:
            gaps.append(f"profile {pid}: does not say where the evidence is queried")
        elif tool_id not in tools:
            gaps.append(f"profile {pid}: {tool_id} is not in query_tools")
        for sid in p["system_ids"]:
            if sid not in systems:
                gaps.append(f"profile {pid}: {sid} is not a known system")
        if p["logging_status"] == "unknown":
            gaps.append(f"profile {pid}: not known whether logging is enabled")
        total = p["timing"]["event_to_queryable"]["planning_seconds"]
        if total is None:
            gaps.append(
                f"profile {pid}: not known how long after an event it can be queried"
            )
        unsourced = [
            s
            for s, d in p["timing"].items()
            if d["planning_seconds"] is not None and d["basis"] == "unknown"
        ]
        if unsourced:
            gaps.append(
                f"profile {pid}: no basis given for {', '.join(unsourced)}; say "
                "measured, documented or estimated"
            )
        if not p["owner_contact"]:
            gaps.append(f"profile {pid}: no owner_contact who can confirm it")
        elif not p["owner"]:
            gaps.append(f"profile {pid}: owner {p['owner_contact']} not in contacts")
    missing = sorted(str(t) for t in tools - covered if t)
    if missing:
        gaps.append(f"no profile yet for query tools: {', '.join(missing)}")
    return gaps
