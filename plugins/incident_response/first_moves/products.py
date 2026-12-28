"""Product records: published tables, fields and example queries.

products/<product_id>.json holds what a vendor publishes about one product. The
pack says which products the organisation has and which systems each one covers.
Nothing here decides a containment action; it only helps the check be runnable.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

PRODUCTS_DIR = Path(__file__).resolve().parent / "products"
STALE_DAYS = 90
RESULT_FROM = ("host", "identity", "network")
MODEL_TOOL_KEYS = ("tool_id", "name", "kind", "query_language", "query_notes")
_PRODUCT_ID = re.compile(r"[a-z0-9_]+")
_WHEN = re.compile(
    r"(?<!\d)(\d{4}-\d\d-\d\d)(?:[T ]|\s+time=\"?)(\d\d:\d\d(?::\d\d)?)"
    r"(?:\.\d+)?\s?(Z|UTC\b|[+-]\d\d:?\d\d)?"
)


def load_product(product_id: str, folders: list[Path]) -> dict[str, Any]:
    """One product record; a site's own copy beside its pack wins."""
    if not _PRODUCT_ID.fullmatch(product_id):
        raise ValueError(f"'{product_id}' is not a product id")
    for folder in folders:
        path = folder / f"{product_id}.json"
        if path.is_file():
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict) or not isinstance(
                record.get("tables"), list
            ):
                raise ValueError(f"{path} has no tables list")
            return record
    raise ValueError(f"no product record named '{product_id}'")


def resolve(pack: dict[str, Any], pack_dir: Path) -> None:
    """Fill each query tool that names a product. The pack's own values win."""
    folders = [pack_dir / "products", PRODUCTS_DIR]
    out = []
    for tool in pack["tools"].get("query_tools") or []:
        product_id = tool.get("product")
        if product_id:
            try:
                tool = {**load_product(str(product_id), folders), **tool}
            except (OSError, ValueError) as exc:
                tool = {"tables": [], **tool, "_product_error": str(exc)}
        out.append(tool)
    pack["tools"]["query_tools"] = out


def _tools(pack: dict[str, Any]) -> list[dict[str, Any]]:
    return pack["tools"].get("query_tools") or []


def _systems(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["system_id"]: s for s in pack["systems"].get("systems", [])}


def source_tools(pack: dict[str, Any], labels: str) -> list[str]:
    """Tools whose product wrote or holds the alert, by its source and tables."""
    low = labels.lower()
    return [
        t["tool_id"]
        for t in _tools(pack)
        if any(
            re.search(rf"(?<![\w-]){re.escape(str(m).lower())}(?![\w-])", low)
            for m in t.get("alert_match") or []
        )
    ]


def tools_for(
    pack: dict[str, Any], system_ids: list[str], labels: str
) -> list[str] | None:
    """Tool ids worth sending for this alert, best first; None when unknown.

    The systems named, then the first tool of each system they hold credentials for. An endpoint
    product that raised the alert replaces another the pack lists for that system.
    """
    systems = _systems(pack)
    if not any("query_tools" in s for s in systems.values()):
        return None
    kinds = {t["tool_id"]: t.get("kind") for t in _tools(pack)}
    own: list[str] = []
    for sid in system_ids:
        own += systems.get(sid, {}).get("query_tools") or []
    linked: list[str] = []
    for sid in system_ids:
        for link in systems.get(sid, {}).get("talks_to", []):
            if link.get("credentials_on_host"):
                there = systems.get(link["system_id"], {}).get("query_tools") or []
                linked += there[:1]
    raised = source_tools(pack, labels)
    if own:
        # A shared console such as Splunk matches several tools: keep the system's.
        endpoint = any(kinds.get(t) == "edr" for t in own)
        raised = [
            t for t in raised if t in own or (endpoint and kinds.get(t) == "edr")
        ]
    if any(kinds.get(t) == "edr" and t not in own for t in raised):
        own = [t for t in own if kinds.get(t) != "edr"]
    found = [t for t in dict.fromkeys(raised + own + linked) if t in kinds]
    return found or None


def search_window(text: str, now: datetime) -> dict[str, str]:
    """Start an hour before the first event and end now, in each tool's format."""
    times, zoned = [], False
    for day, clock, zone in _WHEN.findall(text):
        clock = clock if clock.count(":") == 2 else clock + ":00"
        offset = "+00:00" if zone in ("", "Z", "UTC") else zone
        try:
            times.append(datetime.fromisoformat(f"{day}T{clock}{offset}"))
        except ValueError:
            continue
        zoned = zoned or bool(zone)
    if not times:
        return {}
    last = max(times)
    recent = [t for t in times if t >= last - timedelta(days=1)]
    start = (min(recent) - timedelta(hours=1 if zoned else 14)).astimezone(UTC)
    end = max(now, last).astimezone(UTC)
    return {
        "start": f"{start:%Y-%m-%dT%H:%M:%SZ}",
        "end": f"{end:%Y-%m-%dT%H:%M:%SZ}",
        "start_epoch": str(int(start.timestamp())),
        "end_epoch": str(int(end.timestamp())),
    }


def fill(query: str, values: dict[str, str | None]) -> str:
    for key, value in values.items():
        if value:
            query = query.replace(f"<{key}>", value)
    return query


def for_model(
    tools: list[dict[str, Any]], window: dict[str, str]
) -> list[dict[str, Any]]:
    """What the model needs to write a query: no sources, dates or long lists."""
    out = []
    for tool in tools:
        if not tool.get("product"):
            out.append(tool)
            continue
        entry = {k: tool[k] for k in MODEL_TOOL_KEYS if tool.get(k)}
        if entry.get("query_notes"):
            entry["query_notes"] = fill(entry["query_notes"], window)
        entry["tables"] = [
            {k: t[k] for k in ("name", "fields", "notes") if t.get(k)}
            for t in tool.get("tables", [])
        ]
        entry["examples"] = [
            {"question": e["question"], "query": fill(e["query"], window)}
            for e in tool.get("examples", [])
        ]
        out.append(entry)
    return out


def localise_check(
    check: dict[str, Any], pack: dict[str, Any], tool_ids: list[str] | None
) -> dict[str, Any]:
    """The same question asked in a product that covers this system.

    The rule's own query stays when its tool is one of them, or nothing answers it.
    """
    if not tool_ids or check.get("tool_id") in tool_ids:
        return check
    question = check.get("question_id")
    by_id = {t["tool_id"]: t for t in _tools(pack)}
    for tool_id in tool_ids:
        for example in by_id.get(tool_id, {}).get("examples") or []:
            if question and example.get("question_id") == question:
                out = copy.deepcopy(check)
                out.update(
                    tool_id=tool_id,
                    pseudo_query=example["query"],
                    fields_used=list(example.get("fields_used", [])),
                )
                return out
    return check


def result_from(check: dict[str, Any], pack: dict[str, Any], system_id: Any) -> str | None:
    """Who recorded what a check reads: host, identity or network; None if unclear."""
    tools = {t["tool_id"]: t for t in _tools(pack)}
    chosen = tools.get(check.get("tool_id"))
    own = _systems(pack).get(system_id, {}).get("query_tools") or []
    text = f"{check.get('query') or ''}\n{check.get('question') or ''}".lower()
    searched = [chosen] if chosen else list(tools.values())
    tables = [
        t
        for tool in searched
        for t in tool.get("tables") or []
        if re.search(rf"(?<!\w){re.escape(str(t.get('name', '')).lower())}(?!\w)", text)
    ]
    if not tables:
        fallback = [chosen] if chosen else [tools[t] for t in own if t in tools]
        tables = [t for tool in fallback for t in tool.get("tables") or []]
    found = {t.get("result_from") for t in tables}
    kind = found.pop() if len(found) == 1 else None
    return kind if kind in RESULT_FROM else None


def known_field(tool: dict[str, Any], name: str) -> bool:
    known: set[str] = set()
    for table in tool.get("tables", []):
        known.update(table.get("fields", []))
        known.update(table.get("more_fields", []))
    return name in known or name.split(".")[0] in known


def _day(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def age_days(tool: dict[str, Any], now: datetime) -> int | None:
    reviewed = _day(tool.get("reviewed"))
    return (now.date() - reviewed).days if reviewed else None


def schema_note(
    tool: dict[str, Any], fields: list[str], now: datetime
) -> str | None:
    """Where the names in a query come from, and whether this site has run them."""
    if not tool.get("product") or not tool.get("tables"):
        return None
    tested = _day(tool.get("tested_here"))
    text = f"Names from {tool.get('basis', 'vendor documentation')}, "
    text += f"reviewed {tool['reviewed']}" if tool.get("reviewed") else "not reviewed yet"
    text += f"; tested here on {tested}" if tested else "; not tested here yet"
    age = age_days(tool, now)
    if age is not None and age > STALE_DAYS:
        text += f". STALE: {age} days old, still usable, due a review"
    unsure = sorted(
        {f for t in tool["tables"] for f in t.get("unconfirmed", [])} & set(fields)
    )
    if unsure:
        text += f". No public page confirms: {', '.join(unsure)}"
    return text


def check(pack: dict[str, Any], now: datetime) -> list[str]:
    """Gaps in the product records and in which system uses which tool."""
    gaps: list[str] = []
    tools = {t["tool_id"]: t for t in _tools(pack)}
    untested = []
    for tool_id, tool in tools.items():
        if tool.get("_product_error"):
            gaps.append(f"query tool {tool_id}: {tool['_product_error']}")
            continue
        if not tool.get("product"):
            continue
        age = age_days(tool, now)
        if age is None:
            gaps.append(f"query tool {tool_id}: product record has no reviewed date")
        elif age > STALE_DAYS:
            gaps.append(
                f"query tool {tool_id}: product record is stale ({age} days since "
                "review); still used. Run scripts/refresh_product_schemas.py"
            )
        if not _day(tool.get("tested_here")):
            untested.append(tool_id)
    if untested:
        gaps.append(
            "query tools never tested here: "
            f"{', '.join(untested)}. Run one example query in each, then set "
            "tested_here to that date in tools.json"
        )
    systems = _systems(pack)
    if any("query_tools" in s for s in systems.values()):
        for sid, system in systems.items():
            listed = system.get("query_tools") or []
            if not listed:
                gaps.append(f"system {sid}: no query_tools, so no log to search")
            for tool_id in listed:
                if tool_id not in tools:
                    gaps.append(
                        f"system {sid}: query tool {tool_id} is not in tools.json"
                    )
    return gaps
