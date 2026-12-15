"""Pack loading, the deterministic fallback card, the card validator, rendering.

Everything here is deterministic. The LLM may only propose a card; this module
decides what the analyst sees. Rules it enforces (incident assist design 3, 5.3,
5.4):

- Only a pack rule whose signal origin is host_internal may say contain now.
- The LLM may add caution but never remove it: a host_internal contain_now rule
  stays contain_now even if the model says check first.
- Tools, fields, actions, systems and hosts must exist in the pack; anything
  else is kept but marked "not in prep".
- A card may not isolate every member of a peer group, nor exceed the
  per-card containment budget; the excess goes to the incident lead.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

PACK_FILES = ("tools.json", "systems.json", "contacts.json", "rules.json")

STAGES = ("knock", "foothold", "reach", "spread", "unclear")
DECISIONS = ("contain_now", "check_first")
ORIGINS = ("host_internal", "network_observed", "externally_influenced")
TEMPO = ("consistent_with_automation", "not_consistent", "unknown")

NOT_IN_PREP = "not in prep, verify"
HOST_ACTIONS = ("edr_isolate_host", "take_down_application")
MODEL_PROPOSED = "model-proposed, untested"

INTAKE_QUESTIONS = [
    "Is this system reachable from the internet?",
    "What does it run (OS, web server, runtime)?",
    "What does it talk to that holds sensitive data, and which servers of the same kind sit beside it?",
]

HANDOFF_DEFAULT = (
    "Open a case in the SOC assistant and paste this card as context; "
    "paste each check result back here with 'alert'."
)


# ---------------------------------------------------------------------------
# Pack
# ---------------------------------------------------------------------------


class PackError(ValueError):
    """The pack is missing a file or is not valid JSON."""


def load_pack(pack_dir: Path) -> dict[str, Any]:
    pack: dict[str, Any] = {"_dir": str(pack_dir)}
    for name in PACK_FILES:
        path = pack_dir / name
        if not path.is_file():
            raise PackError(f"pack file missing: {path}")
        try:
            pack[name.removesuffix(".json")] = json.loads(
                path.read_text(encoding="utf-8")
            )
        except json.JSONDecodeError as exc:
            raise PackError(f"{path} is not valid JSON: {exc}") from exc
    return pack


def systems_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["system_id"]: s for s in pack["systems"].get("systems", [])}


def rules_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["rule_id"]: r for r in pack["rules"].get("rows", [])}


def query_tools_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t["tool_id"]: t for t in pack["tools"].get("query_tools", [])}


def actions(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return pack["tools"].get("actions", {})


def tool_fields(tool: dict[str, Any]) -> set[str]:
    return {f for table in tool.get("tables", []) for f in table.get("fields", [])}


def compact_pack_text(pack: dict[str, Any]) -> str:
    """The pack as the model sees it: no _about notes, no indentation."""

    def strip(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items() if not k.startswith("_")}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    parts = []
    for name in ("systems", "rules", "tools", "contacts"):
        parts.append(
            f"## {name}\n{json.dumps(strip(pack[name]), separators=(',', ':'))}"
        )
    return "\n\n".join(parts)


def check_pack(pack: dict[str, Any]) -> list[str]:
    """Gaps an organisation should close before an incident."""
    gaps: list[str] = []
    acts = actions(pack)
    tools = query_tools_by_id(pack)
    systems = systems_by_id(pack)
    owners = pack["contacts"].get("owners", {})
    if not pack["contacts"].get("incident_lead"):
        gaps.append("contacts: no incident_lead")
    for action_id, a in acts.items():
        if not a.get("procedure"):
            gaps.append(f"action {action_id}: no procedure steps")
        if not a.get("approver"):
            gaps.append(f"action {action_id}: no approver")
    for sid, s in systems.items():
        if not s.get("hostnames"):
            gaps.append(f"system {sid}: no hostnames, alerts cannot be matched to it")
        if not s.get("permitted_actions"):
            gaps.append(f"system {sid}: no permitted containment action")
        for a in s.get("permitted_actions", []):
            if a not in acts:
                gaps.append(
                    f"system {sid}: permitted action {a} is not defined in tools.json"
                )
        for link in s.get("talks_to", []):
            if link.get("system_id") not in systems:
                gaps.append(
                    f"system {sid}: talks_to {link.get('system_id')} is not a known system"
                )
        if s.get("owner") and s["owner"] not in owners:
            gaps.append(f"system {sid}: owner {s['owner']} not in contacts")
    if not any(s.get("crown_jewel") for s in systems.values()):
        gaps.append(
            "systems: no crown jewel marked; look-elsewhere checks will be empty"
        )
    for rid, r in rules_by_id(pack).items():
        if r.get("signal_origin") not in ORIGINS:
            gaps.append(
                f"rule {rid}: signal_origin must be one of {', '.join(ORIGINS)}"
            )
        if (
            r.get("default_decision") == "contain_now"
            and r.get("signal_origin") != "host_internal"
        ):
            gaps.append(
                f"rule {rid}: contain_now on a non host_internal signal will be downgraded"
            )
        if r.get("action_id") and r["action_id"] not in acts:
            gaps.append(
                f"rule {rid}: action {r['action_id']} is not defined in tools.json"
            )
        check = r.get("fastest_check") or {}
        tid = check.get("tool_id")
        if tid and tid not in tools:
            gaps.append(f"rule {rid}: check tool {tid} is not in query_tools")
        elif tid:
            unknown = set(check.get("fields_used", [])) - tool_fields(tools[tid])
            if unknown:
                gaps.append(
                    f"rule {rid}: fields not known for {tid}: {', '.join(sorted(unknown))}"
                )
        elif not tid:
            gaps.append(f"rule {rid}: fastest check names no query tool (tool-neutral)")
    return gaps


# ---------------------------------------------------------------------------
# Deterministic matching
# ---------------------------------------------------------------------------


def find_hosts(text: str, pack: dict[str, Any]) -> list[tuple[str, str]]:
    """(system_id, hostname) for every pack hostname named in the text."""
    found = []
    low = text.lower()
    for sid, s in systems_by_id(pack).items():
        for host in s.get("hostnames", []):
            if re.search(rf"(?<![\w.-]){re.escape(host.lower())}(?![\w-])", low):
                found.append((sid, host))
    return found


def match_rules(text: str, pack: dict[str, Any]) -> list[tuple[dict[str, Any], int]]:
    """Rules whose keywords appear in the text, best first.

    Ordering: more keyword hits first, then host_internal contain_now rows, then
    table order. Keyword matching is crude on purpose; it is the floor the
    analyst gets when the model is unavailable.
    """
    low = text.lower()
    scored = []
    for index, rule in enumerate(pack["rules"].get("rows", [])):
        hits = sum(1 for k in rule.get("match_keywords", []) if k.lower() in low)
        if hits:
            strong = (
                rule.get("default_decision") == "contain_now"
                and rule.get("signal_origin") == "host_internal"
            )
            scored.append((rule, hits, strong, index))
    scored.sort(key=lambda t: (-t[1], not t[2], t[3]))
    return [(r, h) for r, h, _, _ in scored]


_HOST_FIELD = re.compile(
    r"(?:device|host|computer|server)(?:_?name)?[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9][\w.-]{1,62})",
    re.IGNORECASE,
)
_TITLE_KEYS = (
    "AlertName",
    "alertName",
    "title",
    "Title",
    "name",
    "Name",
    "rule_name",
    "signature",
)
TEMPO_CHECKS = {
    "knock": "Is the rate fixed per source (same interval, many sources)? A fixed rhythm across rotating sources is automation-consistent (untested)",
    "unclear": "Count distinct actions per 5 minutes from the same source or process; a steady high count is automation-consistent (untested)",
}
TEMPO_DEFAULT = "Distinct commands from the web runtime per 5 minutes (15 or more = automation-consistent, untested)"


def alert_summary(text: str) -> str:
    """A one-line title: a JSON alert's name field, else the first real line."""
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for key in _TITLE_KEYS:
                if isinstance(obj.get(key), str) and obj[key].strip():
                    return obj[key].strip()[:200]
    for line in stripped.splitlines():
        line = line.strip().strip('{},"')
        if len(line) > 3:
            return line[:200]
    return "(empty alert)"


def host_from_text(text: str) -> str | None:
    """A hostname from a host/device field, for systems missing from the pack."""
    m = _HOST_FIELD.search(text)
    return m.group(1) if m else None


def fallback_card(text: str, pack: dict[str, Any], reason: str) -> dict[str, Any]:
    """A card built from the pack alone, no model."""
    hosts = find_hosts(text, pack)
    matches = match_rules(text, pack)
    rule = matches[0][0] if matches else None
    sid, host = hosts[0] if hosts else (None, host_from_text(text))
    stage = rule.get("stage", "unclear") if rule else "unclear"
    card: dict[str, Any] = {
        "alert_summary": alert_summary(text),
        "stage": stage,
        "matched_rule": rule["rule_id"] if rule else None,
        "signal_origin": rule.get("signal_origin") if rule else "externally_influenced",
        "system_id": sid,
        "host": host,
        "decision": {
            "value": (
                rule.get("default_decision", "check_first") if rule else "check_first"
            ),
            "reason": (
                rule.get("basis") if rule else "No pack rule matched the alert text"
            ),
        },
        "fastest_check": _check_from_rule(rule, host) if rule else None,
        "containment": (
            [
                {
                    "action_id": rule["action_id"],
                    "target": sid or host,
                    "why": rule.get("alert_class", ""),
                }
            ]
            if rule
            and rule.get("action_id")
            and (sid or host)
            and rule.get("action_id") != "block_source_ip"
            else []
        ),
        "next_moves": _next_moves_from_map(sid, pack),
        "tempo": {
            "assessment": "unknown",
            "tells": [],
            "check": TEMPO_CHECKS.get(stage, TEMPO_DEFAULT),
        },
        "look_elsewhere": None,
        "handoff": None,
    }
    if rule and rule.get("action_id") == "revoke_account" and sid:
        card["containment"] = (
            _credential_targets(sid, pack, rule) or card["containment"]
        )
    card["_source"] = {"mode": "fallback", "reason": reason}
    return card


def _check_from_rule(rule: dict[str, Any], host: str | None = None) -> dict[str, Any]:
    fc = rule.get("fastest_check") or {}
    query = fc.get("pseudo_query", "")
    if host:
        query = query.replace("<host>", host)
    return {
        "question": fc.get("question", ""),
        "tool_id": fc.get("tool_id"),
        "query": query,
        "fields_used": list(fc.get("fields_used", [])),
        "threshold": fc.get("threshold", ""),
        "time_box_minutes": fc.get("time_box_minutes", 2),
        "source_tag": rule.get("source_tag", "untested"),
    }


def _credential_targets(
    sid: str, pack: dict[str, Any], rule: dict[str, Any]
) -> list[dict[str, Any]]:
    systems = systems_by_id(pack)
    out = []
    for link in systems.get(sid, {}).get("talks_to", []):
        if link.get("credentials_on_host"):
            out.append(
                {
                    "action_id": "revoke_account",
                    "target": link["system_id"],
                    "why": f"Credentials for {link['system_id']} are readable on {sid}: {link.get('via', '')}",
                }
            )
    return out


def _next_moves_from_map(sid: str | None, pack: dict[str, Any]) -> list[dict[str, Any]]:
    if not sid:
        return []
    systems = systems_by_id(pack)
    me = systems.get(sid, {})
    moves = []
    for link in me.get("talks_to", []):
        target = link.get("system_id")
        cred = link.get("credentials_on_host")
        moves.append(
            {
                "target_system": target,
                "how": (
                    f"credentials read from {sid}, then {link.get('via', 'its flow')}"
                    if cred
                    else f"over {link.get('via', 'its flow')}"
                ),
                "time_range": "minutes" if cred else "minutes to tens of minutes",
                "source_tag": "repo-claim",
            }
        )
    group = me.get("peer_group")
    if group:
        for other_id, other in systems.items():
            if other_id != sid and other.get("peer_group") == group:
                moves.append(
                    {
                        "target_system": other_id,
                        "how": "same stack beside this host; reuse of whatever worked here",
                        "time_range": "minutes to tens of minutes",
                        "source_tag": "repo-claim",
                    }
                )
    return moves[:4]


# ---------------------------------------------------------------------------
# Parsing the model's reply
# ---------------------------------------------------------------------------


def parse_card(text: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if not text or not text.strip():
        return None, "empty reply"
    body = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", body, re.DOTALL)
    if fence:
        body = fence.group(1).strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        return None, "no JSON object in reply"
    try:
        obj = json.loads(body[start : end + 1])
    except json.JSONDecodeError as exc:
        return None, f"reply is not valid JSON ({exc.msg})"
    if not isinstance(obj, dict):
        return None, "reply JSON is not an object"
    return obj, None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate_card(
    card: dict[str, Any], alert_text: str, pack: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """Return the card the analyst may see, and what was changed and why."""
    card = copy.deepcopy(card)
    notes: list[str] = []
    systems = systems_by_id(pack)
    rules = rules_by_id(pack)
    tools = query_tools_by_id(pack)
    acts = actions(pack)
    budget = pack["rules"].get("containment_budget", {})

    if card.get("stage") not in STAGES:
        card["stage"] = "unclear"

    # System and host: code finds hostnames itself and prefers its own match.
    found = find_hosts(alert_text, pack)
    sid = card.get("system_id")
    if sid and sid not in systems:
        notes.append(f"system '{sid}' is {NOT_IN_PREP}")
        card["system_id"] = sid = None
    if not sid and found:
        sid, host = found[0]
        card["system_id"], card["host"] = sid, host
        notes.append(f"system resolved from hostname in the alert: {host} -> {sid}")
    elif sid and found and sid not in {f[0] for f in found}:
        notes.append(
            f"model chose {sid} but the alert names {found[0][1]} ({found[0][0]}); verify the target"
        )
    card["unknown_system"] = sid is None
    if card["unknown_system"] and not card.get("host"):
        card["host"] = host_from_text(alert_text)
    if card["unknown_system"]:
        card["needs_input"] = list(INTAKE_QUESTIONS)

    # Rule and decision.
    rid = card.get("matched_rule")
    rule = rules.get(rid) if rid else None
    if rid and not rule:
        notes.append(f"rule '{rid}' is {NOT_IN_PREP}; decision treated as check first")
        card["matched_rule"] = None
    if rule:
        if card.get("signal_origin") != rule.get("signal_origin"):
            card["signal_origin"] = rule.get("signal_origin")
    elif card.get("signal_origin") not in ORIGINS:
        card["signal_origin"] = "externally_influenced"

    decision = card.get("decision") or {}
    if not isinstance(decision, dict):
        decision = {"value": str(decision), "reason": ""}
    value = decision.get("value")
    rule_contains = bool(
        rule
        and rule.get("default_decision") == "contain_now"
        and rule.get("signal_origin") == "host_internal"
    )
    if value == "contain_now" and not rule_contains:
        decision["value"] = "check_first"
        decision["reason"] = (
            "Downgraded: contain now needs a pack rule on host-internal evidence. "
            + (decision.get("reason") or "")
        ).strip()
        notes.append(
            "contain now downgraded to check first (no host-internal pack rule)"
        )
    elif value != "contain_now" and rule_contains:
        decision["value"] = "contain_now"
        decision["reason"] = (
            f"Pack rule {rule['rule_id']} says contain now on host-internal evidence; "
            "the model may not lower it. " + (decision.get("reason") or "")
        ).strip()
        notes.append(
            f"check first raised to contain now by pack rule {rule['rule_id']}"
        )
    elif value not in DECISIONS:
        decision["value"] = "check_first"
    card["decision"] = decision

    keyword = match_rules(alert_text, pack)
    if keyword:
        top = keyword[0][0]
        if (
            top["rule_id"] != card.get("matched_rule")
            and top.get("default_decision") == "contain_now"
            and top.get("signal_origin") == "host_internal"
            and card["decision"]["value"] != "contain_now"
        ):
            notes.append(
                f"keyword match suggests {top['rule_id']} ({top['alert_class']}), "
                "which is contain now; check the alert against it"
            )

    # Fastest check.
    fc = card.get("fastest_check")
    if not fc and rule:
        fc = _check_from_rule(rule, card.get("host"))
    if isinstance(fc, dict):
        tid = fc.get("tool_id")
        if tid and tid not in tools:
            fc["tool_note"] = f"tool '{tid}' is {NOT_IN_PREP}"
            notes.append(f"check tool '{tid}' is {NOT_IN_PREP}")
        elif tid:
            unknown = sorted(set(fc.get("fields_used") or []) - tool_fields(tools[tid]))
            if unknown:
                fc["field_note"] = f"fields {NOT_IN_PREP}: {', '.join(unknown)}"
                notes.append(
                    f"check uses fields not in prep for {tid}: {', '.join(unknown)}"
                )
        if not tid and not str(fc.get("query") or "").strip():
            fc["tool_note"] = f"no tool or query given for this check; {NOT_IN_PREP}"
            notes.append(f"fastest check has no tool or query ({NOT_IN_PREP})")
        if not fc.get("source_tag"):
            fc["source_tag"] = MODEL_PROPOSED
        try:
            fc["time_box_minutes"] = int(fc.get("time_box_minutes") or 2)
        except (TypeError, ValueError):
            fc["time_box_minutes"] = 2
        fc["execution_status"] = "rendered_not_executed"
    card["fastest_check"] = fc

    # Containment actions. A host-level action may only name a host the alert
    # names; any other host is the incident lead's call, not a first move.
    escalate: list[str] = []
    sid_now, host_now = card.get("system_id"), card.get("host")
    alert_hosts = {sid_now, host_now} - {None}
    for f_sid, f_host in found:
        alert_hosts.update((f_sid, f_host))
    for s_id in list(alert_hosts):
        if s_id in systems:
            alert_hosts.update(systems[s_id].get("hostnames", []))

    def _check_item(item: dict[str, Any]) -> None:
        aid, target = item.get("action_id"), item.get("target")
        if aid not in acts:
            item["note"] = f"action '{aid}' is {NOT_IN_PREP}"
            notes.append(f"action '{aid}' is {NOT_IN_PREP}")
        elif target not in systems:
            item["note"] = (
                f"target '{target}' is {NOT_IN_PREP}: confirm the owner and that this "
                "action is allowed before acting"
            )
            notes.append(f"containment target '{target}' is {NOT_IN_PREP}")
        elif aid not in systems[target].get("permitted_actions", []):
            item["note"] = (
                f"'{aid}' is not a permitted action for {target} in prep; ask the owner"
            )
            notes.append(f"{aid} not permitted for {target} in prep")

    kept: list[dict[str, Any]] = []
    for item in card.get("containment") or []:
        if not isinstance(item, dict):
            continue
        aid, target = item.get("action_id"), item.get("target")
        if aid in HOST_ACTIONS and target not in alert_hosts:
            escalate.append(f"{aid} on {target} (not the host in the alert)")
            continue
        _check_item(item)
        kept.append(item)

    target_default = sid_now or host_now
    if (
        card["decision"]["value"] == "contain_now"
        and not kept
        and rule
        and rule.get("action_id")
        and target_default
    ):
        added: list[dict[str, Any]] = []
        if rule["action_id"] == "revoke_account" and sid_now:
            added = _credential_targets(sid_now, pack, rule)
        if not added:
            added = [
                {
                    "action_id": rule["action_id"],
                    "target": target_default,
                    "why": rule.get("alert_class", ""),
                }
            ]
        for item in added:
            _check_item(item)
            kept.append(item)
        notes.append(
            f"contain now with no usable action: added {rule['action_id']} from "
            f"pack rule {rule['rule_id']}"
        )

    max_actions = int(budget.get("max_containment_actions_per_card", 3))
    if budget.get("never_isolate_whole_peer_group", True):
        groups: dict[str, list[str]] = {}
        for s in systems.values():
            if s.get("peer_group"):
                groups.setdefault(s["peer_group"], []).append(s["system_id"])
        for group, members in groups.items():
            isolated = [
                i
                for i in kept
                if i.get("action_id") == "edr_isolate_host"
                and i.get("target") in members
            ]
            if len(members) > 1 and len(isolated) >= len(members):
                for extra in isolated[1:]:
                    kept.remove(extra)
                    escalate.append(
                        f"isolate {extra.get('target')} (whole {group} group)"
                    )
    while len(kept) > max_actions:
        extra = kept.pop()
        escalate.append(
            f"{extra.get('action_id')} on {extra.get('target')} (over the per-card budget)"
        )
    if escalate:
        notes.append(
            "held for the incident lead: " + "; ".join(escalate)
        )
    card["containment"] = kept
    card["escalate_to_incident_lead"] = escalate

    # Next moves.
    moves = []
    for m in (card.get("next_moves") or [])[:4]:
        if not isinstance(m, dict):
            continue
        t = m.get("target_system")
        if t and t not in systems:
            m["note"] = NOT_IN_PREP
        if not m.get("source_tag"):
            m["source_tag"] = MODEL_PROPOSED
        moves.append(m)
    if not moves:
        moves = _next_moves_from_map(sid, pack)
    card["next_moves"] = moves

    # Look elsewhere after any containment.
    if card["decision"]["value"] == "contain_now" or kept:
        involved = (
            {sid}
            | {i.get("target") for i in kept}
            | {m.get("target_system") for m in moves}
        )
        elsewhere = [
            s
            for s in systems.values()
            if s.get("crown_jewel") and s["system_id"] not in involved
        ]
        if not card.get("look_elsewhere") and elsewhere:
            s = elsewhere[0]
            card["look_elsewhere"] = (
                f"Check {s['name']} ({s['system_id']}) for unusual access in the last hour: "
                "containment is when a second front gets missed."
            )

    tempo = card.get("tempo") or {}
    if tempo.get("assessment") not in TEMPO:
        tempo["assessment"] = "unknown"
    card["tempo"] = tempo
    if not card.get("handoff"):
        card["handoff"] = HANDOFF_DEFAULT
    return card, notes


# ---------------------------------------------------------------------------
# Rendering for the TTY
# ---------------------------------------------------------------------------


def render_card(card: dict[str, Any], notes: list[str], pack: dict[str, Any]) -> str:
    acts = actions(pack)
    systems = systems_by_id(pack)
    contacts = pack["contacts"]
    lead = contacts.get("incident_lead", {})
    lead_txt = (
        f"{lead.get('name', 'incident lead')} ({lead.get('how_to_reach', 'see rota')})"
    )
    width = 72
    out: list[str] = []
    bar = "=" * width

    decision = card["decision"]["value"]
    host = card.get("host") or card.get("system_id") or "unknown system"
    banner = "CONTAIN NOW" if decision == "contain_now" else "CHECK FIRST"
    out.append(bar)
    out.append(
        f" FIRST MOVES  |  {banner}  |  {host}  |  stage: {card.get('stage', 'unclear')}"
    )
    out.append(bar)
    src = card.get("_source", {})
    if src.get("mode") == "fallback":
        out.append(f" [pack rules only, no model: {src.get('reason', '')}]")
    out.append(f" Alert: {card.get('alert_summary', '')}")
    rule = card.get("matched_rule") or "none"
    out.append(f" Rule: {rule}   Signal origin: {card.get('signal_origin')}")
    if card.get("unknown_system"):
        out.append(" ! System not in prep. Answer these next (paste with 'alert'):")
        for q in card.get("needs_input", []):
            out.append(f"     - {q}")

    out.append("")
    out.append(f"1. CONTAIN NOW?  {'YES' if decision == 'contain_now' else 'NOT YET'}")
    out.append(f"   {card['decision'].get('reason', '')}")

    fc = card.get("fastest_check")
    out.append("")
    label = (
        "run after acting, supports a release review"
        if decision == "contain_now"
        else "could change the decision"
    )
    out.append(
        f"2. FASTEST CHECK, {label}; time box {fc.get('time_box_minutes', 2)} min"
        if fc
        else "2. FASTEST CHECK: none in prep"
    )
    if fc:
        out.append(f"   Q: {fc.get('question', '')}")
        out.append(
            f"   In: {fc.get('tool_id') or 'no tool in prep, use whatever log answers the question'}  [{fc.get('execution_status')}]"
        )
        for line in str(fc.get("query", "")).splitlines() or [""]:
            out.append(f"     {line}")
        out.append(
            f"   Threshold: {fc.get('threshold', '')}  [{fc.get('source_tag')}, untested]"
        )
        for k in ("tool_note", "field_note"):
            if fc.get(k):
                out.append(f"   ! {fc[k]}")

    out.append("")
    out.append(
        "3. HOW TO CONTAIN"
        + ("" if decision == "contain_now" else " (if the check is met)")
    )
    if not card.get("containment"):
        out.append("   No containment action proposed.")
    for item in card.get("containment", []):
        a = acts.get(item.get("action_id"), {})
        target = item.get("target")
        tname = systems.get(target, {}).get("hostnames", [target])
        out.append(
            f"   - {a.get('label', item.get('action_id'))}: {', '.join(tname) if isinstance(tname, list) else tname}"
        )
        if item.get("why"):
            out.append(f"     Why: {item['why']}")
        if item.get("note"):
            out.append(f"     ! {item['note']}")
        if a:
            approver = a.get("approver", "analyst")
            if approver != "analyst":
                out.append(f"     Approver: {approver}. CALL NOW: {lead_txt}")
            else:
                out.append("     Approver: you (analyst)")
            out.append(f"     Preserve first: {a.get('preserve_first', '')}")
            for n, step in enumerate(a.get("procedure", []), 1):
                out.append(f"       {n}. {step}")
    for e in card.get("escalate_to_incident_lead", []):
        out.append(f"   - HELD for incident lead ({lead_txt}): {e}")

    out.append("")
    out.append("4. NEXT, AND HOW FAST")
    if not card.get("next_moves"):
        out.append("   Unknown without a system map.")
    for m in card.get("next_moves", []):
        note = f"  ! {m['note']}" if m.get("note") else ""
        out.append(
            f"   - {m.get('target_system')}: {m.get('how', '')}; {m.get('time_range', '')} [{m.get('source_tag')}]{note}"
        )
    if card.get("look_elsewhere"):
        out.append(f"   Look elsewhere: {card['look_elsewhere']}")

    out.append("")
    tempo = card.get("tempo", {})
    out.append(f"5. TEMPO: {tempo.get('assessment', 'unknown').replace('_', ' ')}")
    for t in tempo.get("tells", [])[:4]:
        out.append(f"   - {t}")
    if tempo.get("check"):
        out.append(f"   Check: {tempo['check']}")
    if tempo.get("family_hint"):
        out.append(
            f"   Family (low confidence, orders part 4 only): {tempo['family_hint']}"
        )

    out.append("")
    out.append(f"HANDOFF: {card.get('handoff')}")
    out.append(
        f"Authorised-test claims: {contacts.get('change_register', 'check the change register')}"
    )
    if notes:
        out.append("")
        out.append("Validator notes:")
        for n in notes[:10]:
            out.append(f"   * {n}")
    out.append(bar)
    return "\n".join(out)
