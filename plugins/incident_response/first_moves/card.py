"""Pack loading, alert parsing, the no-model card, the card validator, rendering.

Everything here is deterministic. The LLM proposes an assessment and a card;
this module decides what the analyst sees. Rules it enforces:

- A containment action is recommended only when the assessment is high
  confidence, the verdict and the evidence origin are ones the action's
  capability entry accepts, the target is identified, and the pack does not
  mark that target as protected. Approvals, permitted actions and budgets
  still apply.
- The evidence origin the model claims is capped by what code parsed: a WAF or
  sign-in alert cannot claim host-internal evidence unless the analyst pasted
  back a check result.
- Lower confidence leaves the containment state as it is: nothing new is
  contained and nothing already contained is released.
- Keyword matches route; they are not proof. They contain only through the
  optional contain-on-sight floor in policy.json.
- Tools, fields, actions and systems outside the pack are marked "not in prep".
"""

from __future__ import annotations

import copy
import fnmatch
import json
import re
from pathlib import Path
from typing import Any

PACK_FILES = ("tools.json", "systems.json", "contacts.json", "rules.json")
OPTIONAL_PACK_FILES = ("policy.json",)

STAGES = ("knock", "foothold", "reach", "spread", "unclear")
DECISIONS = ("contain_now", "check_first")
ORIGINS = ("host_internal", "network_observed", "externally_influenced")
ORIGIN_RANK = {"externally_influenced": 0, "network_observed": 1, "host_internal": 2}
TEMPO = ("consistent_with_automation", "not_consistent", "unknown")
VERDICTS = ("intrusion", "attack_attempt", "not_hostile", "unclear")
CONFIDENCE = ("high", "lower")

NOT_IN_PREP = "not in prep, verify"
HOST_ACTIONS = ("edr_isolate_host", "take_down_application")
MODEL_PROPOSED = "model-proposed, untested"
ANALYST_REPORTED = "analyst-reported, not run by First Moves"

POLICY_DEFAULTS: dict[str, Any] = {
    "contain_on_sight_floor": "off",
    "unknown_target": "contain_unless_protected",
    "block_duration_default": "24h",
}
POLICY_ENUMS = {
    "contain_on_sight_floor": ("off", "host_telemetry", "any_match"),
    "unknown_target": ("contain_unless_protected", "hold_for_lead", "allowlist_only"),
}

INTAKE_QUESTIONS = [
    "Is this system reachable from the internet?",
    "What does it run (OS, web server, runtime)?",
    "What does it talk to that holds sensitive data, and which servers of the same kind sit beside it?",
]

HANDOFF_DEFAULT = (
    "Run the check, then paste what you found with 'result'; the next card "
    "builds on this one. Open a case in the SOC assistant with this card as context."
)

_RELEASE = re.compile(
    r"\b(release|un-?isolate|restore|reconnect|lift|unblock|re-?enable)\b", re.I
)
_PERCENT = re.compile(r"\s*\(?\b\d{1,3}(?:\.\d+)?\s?%\)?")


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
        pack[name.removesuffix(".json")] = _read_json(path)
    policy = dict(POLICY_DEFAULTS)
    policy_path = pack_dir / "policy.json"
    if policy_path.is_file():
        policy.update(_read_json(policy_path))
        pack["_policy_file"] = str(policy_path)
    pack["policy"] = policy
    return pack


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PackError(f"{path} is not valid JSON: {exc}") from exc


def policy_value(pack: dict[str, Any], key: str) -> str:
    value = (pack.get("policy") or {}).get(key, POLICY_DEFAULTS[key])
    allowed = POLICY_ENUMS.get(key)
    if allowed and value not in allowed:
        return POLICY_DEFAULTS[key]
    return value


def systems_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["system_id"]: s for s in pack["systems"].get("systems", [])}


def rules_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["rule_id"]: r for r in pack["rules"].get("rows", [])}


def query_tools_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t["tool_id"]: t for t in pack["tools"].get("query_tools", [])}


def actions(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return pack["tools"].get("actions", {})


def action_scope(action_id: str, action: dict[str, Any]) -> str:
    if action.get("scope"):
        return action["scope"]
    return "host" if action_id in HOST_ACTIONS else "other"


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
    for name in ("systems", "rules", "tools", "contacts", "policy"):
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
        if not a.get("accepted_evidence"):
            gaps.append(
                f"action {action_id}: no accepted_evidence; only host-internal "
                "evidence will justify it"
            )
        for origin in a.get("accepted_evidence", []):
            if origin not in ORIGINS:
                gaps.append(
                    f"action {action_id}: accepted_evidence {origin} is not one of "
                    f"{', '.join(ORIGINS)}"
                )
        if not a.get("stops"):
            gaps.append(f"action {action_id}: no 'stops'; say what it prevents")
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
        dnd = s.get("do_not_disrupt")
        if dnd and not dnd.get("reason"):
            gaps.append(f"system {sid}: do_not_disrupt has no reason")
    for n, entry in enumerate(pack["systems"].get("protected", []), 1):
        label = entry.get("match") or f"entry {n}"
        if not entry.get("reason"):
            gaps.append(f"protected {label}: no reason; the analyst will ask why")
        if not entry.get("blocks"):
            gaps.append(f'protected {label}: no blocks list (use ["*"] for all)')
    if not any(s.get("crown_jewel") for s in systems.values()):
        gaps.append(
            "systems: no crown jewel marked; look-elsewhere checks will be empty"
        )
    for key, allowed in POLICY_ENUMS.items():
        value = (pack.get("policy") or {}).get(key)
        if value is not None and value not in allowed:
            gaps.append(
                f"policy {key}: '{value}' is not one of {', '.join(allowed)}; "
                f"using {POLICY_DEFAULTS[key]}"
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
                f"rule {rid}: contain_now on a non host_internal signal never acts as a floor"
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
# Deterministic parsing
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

    A routing clue, not evidence: an outsider can put any of these words in a
    request. Ordering: more keyword hits first, then host_internal contain_now
    rows, then table order.
    """
    low = text.lower()
    scored = []
    for index, rule in enumerate(pack["rules"].get("rows", [])):
        hits = sum(1 for k in rule.get("match_keywords", []) if k.lower() in low)
        if hits:
            scored.append((rule, hits, contain_on_sight(rule), index))
    scored.sort(key=lambda t: (-t[1], not t[2], t[3]))
    return [(r, h) for r, h, _, _ in scored]


def contain_on_sight(rule: dict[str, Any] | None) -> bool:
    return bool(
        rule
        and rule.get("default_decision") == "contain_now"
        and rule.get("signal_origin") == "host_internal"
    )


_HOST_FIELD = re.compile(
    r"(?:device|host|computer|server)(?:_?name)?[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9][\w.-]{1,62})",
    re.IGNORECASE,
)
_HOST_PROSE = re.compile(
    r"\b(?:to|on|at)\s+([A-Za-z][A-Za-z0-9]*-[A-Za-z0-9-]*[A-Za-z0-9])\b"
)
_ACCOUNT_FIELD = re.compile(
    r"(?:account(?:_?name)?|user(?:_?name)?|DBUSERNAME|upn)[\"']?\s*[:=]\s*[\"']?([\w.@\\$-]{2,64})",
    re.IGNORECASE,
)
_PROCESS_FIELD = re.compile(
    r"(?:ParentProcess|FileName|InitiatingProcessFileName|process(?:_?name)?|image)[\"']?\s*[:=]\s*[\"']?([\w./\\:-]{2,80})",
    re.IGNORECASE,
)
_PROCESS_WORDS = re.compile(
    r"\b([\w-]+\.exe|php-fpm|w3wp|apache2|httpd|nginx|sqlservr|powershell|pwsh|/bin/sh|bash)\b",
    re.IGNORECASE,
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SOURCE_LINE = re.compile(
    r"^\s*\"?(?:source|product|provider(?:name)?|service_?source|detection_?source|detected by)\"?\s*[:=]\s*\"?([^\"\n]+)",
    re.IGNORECASE | re.MULTILINE,
)
SOURCE_PATTERNS = (
    (
        "edr",
        r"defender for endpoint|\bmde\b|crowdstrike|falcon|sentinelone|carbon black|sysmon|auditd|\bedr\b|elastic defend|cortex xdr",
    ),
    ("waf", r"\bwaf\b|\bf5\b|big-?ip|modsecurity|cloudflare|akamai|imperva|front door"),
    (
        "identity",
        r"entra|azure ad|okta|identity protection|sign-?ins?\b|\b4625\b|\b4771\b",
    ),
    ("firewall", r"firewall|palo alto|fortigate|check ?point"),
    ("ids", r"suricata|snort|zeek|\bids\b|\bips\b|network detection"),
    ("email", r"defender for office|proofpoint|mimecast|phish"),
    ("web_log", r"access\.log|access log|iis log"),
)
SOURCE_ORIGIN = {
    "edr": "host_internal",
    "waf": "externally_influenced",
    "identity": "externally_influenced",
    "web_log": "externally_influenced",
    "email": "externally_influenced",
    "firewall": "network_observed",
    "ids": "network_observed",
}
_HOST_SHAPE = re.compile(
    r"parent ?process|created by|spawned|processcommandline|command ?line|initiating ?process|scheduled task|crontab|registry",
    re.IGNORECASE,
)
_REQUEST_SHAPE = re.compile(
    r"\b(?:get|post|put|head|delete)\s+/|http/\d|user[- ]agent|\brange\b|query string|\buri\b|\burl\b|request",
    re.IGNORECASE,
)


def _classify_source(text: str) -> str | None:
    low = text.lower()
    for kind, pattern in SOURCE_PATTERNS:
        if re.search(pattern, low):
            return kind
    return None


def _uniq(items: list[str], limit: int = 8) -> list[str]:
    out: list[str] = []
    for item in items:
        item = item.strip().strip("'\",;")
        if item and item not in out:
            out.append(item)
    return out[:limit]


def _glob_re(pattern: str) -> re.Pattern[str]:
    body = re.escape(pattern.lower()).replace(r"\*", r"[\w.-]*")
    return re.compile(rf"(?<![\w.-]){body}(?![\w-])")


def protected_entries(pack: dict[str, Any]) -> list[dict[str, Any]]:
    """Every do-not-disrupt designation, systems' own and the protected list."""
    entries = []
    for sid, s in systems_by_id(pack).items():
        dnd = s.get("do_not_disrupt")
        if dnd:
            entries.append(
                {
                    "kind": "system",
                    "match": sid,
                    "names": [sid, *s.get("hostnames", [])],
                    "blocks": dnd.get("blocks", ["*"]),
                    "reason": dnd.get("reason", ""),
                    "contact": dnd.get("contact") or s.get("owner"),
                }
            )
    for entry in pack["systems"].get("protected", []):
        entries.append(
            dict(
                entry, names=[entry.get("match", "")], blocks=entry.get("blocks", ["*"])
            )
        )
    return entries


def parse_alert(text: str, pack: dict[str, Any]) -> dict[str, Any]:
    """Facts code can read from the alert without a model."""
    labelled = _SOURCE_LINE.findall(text)
    source_label = labelled[0].strip()[:80] if labelled else None
    kind = _classify_source(" ".join(labelled)) if labelled else None
    inferred = False
    if kind is None:
        kind = _classify_source(text)
    if kind is None and _HOST_SHAPE.search(text) and not _REQUEST_SHAPE.search(text):
        kind, inferred = "edr", True
    hosts = [h for _, h in find_hosts(text, pack)]
    field_host = host_from_text(text)
    if field_host:
        hosts.append(field_host)
    hosts += _HOST_PROSE.findall(text)
    processes = _PROCESS_FIELD.findall(text) + _PROCESS_WORDS.findall(text)
    low = text.lower()
    hits = []
    for entry in protected_entries(pack):
        for name in entry["names"]:
            if name and _glob_re(name).search(low):
                hits.append(
                    {
                        "match": entry["match"],
                        "kind": entry.get("kind"),
                        "blocks": entry["blocks"],
                    }
                )
                break
    return {
        "source_kind": kind or "unknown",
        "source_label": source_label,
        "source_inferred": inferred,
        "origin_hint": SOURCE_ORIGIN.get(kind) if kind else None,
        "hosts": _uniq(hosts),
        "accounts": _uniq(_ACCOUNT_FIELD.findall(text)),
        "processes": _uniq(processes),
        "src_ips": _uniq(_IPV4.findall(text)),
        "protected_hits": hits,
    }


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
_SKIP_TITLE = re.compile(r"^(severity|priority|time|source|date)\s*[:=]", re.I)
TEMPO_CHECKS = {
    "knock": "Is the rate fixed per source (same interval, many sources)? A fixed rhythm across rotating sources is automation-consistent (untested)",
    "unclear": "Count distinct actions per 5 minutes from the same source or process; a steady high count is automation-consistent (untested)",
}
TEMPO_DEFAULT = "Distinct commands from the web runtime per 5 minutes (15 or more = automation-consistent, untested)"


def alert_summary(text: str) -> str:
    """A one-line title: a JSON alert's name field, else the first telling line."""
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
    first = None
    for line in stripped.splitlines():
        line = line.strip().strip('{},"')
        if len(line) <= 3:
            continue
        first = first or line
        if not _SKIP_TITLE.match(line):
            return re.sub(r"^(?:alert|title|name)\s*[:=]\s*", "", line, flags=re.I)[
                :200
            ]
    return first[:200] if first else "(empty alert)"


def host_from_text(text: str) -> str | None:
    """A hostname from a host/device field, for systems missing from the pack."""
    m = _HOST_FIELD.search(text)
    return m.group(1) if m else None


def _first_lines(text: str | None, limit: int = 240, lines: int = 3) -> str:
    """The opening lines of a pasted result, joined, so the finding is visible."""
    kept = [ln.strip() for ln in (text or "").splitlines() if ln.strip()][:lines]
    return " / ".join(kept)[:limit]


# ---------------------------------------------------------------------------
# The no-model card
# ---------------------------------------------------------------------------


def fallback_card(
    text: str,
    pack: dict[str, Any],
    reason: str,
    check_result: str | None = None,
) -> dict[str, Any]:
    """A card built from the pack alone. Keyword routing, never high confidence."""
    route_text = text + ("\n" + check_result if check_result else "")
    facts = parse_alert(text, pack)
    hosts = find_hosts(route_text, pack)
    matches = match_rules(route_text, pack)
    rule = matches[0][0] if matches else None
    sid, host = (
        hosts[0] if hosts else (None, facts["hosts"][0] if facts["hosts"] else None)
    )
    stage = rule.get("stage", "unclear") if rule else "unclear"
    origin = facts["origin_hint"] or (
        rule.get("signal_origin") if rule else "externally_influenced"
    )
    observations = []
    if rule:
        observations.append(
            f"Keyword routing points at {rule['rule_id']}: {rule.get('alert_class', '')}"
        )
    if facts["source_kind"] != "unknown":
        observations.append(
            f"Alert source read as {facts['source_kind']}"
            + (" (inferred from its fields)" if facts["source_inferred"] else "")
        )
    card: dict[str, Any] = {
        "alert_summary": alert_summary(text),
        "stage": stage,
        "matched_rule": rule["rule_id"] if rule else None,
        "signal_origin": origin,
        "system_id": sid,
        "host": host,
        "assessment": {
            "verdict": "unclear",
            "confidence": "lower",
            "observations": observations,
            "uncertainty": [
                "No model read this alert: keyword matches are routing clues, not proof"
            ],
            "evidence_origin": origin,
        },
        "decision": {
            "value": "check_first",
            "reason": (
                f"Run the check from {rule['rule_id']} before acting"
                if rule
                else "No pack rule matched the alert text"
            ),
        },
        "fastest_check": _check_from_rule(rule, host, pack) if rule else None,
        "containment": _rule_actions(rule, sid, host, pack) if rule else [],
        "next_moves": _next_moves_from_map(sid, pack),
        "tempo": {
            "assessment": "unknown",
            "tells": [],
            "check": TEMPO_CHECKS.get(stage, TEMPO_DEFAULT),
        },
        "look_elsewhere": None,
        "handoff": None,
    }
    card["_source"] = {"mode": "fallback", "reason": reason}
    return card


def _rule_actions(
    rule: dict[str, Any], sid: str | None, host: str | None, pack: dict[str, Any]
) -> list[dict[str, Any]]:
    aid = rule.get("action_id")
    if not aid or not (sid or host):
        return []
    if aid == "revoke_account" and sid:
        creds = _credential_targets(sid, pack, rule)
        if creds:
            return creds
    return [
        {"action_id": aid, "target": sid or host, "why": rule.get("alert_class", "")}
    ]


def _check_from_rule(
    rule: dict[str, Any], host: str | None = None, pack: dict[str, Any] | None = None
) -> dict[str, Any]:
    fc = rule.get("fastest_check") or {}
    query = fc.get("pseudo_query", "")
    if host:
        query = query.replace("<host>", host)
    label = rule.get("action_id") or "the rule's action"
    if pack and rule.get("action_id") in actions(pack):
        label = actions(pack)[rule["action_id"]].get("label", label)
    return {
        "question": fc.get("question", ""),
        "tool_id": fc.get("tool_id"),
        "query": query,
        "fields_used": list(fc.get("fields_used", [])),
        "threshold": fc.get("threshold", ""),
        "time_box_minutes": fc.get("time_box_minutes", 2),
        "source_tag": rule.get("source_tag", "untested"),
        "if_positive": (
            f"Threshold met: {rule.get('alert_class', 'the rule')} is confirmed on "
            f"the host; {label.lower()}, then investigate"
        ),
        "if_negative": (
            "Threshold not met: leave containment as it is and watch for the next "
            "alert from this source"
        ),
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


def _clean_list(value: Any, limit: int) -> tuple[list[str], bool]:
    """Bounded list of short strings, with any percentage figures removed."""
    if isinstance(value, str):
        value = [value]
    out, stripped = [], False
    for item in value or []:
        if not isinstance(item, str):
            continue
        cleaned = _PERCENT.sub("", item).strip()
        stripped = stripped or cleaned != item.strip()
        if cleaned:
            out.append(cleaned[:240])
    return out[:limit], stripped


def _normalise_assessment(card: dict[str, Any], notes: list[str]) -> dict[str, Any]:
    raw = card.get("assessment")
    if not isinstance(raw, dict):
        notes.append("model gave no assessment; treated as lower confidence")
        raw = {}
    verdict = raw.get("verdict")
    if verdict not in VERDICTS:
        verdict = "unclear"
    confidence = raw.get("confidence")
    if confidence not in CONFIDENCE:
        if confidence is not None:
            notes.append(
                f"confidence '{confidence}' is not high or lower; treated as lower"
            )
        confidence = "lower"
    observations, s1 = _clean_list(raw.get("observations"), 4)
    uncertainty, s2 = _clean_list(raw.get("uncertainty"), 3)
    if s1 or s2:
        notes.append("percentage figures removed: First Moves gives no probabilities")
    return {
        "verdict": verdict,
        "confidence": confidence,
        "observations": observations,
        "uncertainty": uncertainty,
        "evidence_origin": raw.get("evidence_origin") or card.get("signal_origin"),
    }


def _matches_name(pattern: str, names: list[str]) -> bool:
    pattern = pattern.lower()
    return any(fnmatch.fnmatchcase(n.lower(), pattern) for n in names if n)


def validate_card(
    card: dict[str, Any],
    alert_text: str,
    pack: dict[str, Any],
    *,
    check_result: str | None = None,
    contained: list[str] | None = None,
    prior_card: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return the card the analyst may see, and what was changed and why."""
    card = copy.deepcopy(card)
    notes: list[str] = []
    systems = systems_by_id(pack)
    rules = rules_by_id(pack)
    tools = query_tools_by_id(pack)
    acts = actions(pack)
    budget = pack["rules"].get("containment_budget", {})
    unknown_policy = policy_value(pack, "unknown_target")
    floor_policy = policy_value(pack, "contain_on_sight_floor")
    facts = facts or parse_alert(alert_text, pack)
    evidence_text = alert_text + ("\n" + check_result if check_result else "")
    contained = [c for c in (contained or []) if isinstance(c, str) and c.strip()]
    is_fallback = (card.get("_source") or {}).get("mode") == "fallback"
    card["facts"] = facts

    if card.get("stage") not in STAGES:
        card["stage"] = "unclear"

    # System and host: code finds hostnames itself and prefers its own match.
    found = find_hosts(evidence_text, pack)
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
        card["host"] = facts["hosts"][0] if facts["hosts"] else None
    if card["unknown_system"] and card.get("host"):
        card["needs_input"] = list(INTAKE_QUESTIONS)

    # Routing rule.
    rid = card.get("matched_rule")
    rule = rules.get(rid) if rid else None
    if rid and not rule:
        notes.append(f"rule '{rid}' is {NOT_IN_PREP}")
        card["matched_rule"] = None

    # Assessment, and the evidence origin capped by what code parsed.
    assessment = (
        _normalise_assessment(card, notes) if not is_fallback else card["assessment"]
    )
    claimed = assessment.get("evidence_origin")
    if claimed not in ORIGINS:
        claimed = "externally_influenced"
    if check_result:
        ceiling = ORIGIN_RANK["host_internal"]
    else:
        hint = facts.get("origin_hint")
        ceiling = ORIGIN_RANK[hint] if hint else ORIGIN_RANK["network_observed"]
        if rule and rule.get("signal_origin") in ORIGIN_RANK:
            ceiling = min(ceiling, ORIGIN_RANK[rule["signal_origin"]])
    origin = claimed
    if ORIGIN_RANK[claimed] > ceiling:
        origin = next(o for o, r in ORIGIN_RANK.items() if r == ceiling)
        notes.append(
            f"evidence origin lowered from {claimed} to {origin}: the alert source "
            f"is {facts['source_kind']}, which an outsider can influence"
            if facts.get("origin_hint") != "host_internal"
            else f"evidence origin lowered from {claimed} to {origin} by rule {rid}"
        )
    assessment["evidence_origin"] = origin
    card["signal_origin"] = origin
    card["assessment"] = assessment
    high = assessment["confidence"] == "high"

    decision = card.get("decision") or {}
    if not isinstance(decision, dict):
        decision = {"value": str(decision), "reason": ""}
    model_wanted_contain = decision.get("value") == "contain_now"

    # Fastest check.
    fc = card.get("fastest_check")
    if not fc and rule:
        fc = _check_from_rule(rule, card.get("host"), pack)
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

    # Containment. Each item must pass the capability gates.
    alert_hosts = {sid, card.get("host")} - {None}
    for f_sid, f_host in found:
        alert_hosts.update((f_sid, f_host))
    alert_hosts.update(facts["hosts"])
    if check_result:
        alert_hosts.update(parse_alert(check_result, pack)["hosts"])
    for s_id in list(alert_hosts):
        if s_id in systems:
            alert_hosts.update(systems[s_id].get("hostnames", []))
    alert_ips = set(_IPV4.findall(evidence_text))
    protections = protected_entries(pack)
    alert_processes = [p.lower() for p in facts["processes"]]

    contained_names: set[str] = set()
    for c in contained:
        contained_names.add(c)
        for s_id, s in systems.items():
            if c == s_id or c in s.get("hostnames", []):
                contained_names.update([s_id, *s.get("hostnames", [])])

    kept: list[dict[str, Any]] = []
    withheld: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    escalate: list[str] = []

    def _names_for(target: str) -> list[str]:
        if target in systems:
            return [target, *systems[target].get("hostnames", [])]
        return [target]

    def _protection(aid: str, target: str) -> dict[str, Any] | None:
        names = _names_for(target)
        for entry in protections:
            if "*" not in entry["blocks"] and aid not in entry["blocks"]:
                continue
            if entry.get("kind") == "process":
                if _matches_name(entry["match"], alert_processes):
                    return entry
                continue
            if any(_matches_name(n, names) for n in entry["names"]):
                return entry
        return None

    def _gate(item: dict[str, Any], floor: bool = False) -> None:
        aid, target = item.get("action_id"), item.get("target")
        why = str(item.get("why") or "")
        if not isinstance(target, str) or not target:
            notes.append(f"{aid}: no target given; not recommended")
            return
        if _RELEASE.search(str(aid)) or _RELEASE.search(why):
            notes.append(
                f"{aid} on {target} reads as a release; First Moves never recommends "
                "releasing containment"
            )
            return
        if aid not in acts:
            notes.append(f"action '{aid}' is {NOT_IN_PREP}; not recommended")
            return
        if target in contained_names:
            notes.append(f"{target} is already contained; keep it as it is")
            return
        act = acts[aid]
        scope = action_scope(aid, act)
        is_ip = bool(_IPV4.fullmatch(target))
        if scope in ("host", "application") and target not in alert_hosts:
            escalate.append(f"{aid} on {target} (not the host in the alert)")
            return
        if is_ip and target not in alert_ips:
            notes.append(f"{aid} on {target}: that address is not in the alert")
            return
        hit = _protection(aid, target)
        if hit:
            blocked.append(
                {
                    "action_id": aid,
                    "target": target,
                    "reason": hit.get("reason", ""),
                    "contact": hit.get("contact"),
                }
            )
            notes.append(
                f"{aid} on {target} blocked by the pack: {hit.get('reason', '')}"
            )
            return
        if not floor:
            verdicts = act.get("accepted_verdicts") or ["intrusion"]
            evidence = act.get("accepted_evidence") or ["host_internal"]
            missing = []
            if not high or assessment["verdict"] not in verdicts:
                missing.append(
                    "a high-confidence assessment of "
                    + " or ".join(v.replace("_", " ") for v in verdicts)
                )
            if origin not in evidence:
                missing.append(
                    " or ".join(e.replace("_", "-") for e in evidence)
                    + f" evidence (this card rests on {origin.replace('_', '-')} evidence)"
                )
            if missing:
                withheld.append(dict(item, needs="needs " + " and ".join(missing)))
                return
            item["capability_basis"] = act.get("criteria", "")
        system_target = target if target in systems else (sid if is_ip else None)
        if system_target is None:
            if unknown_policy == "hold_for_lead":
                escalate.append(
                    f"{aid} on {target} (not in prep; policy: hold for lead)"
                )
                return
            if unknown_policy == "allowlist_only":
                withheld.append(
                    dict(
                        item,
                        needs=f"{target} is not in prep and policy is allowlist only: "
                        "answer the intake questions and ask the owner",
                    )
                )
                return
            item["note"] = (
                f"target '{target}' is {NOT_IN_PREP}: contained because it is not "
                "marked protected; confirm the owner as you act"
            )
            notes.append(f"containment target '{target}' is {NOT_IN_PREP}")
        elif aid not in systems[system_target].get("permitted_actions", []):
            if unknown_policy == "allowlist_only":
                withheld.append(
                    dict(item, needs=f"'{aid}' is not on {system_target}'s allowlist")
                )
                return
            item["note"] = (
                f"'{aid}' is not a permitted action for {system_target} in prep; ask the owner"
            )
            notes.append(f"{aid} not permitted for {system_target} in prep")
        if aid == "block_source_ip" and not item.get("duration"):
            item["duration"] = act.get("default_duration") or policy_value(
                pack, "block_duration_default"
            )
        kept.append(item)

    for item in card.get("containment") or []:
        if isinstance(item, dict):
            _gate(dict(item))

    # Contain-on-sight floor (policy.json); off by default.
    floor_rule = rule if contain_on_sight(rule) else None
    if floor_rule is None:
        floor_rule = next(
            (r for r, _ in match_rules(evidence_text, pack) if contain_on_sight(r)),
            None,
        )
    floor_applies = floor_rule is not None and (
        floor_policy == "any_match"
        or (floor_policy == "host_telemetry" and facts["source_kind"] == "edr")
    )
    target_default = sid or card.get("host")
    if floor_applies and target_default:
        pairs = {(i["action_id"], i["target"]) for i in kept}
        added = False
        for item in _rule_actions(floor_rule, sid, card.get("host"), pack):
            if (item["action_id"], item["target"]) in pairs:
                continue
            item["why"] = f"pack floor {floor_rule['rule_id']}: {item.get('why', '')}"
            item["capability_basis"] = (
                f"pack contain-on-sight rule {floor_rule['rule_id']} (automatable)"
            )
            before = len(kept)
            _gate(item, floor=True)
            if len(kept) > before:
                added = True
                withheld[:] = [
                    w
                    for w in withheld
                    if (w.get("action_id"), w.get("target"))
                    != (item["action_id"], item["target"])
                ]
        if added:
            notes.append(
                f"pack floor {floor_rule['rule_id']} raised the card to contain "
                f"(policy {floor_policy})"
                + (
                    ""
                    if high
                    else f"; the assessment was {assessment['confidence']} confidence"
                )
            )
    elif floor_rule is not None and not kept:
        notes.append(
            f"pack rule {floor_rule['rule_id']} is contain-on-sight; the floor is "
            f"{floor_policy}"
            + (" for this source" if floor_policy == "host_telemetry" else "")
            + f", so the {assessment['confidence']}-confidence assessment decides"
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
        notes.append("held for the incident lead: " + "; ".join(escalate))
    card["containment"] = kept
    card["withheld"] = withheld
    card["blocked_by_pack"] = blocked
    card["escalate_to_incident_lead"] = escalate

    # Decision and state follow from what survived.
    edge_only = bool(kept) and all(
        action_scope(i["action_id"], acts.get(i["action_id"], {})) == "edge"
        for i in kept
    )
    contain = bool(kept) and not edge_only
    reason = str(decision.get("reason") or "").strip()
    if contain:
        if not model_wanted_contain:
            reason = (
                "Contained by "
                + ", ".join(
                    i.get("capability_basis", "") or i["action_id"] for i in kept
                )
                + ". "
                + reason
            ).strip()
        decision["value"] = "contain_now"
    else:
        if model_wanted_contain:
            why_not = [w["needs"] for w in withheld] + [
                f"{b['action_id']} blocked by the pack" for b in blocked
            ]
            reason = (
                "Not contained: "
                + ("; ".join(why_not) or "no usable action")
                + "."
                + (f" Model's reason: {reason}" if reason else "")
            )
            notes.append("contain now downgraded to check next")
        decision["value"] = "check_first"
    decision["reason"] = reason
    card["decision"] = decision
    card["state"] = {
        "contained": contained,
        "change": (
            "contain" if contain else ("edge_block" if edge_only else "unchanged")
        ),
    }

    step = 1
    prior_summary = None
    if isinstance(prior_card, dict):
        try:
            step = int((prior_card.get("branch") or {}).get("step") or 1) + 1
        except (TypeError, ValueError):
            step = 2
        prior_summary = (
            f"{prior_card.get('alert_summary', '')} -> "
            f"{(prior_card.get('decision') or {}).get('value', '?')}"
        )[:200]
    card["branch"] = {
        "step": step,
        "prior_summary": prior_summary,
        "check_result_summary": _first_lines(check_result) if check_result else None,
        "check_result_label": ANALYST_REPORTED if check_result else None,
    }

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
    if contain:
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

    if isinstance(fc, dict):
        if not fc.get("if_positive"):
            fc["if_positive"] = (
                "Contain: "
                + ", ".join(f"{w['action_id']} on {w['target']}" for w in withheld)
                if withheld
                else "The assessment firms up; paste the result for the next branch"
            )
        if not fc.get("if_negative"):
            fc["if_negative"] = (
                "Leave containment as it is; paste the result for the next branch"
            )

    tempo = card.get("tempo") or {}
    if tempo.get("assessment") not in TEMPO:
        tempo["assessment"] = "unknown"
    card["tempo"] = tempo
    if not card.get("handoff"):
        card["handoff"] = HANDOFF_DEFAULT
    card["policy"] = {
        "contain_on_sight_floor": floor_policy,
        "unknown_target": unknown_policy,
    }
    return card, notes


# ---------------------------------------------------------------------------
# Rendering for the TTY
# ---------------------------------------------------------------------------


def banner_for(card: dict[str, Any]) -> str:
    change = (card.get("state") or {}).get("change")
    if card["decision"]["value"] == "contain_now":
        return "CONTAIN, THEN INVESTIGATE"
    if change == "edge_block":
        return "CHECK NEXT + EDGE BLOCK"
    return "CHECK NEXT, CONTAINMENT UNCHANGED"


def _target_names(target: str, systems: dict[str, dict[str, Any]]) -> str:
    names = systems.get(target, {}).get("hostnames")
    return ", ".join(names) if names else str(target)


def render_card(card: dict[str, Any], notes: list[str], pack: dict[str, Any]) -> str:
    acts = actions(pack)
    systems = systems_by_id(pack)
    contacts = pack["contacts"]
    owners = contacts.get("owners", {})
    lead = contacts.get("incident_lead", {})
    lead_txt = (
        f"{lead.get('name', 'incident lead')} ({lead.get('how_to_reach', 'see rota')})"
    )
    width = 72
    out: list[str] = []
    bar = "=" * width

    decision = card["decision"]["value"]
    contain = decision == "contain_now"
    host = card.get("host") or card.get("system_id") or "unknown system"
    out.append(bar)
    out.append(
        f" FIRST MOVES  |  {banner_for(card)}  |  {host}  |  stage: {card.get('stage', 'unclear')}"
    )
    out.append(bar)
    src = card.get("_source", {})
    if src.get("mode") == "fallback":
        out.append(
            f" [pack rules only, no model: keyword routing, not proof. {src.get('reason', '')}]"
        )
    branch = card.get("branch") or {}
    if branch.get("step", 1) > 1:
        out.append(f" Branch {branch['step']}, after your check ({ANALYST_REPORTED}):")
        out.append(f"   {branch.get('check_result_summary') or ''}")
        if branch.get("prior_summary"):
            out.append(f"   Previous card: {branch['prior_summary']}")
    out.append(f" Alert: {card.get('alert_summary', '')}")
    facts = card.get("facts") or {}
    source = facts.get("source_kind", "unknown")
    if facts.get("source_inferred"):
        source += ", inferred"
    rule = card.get("matched_rule") or "none"
    label = facts.get("source_label")
    evidence = str(card.get("signal_origin")).replace("_", "-")
    if branch.get("check_result_summary"):
        evidence += " (with your check result)"
    out.append(
        f" Source: {f'{label} ({source})' if label else source}   "
        f"Evidence: {evidence}   Route: {rule}"
    )
    if card.get("needs_input"):
        out.append(" ! System not in prep. Answer these next (paste with 'result'):")
        for q in card.get("needs_input", []):
            out.append(f"     - {q}")

    a = card.get("assessment") or {}
    out.append("")
    out.append(
        f"1. INTRUSION?  {str(a.get('verdict', 'unclear')).replace('_', ' ')}, "
        f"{str(a.get('confidence', 'lower')).upper()} confidence"
    )
    for o in a.get("observations", []):
        out.append(f"   + {o}")
    for u in a.get("uncertainty", []):
        out.append(f"   ? {u}")
    out.append(f"   Decision: {card['decision'].get('reason', '')}")
    state = card.get("state") or {}
    if state.get("contained") and state.get("change") != "contain":
        out.append(
            f"   Containment state: unchanged. Keep {', '.join(state['contained'])} "
            "contained; nothing here justifies a release."
        )
    elif not contain:
        out.append("   Containment state: unchanged.")

    fc = card.get("fastest_check")
    out.append("")
    label = (
        "run after acting, supports a release review"
        if contain
        else "most likely to change the assessment"
    )
    out.append(
        f"2. NEXT CHECK, {label}; time box {fc.get('time_box_minutes', 2)} min"
        if fc
        else "2. NEXT CHECK: none in prep"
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
        if fc.get("if_positive"):
            out.append(f"   If positive: {fc['if_positive']}")
        if fc.get("if_negative"):
            out.append(f"   If negative: {fc['if_negative']}")
        for k in ("tool_note", "field_note"):
            if fc.get(k):
                out.append(f"   ! {fc[k]}")
        out.append("   Then paste what you found with: result")

    out.append("")
    out.append("3. CONTAIN NOW" if card.get("containment") else "3. CONTAINMENT")
    if not card.get("containment"):
        out.append("   Nothing to do now.")
    for item in card.get("containment", []):
        act = acts.get(item.get("action_id"), {})
        target = item.get("target")
        duration = f" for {item['duration']}" if item.get("duration") else ""
        out.append(
            f"   - {act.get('label', item.get('action_id'))}: {_target_names(target, systems)}{duration}"
        )
        if item.get("why"):
            out.append(f"     Why: {item['why']}")
        if item.get("capability_basis"):
            out.append(f"     Fits: {item['capability_basis']}")
        if act.get("stops"):
            out.append(f"     Stops: {act['stops']}")
        if item.get("note"):
            out.append(f"     ! {item['note']}")
        if act:
            approver = act.get("approver", "analyst")
            if approver != "analyst":
                out.append(f"     Approver: {approver}. CALL NOW: {lead_txt}")
            else:
                out.append("     Approver: you (analyst)")
            out.append(f"     Preserve first: {act.get('preserve_first', '')}")
            for n, step in enumerate(act.get("procedure", []), 1):
                out.append(f"       {n}. {step}")
    for b in card.get("blocked_by_pack", []):
        act = acts.get(b["action_id"], {})
        who = owners.get(b.get("contact") or "", {})
        call = (
            f", call {who.get('name')} ({who.get('how_to_reach', '')})"
            if who
            else (f", call {lead_txt}" if b.get("contact") == "incident_lead" else "")
        )
        out.append(
            f"   - DO NOT {act.get('label', b['action_id']).lower()}: "
            f"{_target_names(b['target'], systems)}. {b.get('reason', '')}{call}"
        )
    if card.get("withheld"):
        out.append("   If the check is positive:")
        for w in card["withheld"]:
            act = acts.get(w.get("action_id"), {})
            out.append(
                f"   - {act.get('label', w.get('action_id'))}: {_target_names(w.get('target'), systems)}"
            )
            out.append(f"     Not now: {w.get('needs', '')}")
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
    pol = card.get("policy") or {}
    if pol:
        out.append(
            f"Policy: floor {pol.get('contain_on_sight_floor')}, unknown targets "
            f"{str(pol.get('unknown_target')).replace('_', ' ')}"
        )
    if notes:
        out.append("")
        out.append("Validator notes:")
        for n in notes[:10]:
            out.append(f"   * {n}")
    out.append(bar)
    return "\n".join(out)
