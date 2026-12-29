"""Pack loading, alert parsing, the no-model card, the card validator, rendering.

Everything here is deterministic. The LLM proposes an assessment and a card;
this module decides what the analyst sees. Rules it enforces:

- A containment action is recommended only when the assessment is high
  confidence, the verdict and the evidence origin are ones the action's
  capability entry accepts, the target is identified, and the pack does not
  mark that target as protected. Approvals, permitted actions and budgets
  still apply.
- The evidence origin the model claims is capped by what code parsed: a WAF or
  sign-in alert cannot claim host-internal evidence unless the analyst says a
  pasted check result came from the host.
- A revoke names one credential, never a whole system. A block names one
  external address the evidence identifies as the source.
- Advice must not lock the organisation out: an account is kept and its password
  or key changed, admin accounts carry a warning, and text that says to disable
  or delete an account is flagged.
- Lower confidence leaves the containment state as it is: nothing new is
  contained and nothing already contained is released.
- Keyword matches route; they are not proof. They contain only through the
  optional contain-on-sight floor in policy.json.
- Tools, fields, actions and systems outside the pack are marked "not in prep".
"""

from __future__ import annotations

import copy
import fnmatch
import importlib.util
import ipaddress
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


def _load_sibling(name: str):
    alias = f"first_moves_{name}"
    if alias in sys.modules:
        return sys.modules[alias]
    path = Path(__file__).resolve().parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


productlib = _load_sibling("products")
caselib = _load_sibling("case")

PACK_FILES = ("tools.json", "systems.json", "contacts.json", "rules.json")
OBSERVATION_FILE = "observation_constraints.json"
OBSERVATION_README = "observation_constraints.README.md"
OPTIONAL_PACK_FILES = ("policy.json", OBSERVATION_FILE, OBSERVATION_README)

STAGES = ("knock", "foothold", "reach", "spread", "unclear")
DECISIONS = ("contain_now", "check_first")
ORIGINS = (
    "host_internal",
    "network_observed",
    "identity_confirmed",
    "externally_influenced",
)
# identity_confirmed: the identity provider recorded a completed sign-in or admin
# change. It can support a revoke of that account, never a host action.
ORIGIN_RANK = {
    "externally_influenced": 0,
    "network_observed": 1,
    "identity_confirmed": 1,
    "host_internal": 2,
}
CHECK_SOURCES = {
    "host": "host_internal",
    "identity": "identity_confirmed",
    "network": "network_observed",
    "org": "externally_influenced",
}
RESULT_SOURCES = {
    "host": "the machine's own process, file or sensor records",
    "identity": "login, admin or cloud activity logs",
    "network": "firewall, VPN, web access or database logs",
    "org": "a person or a company record: change register, staff list, travel, owner",
}
_ASKS_PEOPLE = re.compile(
    r"\b(?:ask|call|contact|outreach|phone)\b|\bconfirm\b[^.]{0,30}\bwith\b|\bmanager\b|"
    r"\bchange (?:record|register|ticket)|\bticket\b|\btravel|\bservice desk\b|\bvendor\b",
    re.IGNORECASE,
)
TEMPO = ("consistent_with_automation", "not_consistent", "unknown")
VERDICTS = ("intrusion", "attack_attempt", "not_hostile", "unclear")
CONFIDENCE = ("high", "lower")

NOT_IN_PREP = "not in prep, verify"
HOST_ACTIONS = ("edr_isolate_host", "take_down_application")
# Appliances whose local accounts are kept by their own experts, not the SOC.
DEVICE_TYPES = ("network_device", "hypervisor", "ot_controller", "backup")
# What an action depends on, for packs that do not say.
ACTION_NEEDS = {
    "edge": "The traffic must pass through a network protection device the SOC can "
    "update, such as a layer 4-7 firewall, WAF or proxy. If it does not, as with most "
    "SaaS services, act on the account instead",
    "account": "Someone with rights in the system that owns the account must make the "
    "change",
    "host": "The host must run an EDR agent the SOC can command",
    "application": "The application's owner must have a way to stop it",
}
EMBEDDED_STEPS = (
    "Confirm with the SME: the rotation options, the alternate admin accounts, "
    "and what else uses this credential. Do not change it yourself",
    "Ask the SME to end its open sessions first, VPN tunnels included",
    "Do not wait for the reset: carry on with the other actions on this card",
    "Record who you spoke to, the time and what was agreed in the case",
)
MODEL_PROPOSED = "model-proposed, untested"
ANALYST_REPORTED = "analyst-reported, not run by First Moves"

POLICY_DEFAULTS: dict[str, Any] = {
    "contain_on_sight_floor": "off",
    "unknown_target": "contain_unless_protected",
    "disruptive_action_proof": "evidence",
    "ask_minutes": 15,
    "block_duration_default": "24h",
}
POLICY_ENUMS = {
    "contain_on_sight_floor": ("off", "host_telemetry", "any_match"),
    "unknown_target": ("contain_unless_protected", "hold_for_lead", "allowlist_only"),
    "disruptive_action_proof": ("evidence", "model_confidence"),
}
# What each setting trades, for the people who choose it.
POLICY_MEANING = {
    ("contain_on_sight_floor", "off"): "rules never act alone",
    ("contain_on_sight_floor", "host_telemetry"): "a rule can contain on host evidence "
    "even when the model is unsure",
    ("contain_on_sight_floor", "any_match"): "any keyword can contain, and an outsider "
    "can cause one",
    ("unknown_target", "contain_unless_protected"): "fast; a system nobody labelled can "
    "be contained once hostile activity is proven",
    ("unknown_target", "hold_for_lead"): "careful; the incident lead decides on every "
    "system nobody labelled, so it is slow when they are busy",
    ("unknown_target", "allowlist_only"): "strictest; only what an owner listed is contained",
    ("disruptive_action_proof", "evidence"): "isolation, takedown and resets wait for a "
    "line that shows an attacker, or for the owner's answer",
    ("disruptive_action_proof", "model_confidence"): "fast; the model's high confidence is "
    "enough, so harmless work can be interrupted",
}

INTAKE_QUESTIONS = [
    "Is this system reachable from the internet?",
    "What does it run (OS, web server, runtime)?",
    "What does it talk to that holds sensitive data, and which servers of the same kind sit beside it?",
]

HANDOFF_DEFAULT = (
    "Run the check, then paste what you found with 'result', as part 2 shows; "
    "the next card builds on this one. Open a case in the SOC assistant with this card as context."
)

_RELEASE_ACTION = re.compile(
    r"release|un-?_?isolate|restore|reconnect|lift|unblock|re-?_?enable", re.I
)
_RELEASE_REASON = re.compile(
    r"^\W*(?:release|un-?isolate|reconnect|lift|unblock|re-?enable)\s+"
    r"(?:it|this|the|host|isolation|containment)\b",
    re.I,
)
_ADMIN_NAME = re.compile(
    r"admin(?:istrator)?s?\d*$|^(?:admin|root$|sa$)|(?<![a-z])admin(?![a-z])", re.I
)
_ADMIN_ROLE = re.compile(
    r"super[ _-]?admin|administrator|global admin|domain admins|AdministratorAccess",
    re.I,
)
# Advice to take an account away, as opposed to changing its password or key.
_LOCKOUT_ADVICE = re.compile(
    r"(?<!not )(?<!never )\b(?:disable|delete|lock|suspend|deactivate)\b"
    r"(?=[^.;]{0,60}(?:\b(?:accounts?|users?|logins?)\b|admin))"
    r"|\bremove\s+(?:the\s+)?(?:[\w.@-]+\s+)?(?:accounts?|users?|logins?)\b",
    re.I,
)
# Taking an application offline is not a person's lockout, unless an account follows.
_APP_OBJECT = re.compile(
    r"\b(?:disable|delete|lock|suspend|deactivate)\s+"
    r"(?:(?:the|this|that|both|these|its|an?)\s+)?(?:[\w-]+\s+)?"
    r"(?:apps?|applications?|service principals?)\b"
    r"(?!['\u2019]|\s+(?:admin|accounts?\b|users?\b|logins?\b))"
    r"(?![^.;]{0,60}(?:,|\band\b|\bor\b)\s+(?:(?:the|its|all|any)\s+)?"
    r"(?:[\w.@-]+\s+)?(?:accounts?|users?|logins?|admins?)\b)",
    re.I,
)
_ATTACKER_MADE = re.compile(
    r"\battacker[- ](?:added|created|made)\s+(?:accounts?|users?|logins?)\b", re.I
)
_LOCKOUT_STEP = re.compile(r"^\W*(?:lock|disable|delete|suspend|remove)\b(?!\s+only\b)", re.I)
_ALERT_TIME = re.compile(
    r"(?<!\d)(\d{4}-\d\d-\d\d)(?:[T ]|\s+time=\"?)(\d\d:\d\d(?::\d\d)?)"
    r"(?:\.\d+)?\s?(Z|[+-]\d\d:?\d\d)?"
)
_LOOKBACK = re.compile(
    r"\bago\(\s*(\d{1,5})\s*([mhd])\s*\)|\bearliest\s*=\s*-(\d{1,5})([mhd])\b|"
    r"\bINTERVAL\s+'(\d{1,5})'\s+(MINUTE|HOUR|DAY)",
    re.I,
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
    productlib.resolve(pack, pack_dir)
    policy = dict(POLICY_DEFAULTS)
    policy_path = pack_dir / "policy.json"
    if policy_path.is_file():
        policy.update(_read_json(policy_path))
        pack["_policy_file"] = str(policy_path)
    pack["policy"] = policy
    chosen = _read_json(policy_path) if policy_path.is_file() else {}
    pack["_undecided"] = [k for k in ("unknown_target",) if k not in chosen]
    # Design input only: a broken file is reported by check_pack, never blocks a card.
    observation_path = pack_dir / OBSERVATION_FILE
    if observation_path.is_file():
        try:
            pack["observation_constraints"] = json.loads(
                observation_path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError, RecursionError) as exc:
            pack["_observation_error"] = f"{observation_path} cannot be read: {exc}"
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


def with_posture(
    pack: dict[str, Any], asked: str | None, now: datetime | None = None
) -> tuple[dict[str, Any], list[str]]:
    """The pack with the settings in force now, and what the analyst must know."""
    policy, notes = caselib.posture_policy(
        pack.get("policy") or {}, asked, now or datetime.now(UTC)
    )
    return dict(pack, policy=policy), notes


def calibration(pack: dict[str, Any]) -> list[str]:
    """Every response setting per posture, in words an owner can agree to."""
    policy = pack.get("policy") or {}
    postures = policy.get("postures")
    postures = postures if isinstance(postures, dict) else {}
    out = []
    for name in ["normal", *postures]:
        entry = postures.get(name) if name != "normal" else {}
        entry = entry if isinstance(entry, dict) else {}
        now_in = policy if name == "normal" else {**policy, **entry}
        about = f" ({entry['when']})" if entry.get("when") else ""
        out.append(f"  {name}{about}")
        for key in POLICY_ENUMS:
            value = policy_value({"policy": now_in}, key)
            undecided = key in pack.get("_undecided", []) and key not in entry
            out.append(
                f"    {key} = {value}: {POLICY_MEANING.get((key, value), '')}"
                + (". NOT DECIDED by your organisation yet" if undecided else "")
            )
        out.append(
            f"    ask_minutes = {ask_minutes({'policy': now_in})}: how long to wait for an "
            "employee or owner before the next decision"
        )
    return out


def ask_minutes(pack: dict[str, Any]) -> int:
    value = (pack.get("policy") or {}).get("ask_minutes")
    good = isinstance(value, int) and not isinstance(value, bool) and value > 0
    return value if good else POLICY_DEFAULTS["ask_minutes"]


def needs_proof(action_id: str, action: dict[str, Any]) -> bool:
    """Whether an action is hard enough to live with to need more than confidence."""
    level = action.get("disruption")
    if level in ("low", "medium", "high"):
        return level != "low"
    scope = action_scope(action_id, action)
    return scope in ("host", "application") or (
        scope == "account" and action.get("keeps_credential") is not True
    )


def pre_approved(system: dict[str, Any] | None) -> list[str]:
    entry = (system or {}).get("pre_approved")
    found = entry.get("actions") if isinstance(entry, dict) else None
    return found if isinstance(found, list) else []


def systems_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["system_id"]: s for s in pack["systems"].get("systems", [])}


def rules_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["rule_id"]: r for r in pack["rules"].get("rows", [])}


def query_tools_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t["tool_id"]: t for t in pack["tools"].get("query_tools", [])}


def actions(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return pack["tools"].get("actions", {})


MAPPABLE_ORIGINS = ("host_internal", "network_observed", "externally_influenced")


def alert_sources(pack: dict[str, Any]) -> list[dict[str, Any]]:
    """The site's own log sources and the evidence type each one gives."""
    return pack["tools"].get("alert_sources") or []


def has_local_accounts(system: dict[str, Any]) -> bool:
    """Whether accounts on it are usually its own, kept by the people who run it."""
    said = system.get("local_accounts")
    return said if isinstance(said, bool) else system.get("type") in DEVICE_TYPES


def disruption_option(
    pack: dict[str, Any], sid: str | None, action_id: str
) -> dict[str, Any]:
    """Whether an action is possible on a system, and through which control."""
    system = systems_by_id(pack).get(sid or "", {})
    stated = system.get("disruption")
    name = stated.get(action_id) if isinstance(stated, dict) else None
    if name == "none":
        return {"state": "none"}
    controls = pack["systems"].get("controls")
    control = controls.get(name) if isinstance(controls, dict) and name else None
    if not isinstance(control, dict):
        return {"state": "unknown"}
    action = actions(pack).get(action_id, {})
    soc = control.get("soc_can_change") is True
    return {
        "state": "available",
        "control": name,
        "name": control.get("name") or name,
        "layer": control.get("layer"),
        "soc_can_change": soc,
        "owner": control.get("owner") or system.get("owner"),
        "last_resort": control.get("last_resort") or None,
        "automation_candidate": (
            soc
            and not control.get("last_resort")
            and control.get("automatable") is True
            and action.get("reversible") is True
            and action.get("disruption") == "low"
            and not (action.get("scope") == "account" and has_local_accounts(system))
        ),
    }


def disruption_options(pack: dict[str, Any], sid: str | None) -> list[dict[str, Any]]:
    """Every action for a system, least disruptive first, protected ones marked."""
    own = [
        entry
        for entry in protected_entries(pack)
        if entry.get("kind") == "system" and entry["match"] == sid
    ]
    found = [
        dict(
            disruption_option(pack, sid, aid),
            action_id=aid,
            label=act.get("label", aid),
            protected=any("*" in e["blocks"] or aid in e["blocks"] for e in own),
        )
        for aid, act in actions(pack).items()
    ]
    order = ("low", "medium", "high")
    acts = actions(pack)
    return sorted(
        found,
        key=lambda o: (
            bool(o.get("last_resort")),
            order.index(acts[o["action_id"]].get("disruption"))
            if acts[o["action_id"]].get("disruption") in order
            else len(order),
        ),
    )


def options_for_prompt(pack: dict[str, Any], text: str) -> dict[str, Any]:
    """The disruption options of every system the evidence names."""
    out: dict[str, Any] = {}
    for sid, _ in find_hosts(text, pack):
        out[sid] = {
            o["action_id"]: (
                "protected, never"
                if o["protected"]
                else (
                    f"{o['name']}, "
                    + ("SOC can change" if o["soc_can_change"] else "owner must change")
                    + (
                        ". LAST RESORT, only after sessions were ended and the "
                        "credential reset"
                        if o.get("last_resort")
                        else ""
                    )
                    if o["state"] == "available"
                    else {"none": "not possible"}.get(o["state"], "not recorded")
                )
            )
            for o in disruption_options(pack, sid)
        }
    return out


def action_scope(action_id: str, action: dict[str, Any]) -> str:
    if action.get("scope"):
        return action["scope"]
    return "host" if action_id in HOST_ACTIONS else "other"


def tool_fields(tool: dict[str, Any]) -> set[str]:
    return {f for table in tool.get("tables", []) for f in table.get("fields", [])}


def tools_in_play(
    pack: dict[str, Any], text: str, prior_card: dict[str, Any] | None = None
) -> list[str] | None:
    """The query tools that cover the systems in this evidence; None if unknown."""
    sids = [sid for sid, _ in find_hosts(text, pack)]
    prior = prior_card.get("system_id") if isinstance(prior_card, dict) else None
    if isinstance(prior, str):
        sids.append(prior)
    obj = _json_alert(text)
    labels = _source_labels(text, obj)
    labels += [
        str(v) for d in _dicts(obj) for k, v in d.items() if _key(k) == "table"
    ]
    return productlib.tools_for(pack, list(dict.fromkeys(sids)), "\n".join(labels))


def compact_pack_text(
    pack: dict[str, Any],
    tool_ids: list[str] | None = None,
    window: dict[str, str] | None = None,
) -> str:
    """The pack as the model sees it: no _about notes, no indentation.

    With tool_ids, only those tools go in full and the rest by name, and a rule's
    check is written for the product that covers the system.
    """
    by_id = query_tools_by_id(pack)
    chosen = [by_id[t] for t in tool_ids] if tool_ids else list(by_id.values())
    tools = dict(pack["tools"], query_tools=productlib.for_model(chosen, window or {}))
    rest = [t for t in by_id if tool_ids and t not in tool_ids]
    if rest:
        tools["other_query_tools_for_other_systems"] = rest
    rows = []
    for rule in pack["rules"].get("rows", []):
        check = rule.get("fastest_check") or {}
        local = productlib.localise_check(check, pack, tool_ids)
        shown = {k: v for k, v in local.items() if k != "question_id"}
        shown["pseudo_query"] = productlib.fill(
            shown.get("pseudo_query") or "", window or {}
        )
        rows.append(dict(rule, fastest_check=shown))
    seen = dict(pack, tools=tools, rules=dict(pack["rules"], rows=rows))

    def strip(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items() if not k.startswith("_")}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    parts = []
    for name in ("systems", "rules", "tools", "contacts", "policy"):
        parts.append(
            f"## {name}\n{json.dumps(strip(seen[name]), separators=(',', ':'))}"
        )
    return "\n\n".join(parts)


def check_pack(pack: dict[str, Any], now: datetime | None = None) -> list[str]:
    """Gaps an organisation should close before an incident."""
    gaps: list[str] = productlib.check(pack, now or datetime.now(UTC))
    acts = actions(pack)
    tools = query_tools_by_id(pack)
    systems = systems_by_id(pack)
    owners = pack["contacts"].get("owners", {})
    if not pack["contacts"].get("incident_lead"):
        gaps.append("contacts: no incident_lead")
    if not lookups(pack):
        gaps.append(
            "contacts: no 'lookups', so a card cannot say where to ask whether work was "
            "approved or expected"
        )
    for name, place in lookups(pack).items():
        missing = [k for k in ("name", "answers", "where") if not place.get(k)]
        if missing:
            gaps.append(f"contacts: lookup {name} has no {', '.join(missing)}")
        if name in tools:
            gaps.append(f"contacts: lookup {name} has the same id as a query tool")
    for action_id, a in acts.items():
        if not a.get("procedure"):
            gaps.append(f"action {action_id}: no procedure steps")
        if not a.get("undo"):
            gaps.append(f"action {action_id}: no 'undo': how is it reversed?")
        if a.get("scope") == "account" and any(
            _LOCKOUT_STEP.search(str(step)) for step in a.get("procedure") or []
        ):
            gaps.append(
                f"action {action_id}: a step takes the account away, which can lock "
                "you out; change its password or key and end its sessions instead"
            )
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
        if a.get("scope") == "account" and "identity_confirmed" not in a.get(
            "accepted_evidence", []
        ):
            gaps.append(
                f"action {action_id}: accepted_evidence lacks identity_confirmed, so "
                "a completed sign-in in an identity alert can never justify it"
            )
        if not a.get("stops"):
            gaps.append(f"action {action_id}: no 'stops'; say what it prevents")
        first = a.get("first_step")
        if first and not (acts.get(first) or {}).get("keeps_credential"):
            gaps.append(
                f"action {action_id}: first_step {first} is not an action that keeps "
                "the credential; ignored"
            )
    for n, entry in enumerate(alert_sources(pack), 1):
        if not isinstance(entry, dict) or not str(entry.get("match") or "").strip():
            gaps.append(f"alert_sources entry {n}: no 'match' text")
        elif entry.get("evidence") not in MAPPABLE_ORIGINS:
            gaps.append(
                f"alert_sources {entry['match']}: evidence must be one of "
                f"{', '.join(MAPPABLE_ORIGINS)}; this mapping is ignored"
            )
    for value in pack["systems"].get("own_addresses", []):
        if _network(value) is None:
            gaps.append(f"own_addresses {value}: not an address range; ignored")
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
            elif link.get("credentials_on_host") and not link.get("credential"):
                gaps.append(
                    f"system {sid}: credential for {link['system_id']} has no "
                    "'credential' name, so a card can only say find it first"
                )
        if not s.get("owner") and (
            has_local_accounts(s)
            or any(link.get("credentials_on_host") for link in s.get("talks_to", []))
        ):
            gaps.append(
                f"system {sid}: holds its own or stored accounts but has no owner, so a "
                "card cannot say which SME to confirm with"
            )
        stated = s.get("disruption")
        stated = stated if isinstance(stated, dict) else {}
        silent = [a for a in acts if a not in stated]
        if silent:
            gaps.append(
                f"system {sid}: disruption does not say how to do {', '.join(silent)}; "
                "name a control, or \"none\" if it is not possible"
            )
        for a, control in stated.items():
            if control != "none" and control not in (
                pack["systems"].get("controls") or {}
            ):
                gaps.append(f"system {sid}: disruption {a} names unknown control {control}")
            if control == "none" and a in s.get("permitted_actions", []):
                gaps.append(f"system {sid}: {a} is permitted but disruption says none")
        if s.get("owner") and s["owner"] not in owners:
            gaps.append(f"system {sid}: owner {s['owner']} not in contacts")
        dnd = s.get("do_not_disrupt")
        if dnd and not dnd.get("reason"):
            gaps.append(f"system {sid}: do_not_disrupt has no reason")
    for n, entry in enumerate(pack["systems"].get("protected", []), 1):
        label = entry.get("match") or f"entry {n}"
        if not entry.get("reason"):
            gaps.append(f"protected {label}: no reason; the analyst will ask why")
        blocks = entry.get("blocks") or []
        if not blocks:
            gaps.append(f'protected {label}: no blocks list (use ["*"] for all)')
        elif entry.get("kind") == "account" and "*" not in blocks:
            open_to = [
                a
                for a, act in acts.items()
                if act.get("scope") == "account" and a not in blocks
            ]
            if open_to:
                gaps.append(
                    f"protected {label}: still allows {', '.join(open_to)}; add it to "
                    "blocks if that would hurt too"
                )
    if not any(s.get("crown_jewel") for s in systems.values()):
        gaps.append(
            "systems: no crown jewel marked; look-elsewhere checks will be empty"
        )
    for key in pack.get("_undecided", []):
        gaps.append(
            f"policy {key}: your organisation has not decided; using "
            f"{POLICY_DEFAULTS[key]}. Decide it for normal days and for each posture"
        )
    postures = (pack.get("policy") or {}).get("postures")
    if postures is not None and not isinstance(postures, dict):
        gaps.append("policy postures: must be a set of named postures")
    for name, entry in (postures if isinstance(postures, dict) else {}).items():
        if not isinstance(entry, dict):
            gaps.append(f"policy posture {name}: must hold settings")
            continue
        for want in ("when", "approved_by"):
            if not entry.get(want):
                gaps.append(f"policy posture {name}: no '{want}'")
        for key, allowed in POLICY_ENUMS.items():
            if key in entry and entry[key] not in allowed:
                gaps.append(
                    f"policy posture {name}: {key} '{entry[key]}' is not one of "
                    f"{', '.join(allowed)}; using {POLICY_DEFAULTS[key]}"
                )
    standing = (pack.get("policy") or {}).get("posture") or "normal"
    if standing != "normal":
        entry = (postures if isinstance(postures, dict) else {}).get(standing)
        if not isinstance(entry, dict):
            gaps.append(f"policy posture: '{standing}' is not defined under postures")
        elif not entry.get("until"):
            gaps.append(
                f"policy posture: '{standing}' is on with no 'until' date, so nothing "
                "ends it"
            )
    for s in systems.values():
        listed = pre_approved(s)
        for aid in listed:
            if aid not in acts:
                gaps.append(f"system {s['system_id']}: pre_approved {aid} is not in tools.json")
        if listed and not s["pre_approved"].get("by"):
            gaps.append(f"system {s['system_id']}: pre_approved has no 'by': who agreed?")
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
            unknown = {
                f
                for f in check.get("fields_used", [])
                if not productlib.known_field(tools[tid], f)
            }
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


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def _network(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def same_host(a: str, b: str) -> bool:
    """Equal names in any case, or a short name and its full domain name."""
    a, b = a.strip().lower().rstrip("."), b.strip().lower().rstrip(".")
    if a == b:
        return bool(a)
    if _parse_ip(a) or _parse_ip(b) or ("." in a and "." in b):
        return False
    return a.split(".")[0] == b.split(".")[0] != ""


def resolve_system(target: str, pack: dict[str, Any]) -> tuple[str | None, str | None]:
    """(system_id, hostname) for a target however it is written."""
    systems = systems_by_id(pack)
    low = target.strip().lower()
    for sid in systems:
        if sid.lower() == low:
            return sid, None
    matches = [
        (sid, host)
        for sid, s in systems.items()
        for host in s.get("hostnames", [])
        if same_host(host, target)
    ]
    exact = [m for m in matches if m[1].lower() == low]
    if exact:
        return exact[0]
    return matches[0] if len(matches) == 1 else (None, None)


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
    r"(?<![A-Za-z])(?:account(?:_?name)?|user(?:[_.]?name)?|user_?principal_?name|"
    r"process_?user|actor|DBUSERNAME|upn)[\"']?\s*[:=]\s*[\"']?([\w.@\\$-]{2,64})",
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
    r"^\s*\"?(?:source|product|provider(?:[_ ]?name)?|service_?source|detection_?source|detected by)\"?\s*[:=]\s*\"?([^\"\n]+)",
    re.IGNORECASE,
)
SOURCE_KEYS = {
    "source",
    "product",
    "productname",
    "provider",
    "providername",
    "servicesource",
    "detectionsource",
    "detectedby",
    "logsource",
}
HEADER_LINES = 12
SOURCE_PATTERNS = (
    (
        "edr",
        r"defender for endpoint|mde|crowdstrike|falcon|sentinelone|carbon black|sysmon|auditd|edr|elastic defend|cortex xdr",
    ),
    ("host_monitor", r"falco|osquery|file integrity|syscheck"),
    ("host_login", r"auth\.log|auth log|sshd|linux secure log"),
    ("waf", r"waf|f5|big-?ip|modsecurity|cloudflare|akamai|imperva|front door"),
    (
        "identity",
        r"entra(?: id)?|azure ad|okta|identity protection|sign-?ins?|4625|4771|signinlogs",
    ),
    ("firewall", r"firewall|palo alto|fortigate|check ?point"),
    ("ids", r"suricata|snort|zeek|ids|ips|network detection|defender for identity"),
    ("email", r"defender for office|proofpoint|mimecast|phish\w*"),
    ("web_log", r"access\.log|access log|iis log"),
    ("cloud_audit", r"(?:aws)?cloudtrail|aws\.guardduty|guardduty|github[\w ]* audit log"),
)
SOURCE_ORIGIN = {
    "edr": "host_internal",
    "host_monitor": "host_internal",
    "host_login": "externally_influenced",
    "waf": "externally_influenced",
    "identity": "externally_influenced",
    "web_log": "externally_influenced",
    "email": "externally_influenced",
    "firewall": "network_observed",
    "ids": "network_observed",
    "cloud_audit": "network_observed",
}
HOST_TELEMETRY = ("edr", "host_monitor", "site_host")
# Products that relay other sources: the label alone says nothing.
_AGGREGATOR = re.compile(
    r"splunk|sentinel|siem|qradar|defender xdr|microsoft 365 defender|chronicle|elastic security",
    re.IGNORECASE,
)
SOURCE_TABLES = {
    "signinlogs": "identity",
    "aadnoninteractiveusersigninlogs": "identity",
    "aadserviceprincipalsigninlogs": "identity",
    "aadmanagedidentitysigninlogs": "identity",
    "identitylogonevents": "identity",
    "auditlogs": "identity",
    "awscloudtrail": "cloud_audit",
    "deviceprocessevents": "edr",
    "devicefileevents": "edr",
    "devicelogonevents": "edr",
    "deviceregistryevents": "edr",
}
_PRINCIPAL_KEYS = {
    "userprincipalname",
    "userid",
    "username",
    "user",
    "account",
    "accountname",
    "actor",
    "initiatedby",
    "processuser",
    "useridentityarn",
    "newprincipal",
    "serviceprincipalname",
}
_ARN = re.compile(r"arn:aws[\w-]*:(?:iam|sts)::\d*:[\w-]+/[\w+=,.@/-]+")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")
_SSHD_USER = re.compile(r"\bsshd\[\d+\]: Accepted \S+ for (\S+) from ")
_SOURCE_IP_FIELD = re.compile(
    r"(?<![A-Za-z])(?:src(?:[_ ]?(?:ip|addr))?|source[_ ]?(?:ip|address|ip ?address)|"
    r"client[_ ]?ip|c-ip|actor_ip|remip|attacker_?ip|ip_?address|id\.orig_h|"
    r"user host address)[\"']?\s*[:=]\s*[\"']?([0-9A-Fa-f.:]+)(?![\w./])",
    re.IGNORECASE,
)
_SOURCE_IP_CALLER = re.compile(
    r"awsApiCallAction\"?\s*:.{0,300}?ipAddressV4\"?\s*:\s*\"([\d.]+)\"", re.DOTALL
)
_SOURCE_IP_PROSE = re.compile(r"\bfrom ((?:\d{1,3}\.){3}\d{1,3})(?![\d/]|\.\d)")
_OUTBOUND = re.compile(r"download|fetch|pull|retriev|outbound|load|curl|wget", re.I)
_USUAL = re.compile(r"baseline|usual|normal|expected", re.I)
_NOT_EXTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
        "::/127",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]
# A short reply saying the check never happened.
_NOT_RUN = re.compile(
    r"could\s?n[o']?t|cannot|can't|unable to|not run|did\s?n[o']t run|timed? ?out|"
    r"no access|access denied|permission denied",
    re.IGNORECASE,
)


def _json_alert(text: str) -> Any:
    stripped = text.strip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, RecursionError):
        return None


def _dicts(obj: Any, depth: int = 0) -> list[dict[str, Any]]:
    """Every object in a parsed alert, outermost first."""
    if depth > 12:
        return []
    out = [obj] if isinstance(obj, dict) else []
    children = obj.values() if isinstance(obj, dict) else obj
    if isinstance(children, str) or not hasattr(children, "__iter__"):
        return out
    for child in children:
        if isinstance(child, (dict, list)):
            out += _dicts(child, depth + 1)
    return out


def _key(name: Any) -> str:
    return re.sub(r"[\s_.-]", "", str(name)).lower()


def _classify_source(text: str) -> list[str]:
    """Source kinds named in a label, whole words only."""
    return [
        kind
        for kind, pattern in SOURCE_PATTERNS
        if re.search(rf"(?<!\w)(?:{pattern})(?!\w)", text, re.IGNORECASE)
    ]


def _source_labels(text: str, obj: Any) -> list[str]:
    """Source labels from top-level fields, or from the opening lines."""
    if obj is not None:
        top = obj[0] if isinstance(obj, list) and obj else obj
        if not isinstance(top, dict):
            return []
        layers = [top] + [
            top[k]
            for k in ("alert", "properties", "result", "_source")
            if isinstance(top.get(k), dict)
        ]
        found = [
            v
            for layer in layers
            for k, v in layer.items()
            if _key(k) in SOURCE_KEYS and isinstance(v, str)
        ]
        if "syscheck" in top and "agent" in top:
            found.insert(0, "syscheck")
        elif top.get("source") == "syscall" and "rule" in top and "output" in top:
            found = ["falco"]
    else:
        lines = [ln for ln in text.splitlines() if ln.strip()][:HEADER_LINES]
        found = [m.group(1) for m in map(_SOURCE_LINE.match, lines) if m]
    labels = [f.strip()[:80] for f in found if f.strip()]
    return [f for f in labels if not _IPV4.match(f)]


def _site_source(label: str, pack: dict[str, Any]) -> str | None:
    for entry in alert_sources(pack):
        if not isinstance(entry, dict):
            continue
        match = str(entry.get("match") or "").strip()
        if (
            match
            and entry.get("evidence") in MAPPABLE_ORIGINS
            and re.search(rf"(?<!\w){re.escape(match)}(?!\w)", label, re.IGNORECASE)
        ):
            return entry["evidence"]
    return None


def _weakest(kinds: list[str]) -> str:
    return min(kinds, key=lambda k: ORIGIN_RANK[SOURCE_ORIGIN[k]])


def read_source(text: str, pack: dict[str, Any], obj: Any) -> dict[str, Any]:
    """Which product raised the alert, from structured or leading fields only."""
    labels = _source_labels(text, obj)
    direct, relays, unknown = [], [], []
    for label in labels:
        site = _site_source(label, pack)
        kinds = _classify_source(label)
        if site:
            kind = "site_host" if site == "host_internal" else "site_mapped"
            direct.append((label, kind, site))
        elif kinds:
            kind = _weakest(kinds)
            direct.append((label, kind, SOURCE_ORIGIN[kind]))
        elif _AGGREGATOR.search(label):
            relays.append(label)
        else:
            unknown.append(label)
    out = {
        "source_kind": "unknown",
        "source_label": labels[0] if labels else None,
        "source_inferred": False,
        "source_note": None,
        "origin_hint": None,
    }
    named = [label for label in labels if label not in relays]
    if len({origin for _, _, origin in direct}) > 1:
        out["source_note"] = "source labels conflict; read as unknown"
    elif direct and named[0] == direct[0][0]:
        label, kind, origin = direct[0]
        out.update(source_kind=kind, source_label=label, origin_hint=origin)
    elif unknown:
        out["source_label"] = unknown[0]
        out["source_note"] = (
            f"source '{unknown[0]}' is not recognised, so its evidence counts as "
            "network-observed at most; map it under alert_sources in tools.json"
        )
    else:
        tables = [
            SOURCE_TABLES[_key(v)]
            for d in _dicts(obj)
            for k, v in d.items()
            if _key(k) == "table" and isinstance(v, str) and _key(v) in SOURCE_TABLES
        ]
        # A title can only lower what the evidence may show.
        kinds = tables or [
            k
            for k in _classify_source(alert_summary(text))
            if SOURCE_ORIGIN[k] != "host_internal"
        ]
        if kinds:
            kind = _weakest(kinds)
            out.update(
                source_kind=kind,
                source_inferred=True,
                origin_hint=SOURCE_ORIGIN[kind],
            )
        else:
            out["source_note"] = (
                "no source label the code can read, so the evidence counts as "
                "network-observed at most"
            )
    if out["source_kind"] == "host_login":
        for line in text.splitlines():
            first = re.search(r"\bsshd\[\d+\]: ", line)
            if first and _SSHD_USER.match(line, first.start()):
                out["origin_hint"] = "host_internal"
                break
    return out


def _account_forms(name: str) -> set[str]:
    """An account as written, and without its domain, tenant or ARN path."""
    low = name.strip().lower()
    forms = {low, low.split("\\")[-1]}
    if low.startswith("arn:"):
        parts = low.split(":")[-1].split("/")
        forms.update(parts[1:])
    forms |= {f.split("@")[0] for f in list(forms)}
    return {f for f in forms if f}


def _same_account(a: str, b: str) -> bool:
    a, b = a.strip().lower(), b.strip().lower()
    if a == b:
        return True
    if "@" in a and "@" in b:
        return False
    return bool(_account_forms(a) & _account_forms(b))


def _principals(d: dict[str, Any]) -> list[str]:
    out = [
        v for k, v in d.items() if _key(k) in _PRINCIPAL_KEYS and isinstance(v, str)
    ]
    if str(d.get("Type", d.get("type", ""))).lower() in ("account", "user"):
        out += [v for k, v in d.items() if _key(k) == "name" and isinstance(v, str)]
    for k, v in d.items():
        if _key(k) in ("application", "serviceprincipal") and isinstance(v, dict):
            out += [x for n, x in v.items() if _key(n) == "displayname"]
    return [p for p in out if isinstance(p, str) and 1 < len(p.strip()) <= 200]


def _confirmed_accounts(obj: Any) -> list[str]:
    """Accounts whose sign-in or admin change a result field records as done."""
    out: list[str] = []
    top = obj if isinstance(obj, dict) else {}
    for d in _dicts(obj):
        fields = {_key(k): v for k, v in d.items()}
        table = SOURCE_TABLES.get(_key(fields.get("table", "")))
        if table not in (None, "identity"):
            continue
        status, outcome = fields.get("status"), fields.get("outcome")
        done = (
            (str(fields.get("resulttype", "")) == "0")
            or (table and str(fields.get("result", "")).lower() == "success")
            or (isinstance(status, dict) and status.get("errorCode") == 0)
            or (
                isinstance(outcome, dict)
                and str(outcome.get("result", "")).lower() == "success"
            )
        )
        if done:
            out += _principals(d) or _principals(top)
    return _uniq(out)


def find_accounts(text: str, obj: Any) -> list[str]:
    out = [p for d in _dicts(obj) for p in _principals(d)]
    if obj is None:
        out += _ACCOUNT_FIELD.findall(text)
    out += _ARN.findall(text) + _ACCESS_KEY.findall(text) + _SSHD_USER.findall(text)
    return _uniq([a for a in out if not a.strip().isdigit()], 16)


def find_source_ips(text: str) -> list[str]:
    """Addresses the evidence identifies as where the activity came from."""
    labelled = _SOURCE_IP_FIELD.findall(text) + _SOURCE_IP_CALLER.findall(text)
    ips = [str(ip) for ip in map(_parse_ip, labelled) if ip]
    if not ips:
        for m in _SOURCE_IP_PROSE.finditer(text):
            line = text[max(0, m.start() - 200) : m.start()].split("\n")[-1]
            if (
                not _OUTBOUND.search(line[-60:])
                and not _USUAL.search(line)
                and _parse_ip(m.group(1))
            ):
                ips.append(m.group(1))
    return _uniq(ips, 24)


def is_external(ip: str, pack: dict[str, Any]) -> bool:
    address = _parse_ip(ip)
    own = [_network(v) for v in pack["systems"].get("own_addresses", [])]
    return address is not None and not any(
        n is not None and n.version == address.version and address in n
        for n in _NOT_EXTERNAL + own
    )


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
    obj = _json_alert(text)
    source = read_source(text, pack, obj)
    confirmed = (
        _confirmed_accounts(obj) if source["source_kind"] == "identity" else []
    )
    if confirmed:
        source["origin_hint"] = "identity_confirmed"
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
        **source,
        "hosts": _uniq(hosts),
        "accounts": find_accounts(text, obj),
        "confirmed_accounts": confirmed,
        "processes": _uniq(processes),
        "src_ips": find_source_ips(text),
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
        obj = _json_alert(stripped)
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
        "fastest_check": (
            _check_from_rule(
                rule, host, pack, route_text, tools_in_play(pack, route_text)
            )
            if rule
            else None
        ),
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
    rule: dict[str, Any],
    host: str | None = None,
    pack: dict[str, Any] | None = None,
    text: str = "",
    tool_ids: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    fc = rule.get("fastest_check") or {}
    if pack:
        fc = productlib.localise_check(fc, pack, tool_ids)
    facts = parse_alert(text, pack) if pack and text else {}
    only = {
        key: found[0] if len(found) == 1 else None
        for key, found in (
            ("account", facts.get("accounts", [])),
            ("ip", facts.get("src_ips", [])),
        )
    }
    query = productlib.fill(
        fc.get("pseudo_query", ""),
        {
            "host": host,
            **only,
            **productlib.search_window(text, now or datetime.now(UTC)),
        },
    )
    label = rule.get("action_id") or "the rule's action"
    if pack and rule.get("action_id") in actions(pack):
        label = actions(pack)[rule["action_id"]].get("label", label)
    alert_class = rule.get("alert_class", "the rule")
    if fc.get("purpose") == "clear":
        positive = (
            "Threshold met: this looks explained. Tell the incident lead and leave "
            "containment as it is"
        )
        negative = (
            f"Threshold not met: treat it as real ({alert_class}); "
            f"{label.lower()}, then investigate"
        )
    else:
        positive = (
            f"Threshold met: treat it as real ({alert_class}); "
            f"{label.lower()}, then investigate"
        )
        negative = (
            "Threshold not met: leave containment as it is and watch for the next "
            "alert from this source"
        )
    return {
        "question": fc.get("question", ""),
        "purpose": fc.get("purpose"),
        "tool_id": fc.get("tool_id"),
        "query": query,
        "fields_used": list(fc.get("fields_used", [])),
        "threshold": fc.get("threshold", ""),
        "time_box_minutes": fc.get("time_box_minutes", 2),
        "source_tag": rule.get("source_tag", "untested"),
        "if_positive": positive,
        "if_negative": negative,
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
                    "target": link.get("credential") or link["system_id"],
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
    except RecursionError:
        return None, "reply JSON is nested too deeply"
    if not isinstance(obj, dict):
        return None, "reply JSON is not an object"
    return obj, None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def reply_problem(card: dict[str, Any]) -> str | None:
    """Why a parsed reply cannot be used as a card, or None."""
    raw = card.get("assessment")
    if not isinstance(raw, dict):
        return "the assessment object is missing"
    if raw.get("verdict") not in VERDICTS:
        return f"assessment.verdict must be one of {', '.join(VERDICTS)}"
    return None


def _text(value: Any) -> str | None:
    """A model value as short text; objects, lists and flags are not text."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value).strip() or None


def _text_fields(raw: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    out = {}
    for key in keys:
        value = _text(raw.get(key))
        if value is not None:
            out[key] = value
    return out


def _objects(value: Any) -> list[dict[str, Any]]:
    value = [value] if isinstance(value, dict) else value
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def shape_reply(raw: dict[str, Any], alert_text: str) -> dict[str, Any]:
    """The model's reply with only the fields and types a card may hold."""
    card: dict[str, Any] = {
        key: _text(raw.get(key))
        for key in (
            "alert_summary",
            "stage",
            "matched_rule",
            "signal_origin",
            "system_id",
            "host",
            "look_elsewhere",
            "handoff",
        )
    }
    card["alert_summary"] = card["alert_summary"] or alert_summary(alert_text)
    card["assessment"] = raw.get("assessment")
    card["proof"] = raw.get("proof")
    card["answered"] = raw.get("answered")
    decision = raw.get("decision")
    card["decision"] = (
        _text_fields(decision, ("value", "reason"))
        if isinstance(decision, dict)
        else {"value": _text(decision), "reason": ""}
    )
    check = raw.get("fastest_check")
    if isinstance(check, str) and check.strip():
        check = {"question": check}
    if isinstance(check, dict) and check:
        card["fastest_check"] = _text_fields(
            check,
            (
                "question",
                "tool_id",
                "query",
                "threshold",
                "time_box_minutes",
                "source_tag",
                "if_positive",
                "if_negative",
            ),
        )
        fields = check.get("fields_used")
        card["fastest_check"]["fields_used"] = [
            f for f in (fields if isinstance(fields, list) else []) if _text(f)
        ]
    else:
        card["fastest_check"] = None
    card["containment"] = [
        _text_fields(
            i,
            (
                "action_id",
                "target",
                "why",
                "duration",
                "reset_reason",
                "reset_evidence",
                "beyond_smaller",
            ),
        )
        for i in _objects(raw.get("containment"))
    ]
    card["next_moves"] = [
        _text_fields(m, ("target_system", "how", "time_range", "source_tag"))
        for m in _objects(raw.get("next_moves"))
    ]
    tempo = raw.get("tempo") if isinstance(raw.get("tempo"), dict) else {}
    card["tempo"] = _text_fields(tempo, ("assessment", "check", "family_hint"))
    tells = tempo.get("tells")
    tells = [tells] if isinstance(tells, str) else tells
    card["tempo"]["tells"] = [
        t for t in map(_text, tells if isinstance(tells, list) else []) if t
    ]
    return card


def _clean_list(value: Any, limit: int) -> tuple[list[str], bool]:
    """Bounded list of short strings, with any percentage figures removed."""
    if isinstance(value, str):
        value = [value]
    out, stripped = [], False
    for item in value if isinstance(value, list) else []:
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
        "evidence_origin": _text(raw.get("evidence_origin"))
        or card.get("signal_origin"),
    }


def _matches_name(pattern: str, names: list[str]) -> bool:
    pattern = pattern.lower()
    return any(fnmatch.fnmatchcase(n.lower(), pattern) for n in names if n)


def prior_step(prior_card: dict[str, Any]) -> int:
    branch = prior_card.get("branch")
    try:
        return max(1, int(branch["step"]))
    except (KeyError, TypeError, ValueError, OverflowError):
        return 1


_CREDENTIAL_WORDS = re.compile(
    r"\b(?:aws|iam|the|a|an|for|of|on|in|account|user|role|key|access|ssh|api|"
    r"session|sessions|token|credential|credentials|service|principal)\b",
    re.IGNORECASE,
)


def _named_in(name: str, text: str) -> bool:
    return bool(
        re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", text, re.IGNORECASE)
    )


def find_credential(
    target: str,
    why: str,
    text: str,
    accounts: list[str],
    pack: dict[str, Any],
) -> tuple[str | None, str | None]:
    """(credential, system_id) a revoke target stands for.

    The credential is one key, role, session or account: named by the target and
    present in the evidence, named by the reason and identified as an account in
    the evidence, or listed in systems.json for a system in the evidence.
    """
    systems = systems_by_id(pack)
    text = text.replace("\\\\", "\\")
    bare = " ".join(_CREDENTIAL_WORDS.sub(" ", target).split()).strip(" '\"()")
    forms = [target.strip()] + ([bare] if bare else [])
    system = None
    for form in forms:
        sid, host = resolve_system(form, pack)
        if sid:
            system = system or sid
            names = systems[sid].get("hostnames", []) if host is None else [host]
            for name in names:
                if any(_same_account(name, a) for a in accounts):
                    return name, sid
        elif (
            len(form) >= 3
            and bare
            and not form.isdigit()
            and not _parse_ip(form)
            and _named_in(form, text)
        ):
            return form, None
    in_evidence = {sid for sid, _ in find_hosts(text, pack)}
    links = [
        (link["credential"], link.get("system_id"))
        for sid in systems
        if sid in in_evidence
        for link in systems[sid].get("talks_to", [])
        if link.get("credentials_on_host") and link.get("credential")
    ]
    for name, sid in links:
        if any(_same_account(name, form) for form in forms):
            return name, sid
    if system is None:
        return None, None
    said = [
        a
        for a in accounts
        if any(len(f) >= 3 and _named_in(f, why) for f in _account_forms(a))
    ]
    short = sorted({min(_account_forms(a), key=len) for a in said})
    if len(short) == 1:
        return next((a for a in said if a.lower() == short[0]), short[0]), system
    linked = sorted({name for name, sid in links if sid == system})
    return (linked[0] if len(linked) == 1 else None), system


def _credential_link(
    name: str, holder: str | None, pack: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    """(system that stores it, link) for a credential systems.json names."""
    found = [
        (sid, link)
        for sid, s in systems_by_id(pack).items()
        for link in s.get("talks_to", [])
        if link.get("credential") and _same_account(link["credential"], name)
    ]
    return next((f for f in found if f[0] == holder), found[0] if found else None)


def account_sme(
    name: str,
    sid: str | None,
    link: tuple[str, dict[str, Any]] | None,
    pack: dict[str, Any],
) -> dict[str, Any] | None:
    """Who to confirm with when an account lives in a device or a stored setting."""
    system = link[0] if link else sid
    entry = systems_by_id(pack).get(system or "")
    if not entry:
        return None
    if not link and ("\\" in name or "@" in name or not has_local_accounts(entry)):
        return None
    contact = pack["contacts"].get("owners", {}).get(entry.get("owner") or "", {})
    return {
        "role": "device SME" if entry.get("type") in DEVICE_TYPES else "system SME",
        "system": system,
        "name": contact.get("name"),
        "how_to_reach": contact.get("how_to_reach"),
    }


def account_owner(
    sme: dict[str, Any] | None,
    link: tuple[str, dict[str, Any]] | None,
    pack: dict[str, Any],
) -> dict[str, Any] | None:
    """Who runs the system a stored account logs in to, when that is someone else.

    The system that stores a credential has its own SME; only the people who run the
    system the account belongs to can reset it or end its sessions there.
    """
    systems = systems_by_id(pack)
    home = link[1].get("system_id") if link else None
    entry = systems.get(home or "")
    if not sme or not link or not entry or not entry.get("owner"):
        return None
    if entry["owner"] == systems.get(link[0], {}).get("owner"):
        return None
    contact = pack["contacts"].get("owners", {}).get(entry["owner"], {})
    return {
        "role": "device SME" if entry.get("type") in DEVICE_TYPES else "system SME",
        "system": home,
        "name": contact.get("name"),
        "how_to_reach": contact.get("how_to_reach"),
    }


# Why a person's password may be reset now, and whether only a check can show it.
RESET_REASONS = {
    "password_exposed": False,
    "back_on_other_device": True,
    "user_denied": True,
    "not_cleared": True,
}
RESET_WHEN = (
    "a new session appears from a device that is not the user's, the user or their "
    "manager says it was not them, a check that could clear them goes against them, or "
    "the password is seen to be exposed. The user signing in again is expected"
)
LAST_WHEN = (
    "the account's sessions ended and its credential reset (send the next evidence with "
    "--contained and the account), and this address still seen after that"
)
_SERVICE_NAME = re.compile(r"^(?:svc|service|srv|sa|app|bot)(?:[-_.]|$)", re.I)


def is_person(name: str) -> bool:
    """A named user of a directory; anything less certain is not called a person."""
    short = re.split(r"[\\@]", name.strip())
    if len(short) != 2 or name.strip().lower().startswith("arn:"):
        return False
    return not _SERVICE_NAME.match(short[0] if "@" in name else short[1])


_EXPOSED = re.compile(
    r"dump|phish|spray|brute|guess|stole|steal|leak|expos|harvest|keylog|lsass|"
    r"credential theft|(?:many|multiple|repeated|\d{2,}) (?:failed|failures)",
    re.IGNORECASE,
)
_ALERT_TITLE = {"alert", "alertname", "detectname", "title", "rule", "alertdisplayname"}
_ALERT_LEVEL = {"severity", "severityname", "priority", "alertseverity"}


def is_alert(text: str | None) -> bool:
    """Another alert, as opposed to the answer to a check."""
    obj = _json_alert(text or "")
    top = obj[0] if isinstance(obj, list) and obj else obj
    if isinstance(top, dict):
        keys = {_key(k) for k in top}
        return bool(keys & _ALERT_TITLE and keys & _ALERT_LEVEL)
    head = [ln for ln in (text or "").splitlines() if ln.strip()][:3]
    return any(re.match(r"\s*(?:alert|severity)\s*:", ln, re.I) for ln in head)


def case_so_far(
    alert_text: str,
    check_result: str | None,
    prior_card: Any,
    pack: dict[str, Any],
    facts: dict[str, Any] | None = None,
    check_result_from: str | None = None,
) -> dict[str, Any]:
    """What the case already holds as a new input arrives, before anyone judges it."""
    prior = prior_card if isinstance(prior_card, dict) else {}
    old = prior.get("case") if isinstance(prior.get("case"), dict) else {}
    facts = facts or parse_alert(alert_text, pack)

    def held(key: str) -> list[Any]:
        value = old.get(key)
        return value if isinstance(value, list) else []

    from_org = check_result_from == "org"
    logged = None if from_org else check_result
    evidence = alert_text + ("\n" + logged if logged else "")
    credentials = [
        link["credential"]
        for s in systems_by_id(pack).values()
        for link in s.get("talks_to", [])
        if link.get("credential")
    ]

    def seen(text: str) -> dict[str, list[str]]:
        names = [h for _, h in find_hosts(text, pack)] + parse_alert(text, pack)["accounts"]
        names += [c for c in credentials if _named_in(c, text)]
        return caselib.sighting(text, names)

    sightings = [s for s in held("seen") if isinstance(s, dict)]
    sightings = sightings or [seen(alert_text)]
    alert = is_alert(check_result)
    shared = None
    if logged:
        now_seen = seen(logged)
        shared = caselib.same_act(now_seen, sightings) if alert else None
        sightings = [*sightings, now_seen][-8:]
    staff = [n for n in held("staff") if isinstance(n, str)]
    on_server = [n for n in held("on_server") if isinstance(n, str)]
    on_server = _uniq([*on_server, *caselib.server_logins(evidence)], 8)
    confirmed = list(facts.get("confirmed_accounts") or [])
    if logged:
        confirmed += parse_alert(logged, pack)["confirmed_accounts"]
    staff = _uniq([*staff, *on_server, *[a for a in confirmed if is_person(a)]], 8)
    last = prior.get("fastest_check")
    last = _text(last.get("question")) if isinstance(last, dict) else None
    did_not_run = bool(
        check_result
        and len(check_result.strip()) <= 200
        and _NOT_RUN.search(check_result)
    ) or (
        from_org
        and (caselib.nobody_answered(check_result) or caselib.written_reply(check_result))
    )
    advised = [
        a
        for a in held("advised")
        if isinstance(a, dict) and {"action_id", "target", "step"} <= set(a)
    ]
    for i in _objects(prior.get("containment")):
        if isinstance(i, dict) and i.get("action_id") and i.get("target"):
            pair = {"action_id": i["action_id"], "target": i["target"]}
            if not any({k: a.get(k) for k in pair} == pair for a in advised):
                advised.append(dict(pair, step=prior_step(prior)))
    proof = old.get("proof") if isinstance(old.get("proof"), dict) else None
    return {
        "open_questions": caselib.pending(
            old, last, bool(check_result) and not alert and not did_not_run
        ),
        "same_act": shared,
        "staff": staff,
        "on_server": on_server,
        "proof": proof,
        "advised": advised[-8:],
        "seen": sightings,
    }


def open_question(prior_card: Any, check_result: str | None) -> str | None:
    """The last card's check, when what came back was another alert."""
    check = prior_card.get("fastest_check") if isinstance(prior_card, dict) else None
    if not isinstance(check, dict) or not is_alert(check_result):
        return None
    return _text(check.get("question"))


def lookups(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Where the organisation answers what no log can: is this expected, and whose is it."""
    found = pack["contacts"].get("lookups")
    return {
        k: v
        for k, v in (found.items() if isinstance(found, dict) else ())
        if isinstance(v, dict)
    }


def _carried(prior_card: Any, systems: dict[str, Any]) -> list[str]:
    """What the last card was about, which an answer from the organisation leaves standing."""
    prior = prior_card if isinstance(prior_card, dict) else {}
    names = [prior.get("host")]
    for item in _objects(prior.get("containment")) + [
        w for w in _objects(prior.get("withheld")) if w.get("ready")
    ]:
        target = item.get("target")
        names += systems[target].get("hostnames", []) if target in systems else [target]
    return _uniq([n for n in names if isinstance(n, str) and n], 24)


def reset_shown(
    item: dict[str, Any],
    evidence: str,
    check_result: str | None,
    from_org: bool = False,
) -> bool:
    """Whether the reply names a reason for the reset and quotes evidence that exists.

    One more alert is not the answer to a check, so it can only show exposure.
    """

    flat = caselib.flat
    needs_check = RESET_REASONS.get(str(item.get("reset_reason")))
    quote = flat(item.get("reset_evidence"))
    if needs_check is None or len(quote) < 12:
        return False
    if from_org and needs_check and not caselib.denial(item.get("reset_evidence")):
        return False
    if needs_check:
        return not is_alert(check_result) and quote in flat(check_result)
    return quote in flat(evidence) and bool(_EXPOSED.search(quote))


def lockout_risk(
    name: str,
    text: str,
    link: tuple[str, dict[str, Any]] | None,
    sme: dict[str, Any] | None,
    keeps_credential: bool = False,
) -> str | None:
    """Why acting on this credential could cut the organisation off."""
    risks = []
    if any(_ADMIN_NAME.search(f) for f in _account_forms(name)) or any(
        _named_in(name, line) and _ADMIN_ROLE.search(line) for line in text.splitlines()
    ):
        who = f"the {sme['role']}" if sme else "its owner"
        if keeps_credential:
            return (
                "looks like an administrator, who may be using one of these sessions "
                f"to respond. Check with {who} first, and keep a way in open"
            )
        risks.append(
            f"looks like an administrator. Confirm an alternate admin account with {who} "
            "before anything changes, and disable it only if the attacker created it"
        )
    if link and not keeps_credential:
        risks.append(
            f"{link[0]} stores it to reach {link[1].get('system_id')}. It must be "
            "updated there too, or that link stops"
        )
    return "; ".join(risks) or None


def lookback_note(query: str, alert_text: str, now: datetime) -> str | None:
    """Say so when a query that looks back from now cannot reach the alert."""
    spans = []
    for m in _LOOKBACK.finditer(query):
        n, unit = next((m.group(i), m.group(i + 1)) for i in (1, 3, 5) if m.group(i))
        spans.append(timedelta(minutes=int(n) * {"m": 1, "h": 60, "d": 1440}[unit[0].lower()]))
    times = []
    for day, clock, zone in _ALERT_TIME.findall(alert_text):
        clock = clock if clock.count(":") == 2 else clock + ":00"
        zone = "+00:00" if zone in ("", "Z") else zone
        try:
            at = datetime.fromisoformat(f"{day}T{clock}{zone}")
        except ValueError:
            continue
        if at <= now:
            times.append(at)
    if not spans or not times or max(times) >= now - max(spans):
        return None
    return (
        f"this query looks back from now and misses the alert "
        f"({max(times):%Y-%m-%d %H:%M}). Search around that time instead: an empty "
        "result here proves nothing. (Disregard this time warning if you are using a "
        "test alert)"
    )


def zone_note(query: str, alert_text: str) -> str | None:
    """Say so when fixed search times rest on alert times that carry no zone."""

    def times(text: str) -> list[datetime]:
        found = []
        for day, clock, _ in _ALERT_TIME.findall(text):
            try:
                found.append(datetime.fromisoformat(f"{day}T{clock[:5]}"))
            except ValueError:
                continue
        return found

    alert, asked = times(alert_text), times(query)
    if (
        not alert
        or not asked
        or any(zone for _, _, zone in _ALERT_TIME.findall(alert_text))
        or min(asked) <= min(alert) - timedelta(hours=14)
        and re.search(r"\bnow\b", query, re.I)
    ):
        return None
    return (
        "the alert's times carry no time zone. If the device logs local time this "
        "window is hours off: start 14 hours earlier and search up to now"
    )


def _credential_check(
    system: str, accounts: list[str], pack: dict[str, Any], old: Any
) -> dict[str, Any]:
    owner = systems_by_id(pack).get(system, {}).get("owner") or "the system owner"
    named = ", ".join(accounts[:4])
    query = f"Audit log of {system}: who acted in the alert window, and with which key"
    if named:
        query += f"\nThe alert names: {named}"
    out = {
        "question": (
            f"Which key, role, session or account for {system} did the attacker use "
            "or read?"
        ),
        "tool_id": None,
        "query": query,
        "fields_used": [],
        "threshold": "one name whose password or key you can change",
        "time_box_minutes": 3,
        "source_tag": "code-derived",
        "if_positive": "Reset that one credential, not the whole system",
        "if_negative": f"Ask {owner} which credentials were in reach, and rotate those",
    }
    if isinstance(old, dict) and old.get("question"):
        out["then"] = old["question"]
    return out


def _locks_out(text: str, pack: dict[str, Any]) -> bool:
    """Wording that takes a person's or admin account away."""
    for entry in pack["systems"].get("protected", []):
        name = str(entry.get("match") or "")
        if entry.get("kind") == "application" and name:
            text = re.sub(
                rf"(?<![\w.-]){re.escape(name)}(?![\w-])", "the app", text, flags=re.I
            )
    text = _ATTACKER_MADE.sub("attacker items", text)
    return bool(_LOCKOUT_ADVICE.search(_APP_OBJECT.sub("contain the app", text)))


def validate_card(
    card: dict[str, Any],
    alert_text: str,
    pack: dict[str, Any],
    *,
    check_result: str | None = None,
    check_result_from: str | None = None,
    contained: list[str] | None = None,
    prior_card: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return the card the analyst may see, and what was changed and why."""
    is_fallback = (card.get("_source") or {}).get("mode") == "fallback"
    if is_fallback:
        card = copy.deepcopy(card)
    else:
        source = card.get("_source")
        card = shape_reply(card, alert_text)
        card["_source"] = source if isinstance(source, dict) else {"mode": "llm"}
    notes: list[str] = []
    systems = systems_by_id(pack)
    rules = rules_by_id(pack)
    tools = query_tools_by_id(pack)
    acts = actions(pack)
    budget = pack["rules"].get("containment_budget", {})
    unknown_policy = policy_value(pack, "unknown_target")
    floor_policy = policy_value(pack, "contain_on_sight_floor")
    facts = facts or parse_alert(alert_text, pack)
    # An answer from the organisation says whether something was expected. It is not a
    # log, so it adds no evidence and no targets, and takes none of either away.
    from_org = bool(check_result) and check_result_from == "org"
    carried = _carried(prior_card, systems) if from_org else []
    logged = "\n".join(carried) if from_org else check_result
    evidence_text = alert_text + ("\n" + logged if logged else "")
    contained = [c for c in (contained or []) if isinstance(c, str) and c.strip()]
    card["facts"] = facts
    case = case_so_far(
        alert_text, check_result, prior_card, pack, facts, check_result_from
    )
    asked_before = list(case["open_questions"])
    case["open_questions"] = caselib.close_answered(
        asked_before, card.pop("answered", None), check_result
    )
    claimed_proof = card.pop("proof", None)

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
    if claimed not in ORIGINS or claimed == "identity_confirmed":
        claimed = "externally_influenced"
    hint = facts.get("origin_hint")
    ceiling = hint or "network_observed"
    if (
        rule
        and rule.get("signal_origin") in ORIGIN_RANK
        and hint != "identity_confirmed"
        and ORIGIN_RANK[rule["signal_origin"]] < ORIGIN_RANK[ceiling]
    ):
        ceiling = rule["signal_origin"]
    if from_org:
        before = (prior_card or {}).get("assessment")
        before = before.get("evidence_origin") if isinstance(before, dict) else None
        if before in ORIGIN_RANK:
            ceiling = claimed = before
        if (
            caselib.written_reply(check_result)
            and assessment["verdict"] == "not_hostile"
            and assessment["confidence"] == "high"
        ):
            assessment["confidence"] = "lower"
            notes.append(
                "confidence lowered: a written reply can come from whoever holds the "
                "account. Call back on a number from the staff list"
            )
    elif check_result:
        shown = CHECK_SOURCES.get(check_result_from or "")
        short = len(check_result.strip()) <= 200
        if short and _NOT_RUN.search(check_result):
            notes.append("the check did not run, so it adds no evidence")
        elif shown is None:
            notes.append(
                "the check result adds no evidence type: if it came from the host's "
                "own logs, send it again with result --from host"
            )
        elif ORIGIN_RANK[shown] > ORIGIN_RANK[ceiling]:
            ceiling = shown
    if ceiling == "identity_confirmed":
        origin = ceiling
    elif ORIGIN_RANK[claimed] > ORIGIN_RANK[ceiling]:
        origin = ceiling
        why_low = (
            "the alert source is not recognised"
            if facts["source_kind"] == "unknown"
            else f"that is the most a {facts['source_kind']} alert or its rule can show"
        )
        notes.append(f"evidence origin lowered from {claimed} to {origin}: {why_low}")
    else:
        origin = claimed
    if hint == "identity_confirmed" and origin == "externally_influenced":
        origin = hint
    assessment["evidence_origin"] = origin
    card["signal_origin"] = origin
    card["assessment"] = assessment
    high = assessment["confidence"] == "high"

    decision = card.get("decision") or {}
    if not isinstance(decision, dict):
        decision = {"value": str(decision), "reason": ""}
    model_wanted_contain = decision.get("value") == "contain_now"

    # Fastest check.
    in_play = tools_in_play(pack, evidence_text, prior_card)
    fc = card.get("fastest_check")
    if not fc and rule:
        fc = _check_from_rule(
            rule, card.get("host"), pack, evidence_text, in_play, now
        )
    if isinstance(fc, dict):
        if isinstance(fc.get("query"), str):
            fc["query"] = productlib.fill(
                fc["query"],
                productlib.search_window(evidence_text, now or datetime.now(UTC)),
            )
        late = lookback_note(
            str(fc.get("query") or ""), alert_text, now or datetime.now(UTC)
        )
        if late:
            fc["time_note"] = late
            notes.append("the check's time window misses the alert")
        unzoned = zone_note(str(fc.get("query") or ""), alert_text)
        if unzoned:
            fc["zone_note"] = unzoned
            notes.append("the alert gives no time zone; the check's times may be off")
        tid = fc.get("tool_id")
        fc["lookup"] = lookups(pack).get(tid) if tid else None
        if fc["lookup"]:
            fc["tool_note"] = None
        elif tid and tid not in tools:
            fc["tool_note"] = f"tool '{tid}' is {NOT_IN_PREP}"
            notes.append(f"check tool '{tid}' is {NOT_IN_PREP}")
        elif tid:
            used = [f for f in fc.get("fields_used") or [] if isinstance(f, str)]
            unknown = sorted(
                {f for f in used if not productlib.known_field(tools[tid], f)}
            )
            fc["schema_note"] = productlib.schema_note(
                tools[tid], used, now or datetime.now(UTC)
            )
            if sid and in_play and tid not in in_play:
                fc["tool_note"] = (
                    f"the pack does not list {tid} for {sid}; it lists "
                    f"{', '.join(systems[sid].get('query_tools') or in_play)}"
                )
                notes.append(f"check tool '{tid}' is not listed for {sid}")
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
    evidence_accounts = list(facts["accounts"])
    confirmed_accounts = list(facts["confirmed_accounts"])
    evidence_hosts = [h for _, h in found] + list(facts["hosts"])
    source_ips = set(facts["src_ips"])
    if logged:
        more = parse_alert(logged, pack)
        evidence_hosts += more["hosts"]
        evidence_accounts += more["accounts"]
        source_ips.update(more["src_ips"])
    # Accounts the last card already justified acting on. A new result adds to that
    # evidence; one that is off the subject, or a bad paste, does not take it away.
    prior_items = (
        prior_card.get("containment") if isinstance(prior_card, dict) else None
    )
    justified_accounts = [
        str(i["target"])
        for i in (prior_items if isinstance(prior_items, list) else [])
        if isinstance(i, dict)
        and i.get("target")
        and i.get("action_id") in acts
        and action_scope(i["action_id"], acts[i["action_id"]]) == "account"
    ]
    if from_org:
        justified_accounts += [
            str(w["target"])
            for w in _objects((prior_card or {}).get("withheld"))
            if w.get("ready")
            and w.get("target")
            and w.get("action_id") in acts
            and action_scope(w["action_id"], acts[w["action_id"]]) == "account"
        ]
    evidence_accounts += justified_accounts
    if card.get("host") and _named_in(card["host"], evidence_text):
        evidence_hosts.append(card["host"])
    protections = protected_entries(pack)
    alert_processes = [p.lower() for p in facts["processes"]]

    contained_hosts: list[str] = []
    for c in contained:
        c_sid, c_host = resolve_system(c, pack)
        if c_sid and not c_host:
            contained_hosts += systems[c_sid].get("hostnames", []) or [c_sid]
        else:
            contained_hosts.append(c_host or c)

    def _in(host: str, hosts: list[str]) -> bool:
        return any(same_host(host, h) for h in hosts)

    kept: list[dict[str, Any]] = []
    withheld: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    unavailable: list[dict[str, Any]] = []
    escalate: list[str] = []
    unnamed: list[str] = []

    def _protection(aid: str, names: list[str]) -> dict[str, Any] | None:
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

    def _standing_do_nots() -> list[dict[str, Any]]:
        """Protected targets in the evidence, warned about before anyone asks."""
        if assessment["verdict"] == "not_hostile":
            return []
        out: list[dict[str, Any]] = []
        subjects = []
        for h in _uniq(evidence_hosts, 24):
            owner, name = resolve_system(h, pack)
            single = owner and len(systems[owner].get("hostnames", [])) <= 1
            subjects.append(
                (
                    owner if single else (name or h),
                    [h, h.split(".")[0]] + ([owner] if owner else []),
                    ("host", "application"),
                )
            )
        for a in _uniq(evidence_accounts, 24):
            subjects.append((a, [a, *_account_forms(a)], ("account",)))
        for target, names, scopes in subjects:
            for aid, act in acts.items():
                pair = (aid, target)
                if action_scope(aid, act) not in scopes or pair in {
                    (b["action_id"], b["target"]) for b in blocked + out
                }:
                    continue
                hit = _protection(aid, names)
                if hit:
                    out.append(
                        {
                            "action_id": aid,
                            "target": target,
                            "reason": hit.get("reason", ""),
                            "contact": hit.get("contact"),
                        }
                    )
        shown = _uniq([d["target"] for d in out], 6)
        return [d for d in out if d["target"] in shown]

    def _gate(item: dict[str, Any], floor: bool = False) -> None:
        aid, target = item.get("action_id"), item.get("target")
        why = str(item.get("why") or "")
        item.pop("carried_over", None)
        if not isinstance(target, str) or not target:
            notes.append(f"{aid}: no target given; not recommended")
            return
        if _RELEASE_ACTION.search(str(aid)) or _RELEASE_REASON.search(why):
            notes.append(
                f"{aid} on {target} reads as a release; First Moves never recommends "
                "releasing containment"
            )
            return
        if aid not in acts:
            notes.append(f"action '{aid}' is {NOT_IN_PREP}; not recommended")
            return
        act = acts[aid]
        scope = action_scope(aid, act)
        system_target: str | None = None
        nameless = False
        if scope == "account":
            named, system_target = find_credential(
                target,
                why,
                "\n".join([evidence_text, *justified_accounts]),
                evidence_accounts,
                pack,
            )
            if named is None and system_target is None:
                notes.append(
                    f"{aid} on {target}: no such account or credential in the alert"
                )
                return
            nameless = named is None
            target = named or system_target
            names = (
                [target, *systems[target].get("hostnames", [])]
                if nameless
                else [target, *_account_forms(target)]
                + ([system_target] if system_target else [])
            )
            if system_target and not nameless:
                item["system"] = system_target
            if not nameless:
                link = _credential_link(target, sid, pack)
                if link and system_target is None:
                    system_target = link[1].get("system_id")
                    if system_target in systems:
                        item["system"] = system_target
                    else:
                        system_target = None
                sme = account_sme(target, sid, link, pack)
                if sme:
                    item["confirm_with"] = sme
                owner = account_owner(sme, link, pack)
                if owner:
                    item["account_owner"] = owner
                risk = lockout_risk(
                    target,
                    evidence_text,
                    link,
                    owner or sme,
                    act.get("keeps_credential") is True,
                )
                if risk:
                    item["lockout_risk"] = risk
            if any(_same_account(target, c) for c in contained):
                notes.append(f"{target} is already contained; keep it as it is")
                return
        elif aid == "block_source_ip" or (scope == "edge" and _parse_ip(target)):
            address = _parse_ip(target)
            if address is None:
                notes.append(f"{aid} on {target}: a block needs one source address")
                return
            target = str(address)
            if target not in source_ips:
                notes.append(
                    f"{aid} on {target}: not identified as the source"
                    + ("" if _named_in(target, evidence_text) else ", not in the alert")
                )
                return
            if not is_external(target, pack):
                notes.append(f"{aid} on {target}: not an external address")
                return
            names = [target]
            system_target = sid
        else:
            system_target, host = resolve_system(target, pack)
            hosts = [host] if host else []
            if system_target and not host:
                hosts = systems[system_target].get("hostnames", [])
                if len(hosts) > 1:
                    hosts = [h for h in hosts if _in(h, evidence_hosts)]
                    if len(hosts) > 1:
                        escalate.append(f"{aid} on {target} (several hosts: name one)")
                        return
            host = hosts[0] if hosts else target
            if scope in ("host", "application") and not _in(host, evidence_hosts):
                escalate.append(f"{aid} on {target} (not the host in the alert)")
                return
            if _in(host, contained_hosts):
                notes.append(f"{target} is already contained; keep it as it is")
                return
            names = [target, target.split(".")[0], host]
            if system_target:
                names.append(system_target)
                single = len(systems[system_target].get("hostnames", [])) <= 1
                target = system_target if single else host
        item["target"] = target
        if any((k["action_id"], k["target"]) == (aid, target) for k in kept):
            return
        hit = _protection(aid, names)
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
        where = sid if scope == "edge" else (system_target or sid)
        option = disruption_option(pack, where, aid)
        if option["state"] == "none":
            others = [
                o
                for o in disruption_options(pack, where)
                if o["state"] != "none" and not o["protected"]
            ]
            on_account = [
                o for o in others if action_scope(o["action_id"], acts[o["action_id"]]) == "account"
            ]
            unavailable.append(
                {
                    "action_id": aid,
                    "target": target,
                    "system": where,
                    "instead": [o["label"] for o in on_account or others],
                }
            )
            notes.append(f"{aid} is not possible for {where}: its disruption options say so")
            return
        if option["state"] == "available":
            item["through"] = option
        else:
            item["depends_on"] = act.get("needs") or ACTION_NEEDS.get(scope, "")
        if not floor:
            verdicts = act.get("accepted_verdicts") or ["intrusion"]
            evidence = act.get("accepted_evidence") or ["host_internal"]
            if origin == "identity_confirmed":
                fits = scope not in ("host", "application") and (
                    origin in evidence or "externally_influenced" in evidence
                )
                if fits and scope == "account" and not nameless:
                    fits = any(_same_account(target, a) for a in confirmed_accounts) or (
                        check_result_from == "identity"
                        and _named_in(target, check_result or "")
                    )
            else:
                fits = origin in evidence
            if (
                not fits
                and scope == "account"
                and not nameless
                and any(_same_account(target, a) for a in justified_accounts)
            ):
                fits = item["carried_over"] = True
            missing = []
            if not high or assessment["verdict"] not in verdicts:
                missing.append(
                    "a high-confidence assessment of "
                    + " or ".join(v.replace("_", " ") for v in verdicts)
                )
            if not fits and scope == "account" and origin in evidence:
                missing.append(
                    f"evidence about {target}: this evidence does not show it signing "
                    "in or making a change. If an earlier card advised this, that "
                    "advice still stands"
                )
            elif not fits:
                missing.append(
                    " or ".join(e.replace("_", "-") for e in evidence)
                    + f" evidence (this card rests on {origin.replace('_', '-')} evidence)"
                )
            if nameless:
                item["credential_unknown"] = True
                if not missing:
                    unnamed.append(target)
                missing.append(
                    f"the one key, role, session or account to revoke: {target} is a "
                    "whole system, so find the credential first"
                )
            if missing:
                withheld.append(dict(item, needs="needs " + " and ".join(missing)))
                return
            item["capability_basis"] = act.get("criteria", "")
        elif nameless:
            withheld.append(dict(item, needs="needs a named credential: find it first"))
            return
        # An employee is not an unlabelled system: the system in the alert speaks for them.
        employee = scope == "account" and (
            is_person(target) or any(_same_account(target, n) for n in case["staff"])
        )
        judged_by = system_target or (sid if employee else None)
        if judged_by is None:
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
                f"target '{target}' is {NOT_IN_PREP}: allowed because it is not "
                "marked protected; confirm the owner as you act"
            )
            notes.append(f"containment target '{target}' is {NOT_IN_PREP}")
        elif aid not in systems[judged_by].get("permitted_actions", []):
            if unknown_policy == "allowlist_only":
                withheld.append(
                    dict(item, needs=f"'{aid}' is not on {judged_by}'s allowlist")
                )
                return
            item["note"] = (
                f"'{aid}' is not a permitted action for {judged_by} in prep; ask the owner"
            )
            notes.append(f"{aid} not permitted for {judged_by} in prep")
        if aid == "block_source_ip" and not item.get("duration"):
            item["duration"] = act.get("default_duration") or policy_value(
                pack, "block_duration_default"
            )
        kept.append(item)

    for item in card.get("containment") or []:
        if isinstance(item, dict):
            _gate(dict(item))

    # A person's password is reset in a second step. Ending sessions comes first and
    # buys time for checks. What releases the reset is evidence, never a step count.
    proof_first = policy_value(pack, "disruptive_action_proof") == "evidence"
    already_reset = [
        str(i["target"])
        for i in (prior_items if isinstance(prior_items, list) else [])
        if isinstance(i, dict)
        and i.get("target")
        and (acts.get(i.get("action_id")) or {}).get("first_step")
    ]
    for item in list(kept):
        first = acts[item["action_id"]].get("first_step")
        account = item["target"]
        if (
            not (acts.get(first) or {}).get("keeps_credential")
            or not (
                is_person(account)
                or any(_same_account(account, n) for n in case["staff"])
            )
            or item.get("confirm_with")
            or (item.get("lockout_risk") and not proof_first)
            or any(_same_account(account, a) for a in already_reset)
            or reset_shown(item, evidence_text, check_result, from_org)
        ):
            continue

        def _first_step(account: str = account, first: str = first) -> bool:
            return any((k["action_id"], k["target"]) == (first, account) for k in kept)

        if not _first_step():
            _gate(
                {
                    "action_id": first,
                    "target": account,
                    "why": "The first step: it buys time for checks, and the user only "
                    "has to sign in again",
                }
            )
        if _first_step():
            kept.remove(item)
            withheld.append(dict(item, ready=True, needs=f"needs one of: {RESET_WHEN}"))
            notes.append(f"{item['action_id']} on {account} waits: sessions first")

    # A block through a last-resort control is the third level, after ending sessions
    # and resetting. The analyst says the account is dealt with, with --contained, and
    # the address must be in what was seen since.
    done = [
        c
        for c in contained
        if any(_same_account(c, a) for a in evidence_accounts)
    ]
    latest = check_result if check_result else alert_text
    for item in list(kept):
        reason_last = (item.get("through") or {}).get("last_resort")
        if (
            not reason_last
            or action_scope(item["action_id"], acts[item["action_id"]]) != "edge"
            or (done and _named_in(item["target"], latest))
        ):
            continue
        kept.remove(item)
        withheld.append(
            dict(item, ready=True, last_resort=reason_last, needs=f"needs {LAST_WHEN}")
        )
        notes.append(f"{item['action_id']} on {item['target']} is a last resort here")

    # Proof. Confidence is the model's word; an action that is hard to live with also
    # needs a line that shows an attacker, or the answer of the person or owner. No
    # label is needed for that: labels and postures only loosen it.
    if assessment["verdict"] == "not_hostile":
        case["proof"] = None
    elif not is_fallback:
        shown_proof, refused = caselib.proof_shown(
            claimed_proof,
            [t for t in (None if from_org else check_result, alert_text) if t],
            None if is_alert(check_result) else check_result,
            case["staff"],
            from_org,
        )
        case["proof"] = shown_proof or case["proof"]
        if refused and not case["proof"]:
            notes.append(refused)
    if proof_first and not case["proof"]:
        for item in list(kept):
            act = acts[item["action_id"]]
            scope = action_scope(item["action_id"], act)
            where = item.get("system") or (
                resolve_system(item["target"], pack)[0] if scope != "account" else sid
            )
            if item["action_id"] in pre_approved(systems.get(where or "")):
                item["note"] = f"pre-approved for {where} in the pack"
                continue
            on_server = scope == "account" and any(
                _same_account(item["target"], n) for n in case["on_server"]
            )
            is_reset = bool(act.get("first_step")) and any(
                _same_account(item["target"], n)
                for n in [*case["staff"], *([item["target"]] if is_person(item["target"]) else [])]
            )
            if is_reset and (
                reset_shown(item, evidence_text, check_result, from_org)
                or any(_same_account(item["target"], a) for a in already_reset)
            ):
                continue
            if on_server and act.get("keeps_credential"):
                hold = "ask"
            elif needs_proof(item["action_id"], act):
                hold = "proof"
            else:
                continue
            kept.remove(item)
            withheld.append(
                dict(
                    item,
                    ready=True,
                    hold=hold,
                    needs="needs "
                    + (
                        f"an answer from {', '.join(case['staff'])}, their manager or the "
                        "system's owner"
                        if case["staff"]
                        else caselib.PROOF_WHEN
                    ),
                )
            )
            notes.append(f"{item['action_id']} on {item['target']} is ready but not proven")

    # Contain-on-sight floor (policy.json); off by default.
    floor_rule = rule if contain_on_sight(rule) else None
    if floor_rule is None:
        floor_rule = next(
            (r for r, _ in match_rules(evidence_text, pack) if contain_on_sight(r)),
            None,
        )
    floor_applies = floor_rule is not None and (
        floor_policy == "any_match"
        or (floor_policy == "host_telemetry" and facts["source_kind"] in HOST_TELEMETRY)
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
        groups: dict[str, list[tuple[str, str]]] = {}
        for s in systems.values():
            if s.get("peer_group"):
                groups.setdefault(s["peer_group"], []).extend(
                    (s["system_id"], h)
                    for h in s.get("hostnames") or [s["system_id"]]
                )
        for group, members in groups.items():
            isolated = [
                i
                for i in kept
                if i.get("action_id") == "edr_isolate_host"
                and any(i.get("target") in m for m in members)
            ]
            covered = {
                h for sid_, h in members for i in isolated if i["target"] in (sid_, h)
            } | {h for _, h in members if _in(h, contained_hosts)}
            if isolated and len(members) > 1 and len(covered) >= len(members):
                spare = isolated[1:] if len(isolated) == len(members) else isolated[-1:]
                for extra in spare:
                    kept.remove(extra)
                    escalate.append(
                        f"isolate {extra.get('target')} (whole {group} group)"
                    )

    def _units() -> int:
        """Actions counted by what they hit: one account is one, however many steps."""
        return len(
            {
                ("account" if scope == "account" else i["action_id"], i["target"])
                for i in kept
                for scope in [action_scope(i["action_id"], acts[i["action_id"]])]
            }
        )

    while _units() > max_actions:
        extra = kept.pop()
        escalate.append(
            f"{extra.get('action_id')} on {extra.get('target')} (over the per-card budget)"
        )
    # The most easily reversed step goes first; nothing else has to wait for it.
    kept.sort(
        key=lambda i: (
            bool((i.get("through") or {}).get("last_resort")),
            action_scope(i["action_id"], acts[i["action_id"]]) != "edge",
            acts[i["action_id"]].get("keeps_credential") is not True,
            ("low", "medium", "high").index(acts[i["action_id"]].get("disruption"))
            if acts[i["action_id"]].get("disruption") in ("low", "medium", "high")
            else 3,
        )
    )
    for i in kept:
        if acts[i["action_id"]].get("disruption") == "high" and not i.get("beyond_smaller"):
            i["smaller_first"] = (
                "The model did not say what a smaller action would miss. Ask that before "
                "you do this one"
            )
    if (systems.get(sid) or {}).get("type") == "network_device":
        for i in kept:
            if action_scope(i["action_id"], acts[i["action_id"]]) == "edge":
                i["recheck"] = (
                    f"Do this now, do not wait for a reset. The intruder may administer "
                    f"{sid}, so check the block is still there after the reset"
                )
    if escalate:
        notes.append("held for the incident lead: " + "; ".join(escalate))
    if unnamed and not any(
        action_scope(i["action_id"], acts[i["action_id"]]) == "account" for i in kept
    ):
        fc = _credential_check(unnamed[0], evidence_accounts, pack, fc)
        fc["execution_status"] = "rendered_not_executed"
        card["fastest_check"] = fc
    card["containment"] = kept
    card["withheld"] = withheld
    card["blocked_by_pack"] = blocked
    card["do_not"] = _standing_do_nots()
    card["unavailable"] = unavailable
    card["disruption"] = {"system": sid, "options": disruption_options(pack, sid)}
    card["escalate_to_incident_lead"] = escalate

    # Decision and state follow from what survived.
    edge_only = bool(kept) and all(
        action_scope(i["action_id"], acts.get(i["action_id"], {})) == "edge"
        for i in kept
    )
    contain = bool(kept) and not edge_only
    reason = str(decision.get("reason") or "").strip()


    def _name(item: dict[str, Any]) -> str:
        label = acts.get(item["action_id"], {}).get("label", item["action_id"])
        return f"{label.split(',')[0].lower()} ({_target_names(item['target'], systems)})"

    held = [_name(i) for i in withheld + blocked + unavailable] + escalate
    if contain:
        if model_wanted_contain and held:
            reason = (
                "Do now: "
                + ", ".join(_name(i) for i in kept)
                + ". Not now: "
                + ", ".join(dict.fromkeys(held))
                + "; see part 3 for why."
                + (f" Model's reason, before these checks: {reason}" if reason else "")
            )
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
            why_not += [
                f"{u['action_id']} is not possible for {u['system']}" for u in unavailable
            ]
            reason = (
                "Not contained: "
                + ("; ".join(dict.fromkeys(why_not)) or "no usable action")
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

    open_check = open_question(prior_card, check_result)
    step = 1
    prior_summary = None
    if isinstance(prior_card, dict):
        step = prior_step(prior_card) + 1
        prior_decision = prior_card.get("decision")
        prior_summary = (
            f"{prior_card.get('alert_summary', '')} -> "
            f"{prior_decision.get('value', '?') if isinstance(prior_decision, dict) else '?'}"
        )[:200]
    card["branch"] = {
        "step": step,
        "prior_summary": prior_summary,
        "check_result_summary": _first_lines(check_result) if check_result else None,
        "check_result_label": ANALYST_REPORTED if check_result else None,
        "check_result_from": check_result_from if check_result else None,
        "open_check": open_check if open_check in case["open_questions"] else None,
    }
    card["case"] = case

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
            | {i.get("system") for i in kept}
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

        asked = f"{fc.get('question') or ''} {fc.get('query') or ''}"
        people = not fc.get("tool_id") and _ASKS_PEOPLE.search(asked)
        fc["result_from"] = (
            "org"
            if fc.get("lookup") or people
            else productlib.result_from(fc, pack, card.get("system_id"))
        )

    tempo = card.get("tempo") or {}
    if tempo.get("assessment") not in TEMPO:
        tempo["assessment"] = "unknown"
    card["tempo"] = tempo
    if not card.get("handoff"):
        card["handoff"] = HANDOFF_DEFAULT
    advice = [reason, str(card.get("look_elsewhere") or ""), str(card["handoff"])]
    advice += [str(i.get("why") or "") for i in kept + withheld]
    if isinstance(fc, dict):
        advice += [str(fc.get(k) or "") for k in ("if_positive", "if_negative")]
        advice.append(str(fc.get("threshold") or ""))
    if any(_locks_out(text, pack) for text in advice):
        card["lockout_note"] = (
            "This card's wording says to disable, lock or delete an account. Do that "
            "only to one the attacker created. Otherwise keep it, change its password "
            "or key, and end its sessions"
        )
        notes.append("wording that could lock the organisation out was flagged")
    card["policy"] = {
        "contain_on_sight_floor": floor_policy,
        "unknown_target": unknown_policy,
        "disruptive_action_proof": policy_value(pack, "disruptive_action_proof"),
        "posture": (pack.get("policy") or {}).get("posture") or "normal",
        "undecided": list(pack.get("_undecided", [])),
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
    if any(w.get("hold") for w in card.get("withheld", [])):
        staff = (card.get("case") or {}).get("staff")
        return "ASK FIRST, ACTIONS READY" if staff else "CHECK NEXT, ACTIONS READY"
    if (card.get("_source") or {}).get("mode") == "fallback":
        return "NO ASSESSMENT, ESCALATE"
    return "CHECK NEXT, CONTAINMENT UNCHANGED"


def _target_names(
    target: str, systems: dict[str, dict[str, Any]], owner: str | None = None
) -> str:
    if owner:
        return f"{target} ({owner})"
    names = systems.get(target, {}).get("hostnames")
    return ", ".join(names) if names else str(target)


def _through(option: dict[str, Any], owners: dict[str, Any]) -> str:
    text = option["name"]
    if option.get("layer"):
        text += f" (layer {option['layer']})"
    if option["soc_can_change"]:
        return text + ", the SOC can change it"
    who = owners.get(option.get("owner") or "", {})
    if not who:
        return text + ", the SOC cannot change it: ask the system's owner"
    return f"{text}, ask {who.get('name')} ({who.get('how_to_reach', '')})"


def _options_lines(card: dict[str, Any], owners: dict[str, Any]) -> list[str]:
    """What can be done to the system at all, before what is recommended."""
    disruption = card.get("disruption") or {}
    options = disruption.get("options") or []
    if (card.get("assessment") or {}).get("verdict") == "not_hostile" or not options:
        return []
    sid = disruption.get("system")
    if all(o["state"] == "unknown" for o in options):
        return [
            f"   Options for {sid or 'this system'}: not recorded in prep, so each "
            "action below says what it depends on"
        ]
    out = [f"   Options for {sid}, least disruptive first:"]
    for o in options:
        if o["protected"]:
            text = "protected, never"
        elif o["state"] == "available":
            text = _through(o, owners)
            if o.get("last_resort"):
                text = f"last resort. {text}"
            if o["automation_candidate"]:
                text += ". Reversible: candidate for automation"
        else:
            text = "not possible" if o["state"] == "none" else "not recorded in prep"
        out.append(f"     {o['label']}: {text}")
    return out


def _ask_lines(
    card: dict[str, Any], held: list[dict[str, Any]], pack: dict[str, Any], lead: str
) -> list[str]:
    """Whom to ask before disrupting anything, and what happens if nobody answers."""
    staff = (card.get("case") or {}).get("staff") or []
    owners = pack["contacts"].get("owners", {})
    system = systems_by_id(pack).get(card.get("system_id") or "", {})
    owner = owners.get(system.get("owner") or "", {})
    calls = [f"{owner['name']} ({owner.get('how_to_reach', '')})"] if owner.get("name") else []
    for w in held:
        who = w.get("account_owner") or {}
        if who.get("name"):
            calls.append(f"{who['name']} ({who.get('how_to_reach', '')})")
    out = []
    if staff:
        out.append(
            f"   ASK NOW: {', '.join(staff)} or their manager. Was this them, and is it "
            "approved? Call or meet them; do not use the account in question"
        )
    if calls:
        out.append(
            f"   {'Or ask' if staff else 'ASK NOW'}: {', '.join(dict.fromkeys(calls))}"
            + ("" if staff else ". Is this expected work?")
        )
    out.append("   Paste the answer with: result --from org <who said what, and how you reached them>")
    if any(w["hold"] == "proof" for w in held):
        out.append(
            f"   No answer in {ask_minutes(pack)} min: {lead} decides. Waiting never turns "
            "into containment by itself"
        )
    return out


def _undo_lines(card: dict[str, Any], pack: dict[str, Any], lead: str) -> list[str]:
    """When the verdict drops: what earlier cards advised, and how to take it back."""
    a = card.get("assessment") or {}
    now = {(i["action_id"], i["target"]) for i in card.get("containment") or []}
    advised = [
        x
        for x in (card.get("case") or {}).get("advised") or []
        if (x["action_id"], x["target"]) not in now
    ]
    if not advised or (a.get("verdict") == "intrusion" and a.get("confidence") == "high"):
        return []
    acts, systems = actions(pack), systems_by_id(pack)
    cleared = a.get("verdict") == "not_hostile"
    out = [
        "   DID YOU ACT ON AN EARLIER CARD? "
        + (
            f"This looks harmless now. {lead} agrees each undo:"
            if cleared
            else "Leave it in place until this is settled. To undo it later:"
        )
    ]
    for x in advised:
        act = acts.get(x["action_id"], {})
        out.append(
            f"   - {act.get('label', x['action_id'])}: "
            f"{_target_names(x['target'], systems)} (card {x['step']}). "
            f"Undo: {act.get('undo') or 'not recorded in prep, ask the owner'}"
        )
    return out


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

    def sme_line(sme: dict[str, Any], does: str = "") -> str:
        who = sme.get("name") or "no contact in prep, ask the incident lead"
        how = f" ({sme['how_to_reach']})" if sme.get("how_to_reach") else ""
        return (
            f"     CONFIRM WITH {sme['role'].upper()} for {sme['system']}: "
            f"{who}{how}{does}"
        )

    decision = card["decision"]["value"]
    contain = decision == "contain_now"
    host = card.get("host") or card.get("system_id") or "unknown system"
    out.append(bar)
    out.append(
        f" FIRST MOVES  |  {banner_for(card)}  |  {host}  |  stage: {card.get('stage', 'unclear')}"
    )
    out.append(bar)
    src = card.get("_source", {})
    refusal = src.get("refusal")
    if refusal:
        why = f"reason: {refusal.get('reason') or 'not given'}"
        if not refusal.get("explained"):
            why += ", not explained by the provider"
        out.append(f" MODEL REFUSED: {refusal.get('model') or 'the model'} ({why})")
        out.append("   This says nothing about whether the alert is real. Work the card below,")
        out.append("   or choose another provider with 'use' and send the alert again.")
    if src.get("mode") == "fallback":
        out.append(
            f" [pack rules only, no model: keyword routing, not proof. {src.get('reason', '')}]"
        )
        if not card.get("containment"):
            out.append(f" No model judged this alert. CALL {lead_txt}, and run the check below.")
    branch = card.get("branch") or {}
    if branch.get("early_check"):
        out.append(f" ! {branch['early_check']}")
    if branch.get("step", 1) > 1:
        out.append(f" Branch {branch['step']}, after your check ({ANALYST_REPORTED}):")
        out.append(f"   {branch.get('check_result_summary') or ''}")
        if branch.get("open_check"):
            out.append(f" ! That was another alert. Still unanswered: {branch['open_check']}")
        case = card.get("case") or {}
        if (card.get("assessment") or {}).get("verdict") != "not_hostile":
            for q in case.get("open_questions") or []:
                if q != branch.get("open_check"):
                    out.append(f" ! Also still unanswered: {q}")
        if case.get("same_act"):
            out.append(
                f" ! Probably the same act seen by a second system "
                f"({', '.join(case['same_act'])}, within {caselib.SAME_ACT_SECONDS // 60} "
                "min). Count it once"
            )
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
    if facts.get("source_note"):
        out.append(f" ! {facts['source_note']}")
    if card.get("needs_input"):
        out.append(" ! System not in prep. Answer these next (paste with 'result'):")
        for q in card.get("needs_input", []):
            out.append(f"     - {q}")

    a = card.get("assessment") or {}
    out.append("")
    out.append(
        "1. INTRUSION?  no assessment"
        if src.get("mode") == "fallback"
        else f"1. INTRUSION?  {str(a.get('verdict', 'unclear')).replace('_', ' ')}, "
        f"{str(a.get('confidence', 'lower')).upper()} confidence"
    )
    for o in a.get("observations", []):
        out.append(f"   + {o}")
    for u in a.get("uncertainty", []):
        out.append(f"   ? {u}")
    out.append(f"   Decision: {card['decision'].get('reason', '')}")
    state = card.get("state") or {}
    cleared = a.get("verdict") == "not_hostile"
    if state.get("contained") and state.get("change") != "contain" and cleared:
        out.append(
            f"   Containment state: keep {', '.join(state['contained'])} contained until "
            f"{lead_txt} agrees to undo it; part 3 says how."
        )
    elif state.get("contained") and state.get("change") != "contain":
        out.append(
            f"   Containment state: unchanged. Keep {', '.join(state['contained'])} "
            "contained; nothing here justifies a release."
        )
    elif not contain:
        out.append("   Containment state: unchanged.")

    fc = card.get("fastest_check")
    out.append("")
    label = (
        "run after ending the sessions, helps decide whether the reset is needed"
        if any(
            w.get("ready") and not w.get("last_resort") and not w.get("hold")
            for w in card.get("withheld", [])
        )
        else "run it now; it helps decide whether the actions in part 3 go ahead"
        if any(w.get("hold") for w in card.get("withheld", []))
        else "run after acting, supports a release review"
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
        place = fc.get("lookup") or {}
        if place:
            took = place.get("typical_minutes")
            out.append(
                f"   Ask: {place.get('name', fc['tool_id'])}, {place.get('where', '')}"
                + (f" (usually {took} min)" if took else "")
                + f"  [{fc.get('execution_status')}]"
            )
        elif fc.get("result_from") == "org":
            out.append(
                f"   Ask: a person or a company record, not a log  [{fc.get('execution_status')}]"
            )
        else:
            out.append(
                f"   In: {fc.get('tool_id') or 'no tool in prep, use whatever log answers the question'}  [{fc.get('execution_status')}]"
            )
        for line in str(fc.get("query", "")).splitlines() or [""]:
            out.append(f"     {line}")
        if fc.get("schema_note"):
            out.append(f"   Fields: {fc['schema_note']}")
        seen = fc.get("observation")
        if seen:
            mark = "! " if seen["state"] in ("too_early", "logging_off") else ""
            out.append(f"   {mark}{seen['text']}")
        out.append(
            f"   Threshold: {fc.get('threshold', '')}  [{fc.get('source_tag')}, untested]"
        )
        if fc.get("if_positive"):
            out.append(f"   If positive: {fc['if_positive']}")
        if fc.get("if_negative"):
            out.append(f"   If negative: {fc['if_negative']}")
        for k in ("time_note", "zone_note", "tool_note", "field_note"):
            if fc.get(k):
                out.append(f"   ! {fc[k]}")
        if fc.get("then"):
            out.append(f"   After that: {fc['then']}")
        source = fc.get("result_from")
        if source in RESULT_SOURCES:
            out.append(f"   Then paste what you found with: result --from {source}")
            out.append(
                f"   (this check reads {RESULT_SOURCES[source]}; if yours came from "
                "elsewhere, say host, identity, network or org)"
            )
        else:
            out.append("   Then paste what you found with: result --from <who recorded it>")
            out += [f"     {k}: {v}" for k, v in RESULT_SOURCES.items()]
            out.append("     Not sure: network, it claims less")

    out.append("")
    out.append("3. CONTAIN NOW" if card.get("containment") else "3. CONTAINMENT")
    if card.get("lockout_note"):
        out.append(f"   ! {card['lockout_note']}")
    out += _options_lines(card, owners)
    held = [w for w in card.get("withheld", []) if w.get("hold")]
    if held:
        out += _ask_lines(card, held, pack, lead_txt)
    elif not card.get("containment"):
        out.append("   Nothing to do now.")
    out += _undo_lines(card, pack, lead_txt)
    shown_steps: dict[tuple[Any, ...], str] = {}
    for item in card.get("containment", []):
        act = acts.get(item.get("action_id"), {})
        target = item.get("target")
        duration = f" for {item['duration']}" if item.get("duration") else ""
        out.append(
            f"   - {act.get('label', item.get('action_id'))}: {_target_names(target, systems, item.get('system'))}{duration}"
        )
        if item.get("why"):
            out.append(f"     Why: {item['why']}")
        sme = item.get("confirm_with")
        steps = act.get("procedure", [])
        if sme:
            steps = act.get("embedded_procedure") or EMBEDDED_STEPS
        same = (item.get("action_id"), item.get("capability_basis"), *steps)
        first = shown_steps.setdefault(same, str(target))
        if item.get("capability_basis") and first == target:
            out.append(f"     Fits: {item['capability_basis']}")
        if act.get("stops") and first == target:
            out.append(f"     Stops: {act['stops']}")
        if item.get("carried_over"):
            out.append(
                "     Carried over from the last card: the new result does not change it"
            )
        if item.get("beyond_smaller"):
            out.append(f"     A smaller action would miss: {item['beyond_smaller']}")
        if item.get("smaller_first"):
            out.append(f"     ! {item['smaller_first']}")
        if item.get("recheck"):
            out.append(f"     ! {item['recheck']}")
        if item.get("depends_on"):
            out.append(f"     ! DEPENDS ON: {item['depends_on']}")
        if item.get("through") and not sme:
            out.append(f"     Through: {_through(item['through'], owners)}")
        if item.get("lockout_risk"):
            out.append(f"     ! LOCKOUT RISK: {item['lockout_risk']}")
        if item.get("note"):
            out.append(f"     ! {item['note']}")
        if act:
            approver = act.get("approver", "analyst")
            owner = item.get("account_owner")
            if owner:
                out.append(sme_line(owner, ". The account belongs to it: they act"))
                stored = (
                    "end any session it holds, and expect it to reconnect"
                    if act.get("keeps_credential")
                    else "its copy must change too"
                )
                out.append(sme_line(sme, f". It stores the credential: {stored}"))
            elif sme:
                out.append(sme_line(sme))
            if approver != "analyst":
                out.append(f"     Approver: {approver}. CALL NOW: {lead_txt}")
            elif not sme:
                out.append("     Approver: you (analyst)")
            if first != target:
                out.append(f"     Steps: the same as for {first} above")
                continue
            out.append(f"     Preserve first: {act.get('preserve_first', '')}")
            for n, step in enumerate(steps, 1):
                out.append(f"       {n}. {step}")
    for u in card.get("unavailable", []):
        label = acts.get(u["action_id"], {}).get("label", u["action_id"])
        instead = " or ".join(u.get("instead") or []) or "ask the system's owner"
        out.append(
            f"   - NOT POSSIBLE, {label.lower()}: {_target_names(u['target'], systems)}. "
            f"{u['system']} has no such control. Instead: {instead}"
        )
    forbidden: dict[tuple[str, str], dict[str, Any]] = {}
    for b in card.get("blocked_by_pack", []) + card.get("do_not", []):
        what = acts.get(b["action_id"], {}).get("label", b["action_id"]).lower()
        line = forbidden.setdefault(
            (b["target"], b.get("reason", "")), dict(b, labels=[])
        )
        if what not in line["labels"]:
            line["labels"].append(what)
    for b in forbidden.values():
        who = owners.get(b.get("contact") or "", {})
        call = (
            f", call {who.get('name')} ({who.get('how_to_reach', '')})"
            if who
            else (f", call {lead_txt}" if b.get("contact") == "incident_lead" else "")
        )
        out.append(
            f"   - DO NOT {' or '.join(b['labels'])}: "
            f"{_target_names(b['target'], systems)}. {b.get('reason', '')}{call}"
        )
    for w in card.get("withheld", []):
        if not w.get("ready"):
            continue
        label = acts.get(w["action_id"], {}).get("label", w["action_id"])
        if w.get("hold"):
            shown = _target_names(w["target"], systems, w.get("system"))
            out.append(f"   - READY, not yet: {label}: {shown}")
            if w.get("why"):
                out.append(f"     Why it may be needed: {w['why']}")
            if w["hold"] == "ask":
                out.append(
                    "     Ending these sessions stops whatever is running in them. Do it "
                    f"if they say no, or give no answer in {ask_minutes(pack)} min"
                )
            else:
                out.append(f"     It {w['needs']}")
            if w.get("lockout_risk"):
                out.append(f"     ! LOCKOUT RISK: {w['lockout_risk']}")
            for who in (w.get("account_owner"), w.get("confirm_with")):
                if who:
                    out.append(sme_line(who, ". Warn them now"))
            if w.get("through") and not w.get("confirm_with"):
                out.append(f"     Through: {_through(w['through'], owners)}")
            if w.get("depends_on"):
                out.append(f"     ! DEPENDS ON: {w['depends_on']}")
            continue
        if w.get("last_resort"):
            out.append(f"   - LAST RESORT, not yet: {label}: {w['target']}")
            out.append(f"     Why last: {w['last_resort']}")
            out.append(f"     It needs {LAST_WHEN}")
            continue
        out.append(f"   - SECOND STEP, not yet: {label}: {w['target']}")
        out.append(f"     Do it when {RESET_WHEN}")
        if w.get("through"):
            out.append(f"     Through: {_through(w['through'], owners)}. Warn them now")
    waiting = [w for w in card.get("withheld", []) if not w.get("ready")]
    if waiting:
        out.append(
            "   If the check does not clear it:"
            if (fc or {}).get("purpose") == "clear"
            else "   If the check is positive:"
        )
        for w in waiting:
            act = acts.get(w.get("action_id"), {})
            shown = (
                f"a credential for {w.get('target')}, not yet known"
                if w.get("credential_unknown")
                else _target_names(w.get("target"), systems, w.get("system"))
            )
            out.append(f"   - {act.get('label', w.get('action_id'))}: {shown}")
            out.append(f"     Not now: {w.get('needs', '')}")
            if w.get("depends_on"):
                out.append(f"     ! DEPENDS ON: {w['depends_on']}")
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
            + (" (not decided by your organisation)" if pol.get("undecided") else "")
            + ", disruptive actions need "
            + str(pol.get("disruptive_action_proof")).replace("_", " ")
            + f". Posture: {str(pol.get('posture')).replace('_', ' ')}"
        )
    if notes:
        out.append("")
        out.append("Validator notes:")
        for n in notes[:10]:
            out.append(f"   * {n}")
    out.append(bar)
    return "\n".join(out)
