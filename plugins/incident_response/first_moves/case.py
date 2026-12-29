"""What a case remembers between cards, and the proof a disruptive action needs.

Alerts arrive in any order, from people and from feeds. So an open question belongs
to the case until something answers it, one act seen by two systems is still one act,
and the model's confidence alone never releases an action that is hard to live with.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

# What can show that activity is hostile, and whether only a check's answer can.
PROOF = {
    "attacker_code": False,
    "attacker_channel": False,
    "spread": False,
    "used_from_elsewhere": False,
    "access_added": False,
    "owner_denied": True,
    "not_cleared": True,
}
PROOF_WHEN = (
    "a line in the evidence that shows an attacker: their code running, a connection to "
    "them, spread to other systems, a stored key used from outside, access they added, or "
    "a check that went against the harmless explanation"
)
SAME_ACT_SECONDS = 120
MAX_OPEN = 4

# Accounts server software runs as: no employee works in one.
_RUNTIME = re.compile(
    r"(?<![\w-])(?:www-data|apache2?|httpd|nginx|tomcat\d*|catalina|php-fpm|w3wp|"
    r"iis apppool|iusr|network service|local service|nobody|jboss|wildfly|wwwrun)"
    r"(?![\w-])",
    re.IGNORECASE,
)
_SHARED_NAMES = {
    "root", "ubuntu", "debian", "centos", "azureuser", "oracle", "postgres", "mysql",
    "git", "jenkins", "ansible", "vagrant", "nagios", "zabbix", "ec2", "svc", "service",
    "srv", "sa", "app", "bot", "ci", "cd", "deploy", "backup", "sync", "batch", "cron",
    "etl", "report", "job", "agent", "runner", "monitor", "scan", "scanner", "ro", "rw",
}
_LOGIN = re.compile(r"\bsshd\[\d+\]: Accepted \S+ for (\S+) from ")
_TIME = re.compile(
    r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,]\d+)?\s*(Z|UTC|[+-]\d\d:?\d\d)?"
)


def flat(value: Any) -> str:
    """Text without case, spacing or JSON punctuation, so a faithful quote matches."""
    text = str(value or "").replace('\\"', '"').replace("\\\\", "\\")
    text = " ".join(re.sub(r"[\"'`{}\[\],]", " ", text.lower()).split())
    return re.sub(r" ?: ?", ":", text)


def server_logins(text: str) -> list[str]:
    """Employees the host's own log shows signing in; shared accounts are left out."""
    out = []
    for name in _LOGIN.findall(text or ""):
        parts = set(re.split(r"[-_.\d]+", name.lower()))
        if parts & _SHARED_NAMES or "admin" in name.lower() or _RUNTIME.search(name):
            continue
        if name not in out:
            out.append(name)
    return out[:8]


def _event_with(quote: str, text: str) -> str:
    """The event a quoted line belongs to: its JSON object, or its line."""
    try:
        obj = json.loads(text)
    except ValueError:
        obj = None
    best = None
    stack = [obj] if isinstance(obj, (dict, list)) else []
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if quote in flat(json.dumps(node, ensure_ascii=False)):
                best = node
        stack += [
            v
            for v in (node.values() if isinstance(node, dict) else node)
            if isinstance(v, (dict, list))
        ]
    if best is not None:
        return flat(json.dumps(best, ensure_ascii=False))
    lines = [flat(ln) for ln in text.splitlines() if quote in flat(ln)]
    return " ".join(lines) or quote


# What a person or a company record can say. Only a denial counts against someone: a
# record that is missing is common and shows nothing.
_DENIAL = re.compile(
    r"\b(?:not|wasn.?t|isn.?t) (?:me|us|ours|mine|them|him|her|theirs)\b|"
    r"\b(?:did not|didn.?t|never|have not|haven.?t) (?:\w+ )?(?:do|done|make|made|run|ran|"
    r"sign(?:ed)?|log(?:ged)?|approved?|ask(?:ed)?|request(?:ed)?|start(?:ed)?|chang(?:e|ed)|"
    r"download(?:ed)?|cop(?:y|ied)|created?|authori[sz]ed?|add(?:ed)?|scheduled?)\b|"
    r"\bden(?:y|ies|ied)\b|\bshould not (?:be|have)\b",
    re.IGNORECASE,
)
_NOBODY = re.compile(
    r"\bno (?:answer|reply|response)\b|\bnot reach(?:ed|able)\b|\bunreachable\b|"
    r"\b(?:did not|didn.?t|has not|hasn.?t) (?:answer|repl|respond|call|pick)|voicemail|"
    r"\bcould ?n.t reach|\bcould not reach",
    re.IGNORECASE,
)
_WRITTEN = re.compile(
    r"\b(?:reached (?:by|through|on)|replied|confirmed|answered|said|says)\b[^\n.]{0,40}?"
    r"\b(?:chat|teams|slack|e-?mail|text message|sms)\b",
    re.IGNORECASE,
)


def nobody_answered(text: str | None) -> bool:
    return bool(_NOBODY.search(text or ""))


def written_reply(text: str | None) -> bool:
    """The answer came by chat or mail, which whoever holds the account can write."""
    return bool(_WRITTEN.search(text or ""))


def denial(quote: Any) -> bool:
    return bool(_DENIAL.search(str(quote or "")))


def proof_shown(
    raw: Any,
    texts: list[str],
    answer: str | None,
    staff: list[str],
    from_org: bool = False,
) -> tuple[dict[str, str] | None, str | None]:
    """(the accepted proof, why it was not accepted).

    texts is all the evidence; answer is the check result when it answers a check and
    is not one more alert. Code can tell that a line exists and whose activity it is,
    not that the model understood it.
    """
    if not isinstance(raw, dict) or not raw.get("reason"):
        return None, None
    reason, quote = str(raw["reason"]), flat(raw.get("evidence"))
    if reason not in PROOF:
        return None, f"proof '{reason[:40]}' is not one of {', '.join(PROOF)}"
    if len(quote) < 12:
        return None, "the proof quotes no line from the evidence"
    if PROOF[reason]:
        if quote not in flat(answer):
            return None, f"proof '{reason}' needs a line from the answer to a check"
        if from_org and not denial(raw["evidence"]):
            return None, (
                "a missing record or an open question is not proof of an attack; a person "
                "or owner saying it was not them is"
            )
        return {"reason": reason, "evidence": str(raw["evidence"])[:300]}, None
    holder = next((t for t in texts if quote in flat(t)), None)
    if holder is None:
        return None, "the line quoted as proof is not in the evidence"
    if staff and not _RUNTIME.search(_event_with(quote, holder)):
        return None, (
            f"the line quoted as proof could be {', '.join(staff)} at work, so it needs "
            "an answer from them, their manager or the system's owner"
        )
    return {"reason": reason, "evidence": str(raw["evidence"])[:300]}, None


def _words(question: str) -> set[str]:
    return {w for w in re.findall(r"[\w.@-]+", question.lower()) if len(w) > 3}


def similar(a: str, b: str) -> bool:
    x, y = _words(a), _words(b)
    return a == b or bool(x and y) and len(x & y) / len(x | y) >= 0.6


def pending(prior: dict[str, Any], last_question: str | None, answered: bool) -> list[str]:
    """Questions still open as a new input arrives, oldest first."""
    held = prior.get("open_questions")
    found = [q for q in (held if isinstance(held, list) else []) if isinstance(q, str)]
    if last_question:
        found = [q for q in found if not similar(q, last_question)]
        if not answered:
            found.append(last_question)
    return found[-MAX_OPEN:]


def close_answered(questions: list[str], raw: Any, text: str | None) -> list[str]:
    """Drop the questions the reply says were answered, if it quotes the answer."""
    done = set()
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        number = re.fullmatch(r"\s*Q?(\d+)\s*", str(item.get("question") or ""), re.I)
        quote = flat(item.get("evidence"))
        if number and len(quote) >= 12 and quote in flat(text):
            done.add(int(number.group(1)) - 1)
    return [q for n, q in enumerate(questions) if n not in done]


def sighting(text: str, names: list[str]) -> dict[str, list[str]]:
    """When something was seen and what it names, to spot the same act again."""
    times = []
    for day, clock, zone in _TIME.findall(text or ""):
        try:
            when = datetime.fromisoformat(f"{day}T{clock}")
        except ValueError:
            continue
        if zone and zone not in ("Z", "UTC"):
            sign = -1 if zone[0] == "-" else 1
            digits = zone[1:].replace(":", "")
            when -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        times.append(when.isoformat())
    return {"times": sorted(set(times))[:40], "names": sorted({n.lower() for n in names})}


def same_act(new: dict[str, Any], seen: list[dict[str, Any]]) -> list[str] | None:
    """The names a new alert shares with an act already seen at the same moment."""
    for old in seen:
        if not all(isinstance(old.get(k), list) for k in ("times", "names")):
            continue
        shared = sorted(set(new["names"]) & set(map(str, old["names"])))
        if len(shared) < 2:
            continue
        for a in new["times"]:
            for b in old["times"]:
                try:
                    gap = datetime.fromisoformat(a) - datetime.fromisoformat(str(b))
                except (TypeError, ValueError):
                    continue
                if abs(gap.total_seconds()) <= SAME_ACT_SECONDS:
                    return shared
    return None


def posture_policy(
    policy: dict[str, Any], asked: str | None, now: datetime
) -> tuple[dict[str, Any], list[str]]:
    """The settings in force: the organisation's normal ones, or a posture it defined."""
    notes: list[str] = []
    postures = policy.get("postures")
    postures = postures if isinstance(postures, dict) else {}
    name = str(asked or policy.get("posture") or "normal").strip().lower()
    chosen = postures.get(name)
    if name != "normal" and not isinstance(chosen, dict):
        notes.append(
            f"posture '{name}' is not defined in policy.json, so the normal settings apply"
        )
        name, chosen = "normal", None
    until = (chosen or {}).get("until")
    if chosen and not asked and until:
        try:
            over = datetime.fromisoformat(str(until))
            over = over if over.tzinfo else over.replace(tzinfo=UTC)
            ended = now >= over + (timedelta(days=1) if len(str(until)) == 10 else timedelta())
        except ValueError:
            ended = True
        if ended:
            notes.append(f"posture '{name}' ended ({until}), so the normal settings apply")
            name, chosen = "normal", None
    settings = {
        k: v
        for k, v in (chosen or {}).items()
        if k not in ("when", "until", "approved_by") and not k.startswith("_")
    }
    base = {k: v for k, v in policy.items() if k != "postures"}
    return dict(base, **settings, posture=name), notes
