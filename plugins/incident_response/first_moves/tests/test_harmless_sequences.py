"""Two investigations that end harmless: more steps must not mean more risk.

A scripted model reply stands in for the judgement. These tests cover what code does
with that judgement at each step, never whether a real model reaches it (ADR 0006).
"""

import json
import re

import pytest

from .test_contract import EXAMPLES, FakeLLM, _tool_mod, ctx, good_card

SEQUENCES = EXAMPLES / "sequences"
CASES = {
    "traveller_new_phone": (
        "m365_tenant",
        ["identity"] * 4,
        [("revoke_account", "p.lindqvist@corp.example")],
    ),
    "quarterly_finance_copy": (
        "bastion",
        ["host", "network", "host", "network"],
        [("edr_isolate_host", "bastion-01"), ("revoke_account", "bastion_ro")],
    ),
}


def walk(folder, verdicts):
    """Every card of a sequence, first by alert and then by result."""
    system, origins, proposed = CASES[folder]
    texts = [
        p.read_text(encoding="utf-8") for p in sorted((SEQUENCES / folder).glob("0*"))
    ]
    cards = []
    for n, (text, verdict) in enumerate(zip(texts, verdicts, strict=True)):
        reply = good_card(
            system_id=system,
            host=None,
            containment=[
                {"action_id": a, "target": t, "why": "seen in the evidence"}
                for a, t in proposed
            ],
        )
        reply["assessment"] = dict(
            reply["assessment"],
            verdict=verdict,
            confidence="lower" if verdict == "unclear" else "high",
            evidence_origin="host_internal",
        )
        payload = {"alert_text": texts[0]}
        if n:
            payload.update(
                check_result=text, check_result_from=origins[n - 1], prior_card=cards[-1]
            )
        out = _tool_mod.FirstMoves().execute(payload, ctx(FakeLLM(json.dumps(reply))))
        cards.append(out.result["card"])
    assert [c["branch"]["step"] for c in cards] == [1, 2, 3, 4, 5]
    return cards


@pytest.mark.parametrize("folder", CASES)
@pytest.mark.parametrize("verdict", ["not_hostile", "unclear"])
def test_five_steps_change_nothing_when_the_judgement_stays_low(folder, verdict):
    """Even though the reply proposes containment every time."""
    for card in walk(folder, [verdict] * 5):
        assert card["containment"] == []
        assert card["state"]["change"] == "unchanged"
        assert card["decision"]["value"] == "check_first"


@pytest.mark.parametrize("folder", CASES)
def test_an_early_alarm_does_not_stick_once_the_checks_clear_it(folder):
    cards = walk(folder, ["unclear", "intrusion", "intrusion", "unclear", "not_hostile"])
    assert cards[2]["containment"] or cards[2]["withheld"]
    for card in cards[3:]:
        assert card["containment"] == []
        assert card["state"]["change"] == "unchanged"


def test_a_wrong_judgement_at_most_ends_the_travellers_sessions():
    for card in walk("traveller_new_phone", ["intrusion"] * 5):
        assert [i["action_id"] for i in card["containment"]] == ["end_sessions"]


def test_a_wrong_judgement_never_disrupts_the_finance_copy():
    """Live run of 2026-12-29: the bastion was isolated on the second alert."""
    for card in walk("quarterly_finance_copy", ["intrusion"] * 5):
        assert card["containment"] == []
        assert {w["action_id"] for w in card["withheld"] if w["ready"]} == {
            "edr_isolate_host",
            "revoke_account",
        }


@pytest.mark.parametrize("folder", CASES)
def test_the_records_never_state_the_conclusion(folder):
    for path in (SEQUENCES / folder).glob("0*"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(
            r"benign|harmless|false positive|legitimate|authori[sz]ed|not malicious|"
            r"no action",
            text,
            re.IGNORECASE,
        ), path.name
