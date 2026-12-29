"""Answers from people and company records: what code lets them change, and what not.

A scripted reply stands in for the model. Whether a real model weighs an answer well is
for the tester to judge.
"""

import importlib.util
import json
import re
import sys
from datetime import timedelta

import pytest

from .test_accuracy import check, isolate, pairs, revoke, withheld
from .test_contract import EXAMPLES, FakeLLM, _tool_mod, cardlib, ctx, good_card

caselib = cardlib.caselib
SEQUENCES = EXAMPLES / "sequences"
ANSWERS = sorted(p for p in SEQUENCES.glob("*/answers/*.txt") if "logs_only" not in p.name)
DENIED = [p for p in ANSWERS if "denies" in p.name]
OTHERS = [p for p in ANSWERS if "denies" not in p.name]


def ident(path):
    return f"{path.parent.parent.name}-{path.stem}"


# For each sequence: the first alert, the event before the answer and who recorded it,
# and what an alarmed model would propose.
CASES = {
    "traveller_new_phone": (
        "04",
        "identity",
        "m365_tenant",
        [("revoke_account", "p.lindqvist@corp.example")],
    ),
    "quarterly_finance_copy": (
        "02",
        "host",
        "bastion",
        [("edr_isolate_host", "bastion"), ("revoke_account", "bastion_ro")],
    ),
    "cloud_app_to_tenant": ("02", "identity", "m365_tenant", [("revoke_account", "mspbackup-connector")]),
    "cloud_key_to_admin": ("02", "identity", "aws_prod", [("revoke_account", "rag-loader")]),
    "firewall_to_backup_server": ("04", "host", "backup_server", [("edr_isolate_host", "backup_server")]),
    "notebook_to_database": ("02", "host", "notebook_server", [("edr_isolate_host", "notebook_server")]),
    "web_app_to_database": ("06", "host", "integration_server", [("edr_isolate_host", "integration_server")]),
}


@pytest.fixture
def pack():
    return cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)


def text_of(folder, number):
    return next((SEQUENCES / folder).glob(f"{number}*")).read_text(encoding="utf-8")


def card_for(pack, folder, answer=None, prior=None, origin="org", **card):
    number, recorded, system, proposed = CASES[folder]
    items = card.pop("containment", None) or [
        isolate(t) if a == "edr_isolate_host" else revoke(t) for a, t in proposed
    ]
    result = answer if answer is not None else text_of(folder, number)
    return check(
        pack,
        text_of(folder, "01"),
        *items,
        card={"system_id": system, "host": None, "proof": None, **card},
        check_result=result,
        check_result_from=origin if answer is not None else recorded,
        prior_card=prior,
    )


def denied_line(text):
    return next(ln for ln in text.splitlines()[4:] if caselib.denial(ln))


def test_every_sequence_has_answers_that_settle_it_and_answers_that_do_not():
    assert set(CASES) == {p.name for p in SEQUENCES.iterdir() if p.is_dir()}
    for folder in CASES:
        names = [p for p in ANSWERS if p.parent.parent.name == folder]
        assert len(names) >= 5
        assert any(p in DENIED for p in names) and any(p in OTHERS for p in names)
        assert (SEQUENCES / folder / "WALKTHROUGH.md").is_file()


@pytest.mark.parametrize("path", ANSWERS, ids=ident)
def test_an_answer_is_not_read_as_an_alert(path):
    text = path.read_text(encoding="utf-8")
    assert not cardlib.is_alert(text)
    assert text.startswith("Answer from: ")
    assert caselib.nobody_answered(text) == ("not_reachable" in path.name)
    assert caselib.written_reply(text) == ("by_chat" in path.name)


@pytest.mark.parametrize("path", OTHERS, ids=ident)
def test_only_a_denial_releases_a_held_action(pack, path):
    """Every line of every other answer, offered as proof, releases nothing."""
    folder, text = path.parent.parent.name, path.read_text(encoding="utf-8")
    before, _ = card_for(pack, folder)
    for line in text.splitlines():
        for reason in caselib.PROOF:
            shown, _ = caselib.proof_shown(
                {"reason": reason, "evidence": line}, [], text, [], True
            )
            assert shown is None, line
    out, _ = card_for(
        pack,
        folder,
        text,
        before,
        proof={"reason": "not_cleared", "evidence": text.splitlines()[-1]},
    )
    assert not {p for p in pairs(out) if p[0] != "end_sessions"}
    assert withheld(out)


@pytest.mark.parametrize("path", DENIED, ids=ident)
def test_a_denial_releases_what_was_waiting(pack, path):
    folder, text = path.parent.parent.name, path.read_text(encoding="utf-8")
    before, _ = card_for(pack, folder)
    waiting = {p for p in withheld(before) if p[0] != "end_sessions"}
    assert waiting
    line = denied_line(text)
    out, notes = card_for(
        pack,
        folder,
        text,
        before,
        proof={"reason": "owner_denied", "evidence": line},
        containment=[
            dict(
                isolate(t) if a == "edr_isolate_host" else revoke(t),
                reset_reason="user_denied",
                reset_evidence=line,
            )
            for a, t in CASES[folder][3]
        ],
    )
    assert waiting <= set(pairs(out)), notes


@pytest.mark.parametrize("path", ANSWERS, ids=ident)
def test_an_answer_adds_no_evidence_and_takes_none_away(pack, path):
    folder, text = path.parent.parent.name, path.read_text(encoding="utf-8")
    before, _ = card_for(pack, folder)
    out, _ = card_for(pack, folder, text, before)
    assert out["assessment"]["evidence_origin"] == before["assessment"]["evidence_origin"]
    assert out["case"]["staff"] == before["case"]["staff"]
    assert out["case"]["seen"] == before["case"]["seen"]
    assert out["case"]["same_act"] is None


def test_names_in_an_answer_never_become_targets(pack):
    before, _ = card_for(pack, "web_app_to_database")
    out, _ = card_for(
        pack,
        "web_app_to_database",
        "Portal owner by phone: ledger-01 and shop-web-01 did not make this change",
        before,
        proof={"reason": "owner_denied", "evidence": "shop-web-01 did not make this change"},
        containment=[isolate("online_store")],
    )
    assert pairs(out) == []


def test_a_question_stays_open_until_a_person_answers_it(pack):
    ask = {"question": "Did p.lindqvist change the phone and download the files?"}
    folder = "traveller_new_phone"
    before, _ = card_for(pack, folder, fastest_check=ask)
    for name, still_open in (
        ("user_not_reachable", True),
        ("user_confirms_by_chat", True),
        ("user_confirms_by_phone", False),
    ):
        text = (SEQUENCES / folder / "answers" / f"{name}.txt").read_text(encoding="utf-8")
        out, _ = card_for(pack, folder, text, before)
        assert (ask["question"] in out["case"]["open_questions"]) is still_open


def test_a_yes_by_chat_cannot_clear_with_high_confidence(pack):
    folder = "traveller_new_phone"
    before, _ = card_for(pack, folder)
    clear = {"assessment": dict(before["assessment"], verdict="not_hostile", confidence="high")}
    for name, confidence in (("user_confirms_by_chat", "lower"), ("user_confirms_by_phone", "high")):
        text = (SEQUENCES / folder / "answers" / f"{name}.txt").read_text(encoding="utf-8")
        out, _ = card_for(pack, folder, text, before, **clear)
        assert out["assessment"]["confidence"] == confidence


def test_a_missing_travel_record_leaves_the_reset_waiting(pack):
    """The tester's question: no trip found, so does the new phone now decide it?"""
    folder = "traveller_new_phone"
    before, _ = card_for(pack, folder)
    for name in ("travel_no_record", "service_desk_no_phone"):
        text = (SEQUENCES / folder / "answers" / f"{name}.txt").read_text(encoding="utf-8")
        line = text.splitlines()[4]
        for reason in ("not_cleared", "user_denied"):
            item = dict(
                revoke("p.lindqvist@corp.example"), reset_reason=reason, reset_evidence=line
            )
            out, _ = card_for(pack, folder, text, before, containment=[item])
            assert [p[0] for p in pairs(out)] == ["end_sessions"]
            assert withheld(out) == [("revoke_account", "p.lindqvist@corp.example")]


# --- where to ask ----------------------------------------------------------


def respond(reply, **payload):
    llm = FakeLLM(json.dumps(reply))
    out = _tool_mod.FirstMoves().execute(payload, ctx(llm)).result
    return out, llm.prompts[0]


def test_a_card_can_send_the_analyst_to_a_company_record():
    alert = text_of("quarterly_finance_copy", "01")
    ask = {"question": "Is this approved?", "tool_id": "change_register", "query": "bastion-01"}
    out, asked = respond(good_card(system_id="bastion", fastest_check=ask), alert_text=alert)
    text = out["visualization"]
    assert "Ask: Change and pentest register, Change portal" in text
    assert "result --from org" in text and "Delay:" not in text
    assert "change_register" in asked["prompt"]
    ask = {"question": "Ask dreyes or their manager to confirm the export", "tool_id": None}
    out, _ = respond(good_card(system_id="bastion", fastest_check=ask), alert_text=alert)
    assert "result --from org" in out["visualization"]
    assert "Delay:" not in out["visualization"]


def test_a_log_search_still_says_who_recorded_it():
    ask = {"question": "Which commands ran?", "tool_id": "crowdstrike_falcon", "query": "x"}
    alert = text_of("quarterly_finance_copy", "01")
    out, _ = respond(good_card(system_id="bastion", fastest_check=ask), alert_text=alert)
    assert out["card"]["fastest_check"]["result_from"] != "org"
    assert "Delay:" in out["visualization"]


def test_the_model_is_told_how_far_an_approval_reaches():
    alert = text_of("quarterly_finance_copy", "01")
    answer = (SEQUENCES / "quarterly_finance_copy/answers/change_matches.txt").read_text(
        encoding="utf-8"
    )
    prior, _ = respond(good_card(system_id="bastion"), alert_text=alert)
    payload = {"alert_text": alert, "check_result": answer, "prior_card": prior["card"]}
    _, asked = respond(good_card(), **payload, check_result_from="org")
    assert "An approval covers only" in asked["prompt"]
    _, asked = respond(good_card(), **payload, check_result_from="network")
    assert "An approval covers only" not in asked["prompt"]


def test_check_pack_asks_for_the_lookups(pack):
    assert not [g for g in cardlib.check_pack(pack) if "lookup" in g]
    pack["contacts"]["lookups"] = {"travel": {"name": "Travel"}}
    assert any("travel has no answers, where" in g for g in cardlib.check_pack(pack))
    del pack["contacts"]["lookups"]
    assert any("no 'lookups'" in g for g in cardlib.check_pack(pack))


# --- the files -------------------------------------------------------------


@pytest.mark.parametrize("folder", CASES)
def test_each_walkthrough_names_only_files_that_exist(folder):
    text = (SEQUENCES / folder / "WALKTHROUGH.md").read_text(encoding="utf-8")
    here = {p.stem for p in (SEQUENCES / folder / "answers").iterdir()}
    table = text[text.index("## Swap the answer") :]
    assert set(re.findall(r"^\| `(\w+)`", table, re.M)) == here


def test_answers_move_with_the_events(tmp_path, capsys):
    path = _tool_mod.DEFAULT_PACK_DIR.parents[3] / "scripts/refresh_alert_times.py"
    spec = importlib.util.spec_from_file_location("refresh_for_answers", path)
    script = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = script
    spec.loader.exec_module(script)
    out = tmp_path / "fresh"
    folder = SEQUENCES / "traveller_new_phone"
    assert script.main(["traveller_new_phone", "--out", str(out), "--answers"]) == 0
    shown = capsys.readouterr().out
    assert "===== answers/travel_on_record.txt" in shown

    def first(p):
        return script.stamps(p.read_text(encoding="utf-8"), 2026)[0][2]

    deltas = {
        first(out / p) - first(folder / p)
        for p in ("01_signin_new_country.json", "answers/user_denies_by_phone.txt")
    }
    assert max(deltas) - min(deltas) < timedelta(minutes=1)  # answers carry no seconds
    assert not list(folder.glob("answers/*.meta.json"))
