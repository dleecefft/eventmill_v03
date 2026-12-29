"""Confidence alone never disrupts: proof, asking first, open questions and postures."""

import copy
import json
from datetime import UTC, datetime

import pytest

from . import test_accuracy
from .test_accuracy import (
    PROOF_LINES,
    RECORDED,
    check,
    example,
    isolate,
    pairs,
    replay,
    revoke,
    withheld,
)
from .test_contract import FakeLLM, _tool_mod, cardlib, ctx, good_card, with_policy

caselib = cardlib.caselib
EXPECTED = test_accuracy.TestReplay.EXPECTED
FIN = "sequences/quarterly_finance_copy/"
WEB = "sequences/web_app_to_database/"
LOGIN, FALCON, TABLES, WHERE, CHANGE = (
    example(FIN + n)
    for n in (
        "01_first_bastion_login.txt",
        "02_stored_password_used.json",
        "03_whole_tables_copied.txt",
        "04_where_the_copy_went.txt",
        "05_change_and_history_check.txt",
    )
)
ISOLATE, SHARED = ("edr_isolate_host", "bastion"), ("revoke_account", "bastion_ro")
SESSIONS = {"action_id": "end_sessions", "target": "dreyes", "why": "cut access"}
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


@pytest.fixture
def pack():
    return cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)


def finance(pack, result=None, origin="host", prior=None, proof=None, **kw):
    return check(
        pack,
        LOGIN,
        SESSIONS,
        isolate("bastion"),
        revoke("bastion_ro"),
        card={"system_id": "bastion", "host": "bastion-01", "proof": proof, **kw},
        check_result=result,
        check_result_from=origin if result else None,
        prior_card=prior,
    )


def claim(reason, line):
    return {"reason": reason, "evidence": line}


# --- proof -----------------------------------------------------------------


def test_the_finance_copy_waits_for_the_employee(pack):
    first, _ = finance(pack)
    out, notes = finance(pack, FALCON, prior=first)
    assert pairs(out) == [] and out["decision"]["value"] == "check_first"
    assert withheld(out) == [("end_sessions", "dreyes"), ISOLATE, SHARED]
    text = cardlib.render_card(out, notes, pack)
    assert "ASK FIRST, ACTIONS READY" in text
    assert "ASK NOW: dreyes or their manager" in text and "DBA on call" in text
    assert "No answer in 15 min" in text and "Nothing to do now" not in text


@pytest.mark.parametrize("reason", list(caselib.PROOF))
def test_an_employees_own_commands_are_not_proof(pack, reason):
    line = "sudo -u report cat /home/report/.pgpass"
    out, notes = finance(pack, FALCON, proof=claim(reason, line))
    assert pairs(out) == [] and out["case"]["proof"] is None
    assert any("answer" in n for n in notes)


def test_the_employees_denial_releases_everything_and_it_stays_released(pack):
    said = "dreyes on the phone: that was not me, I am on a train"
    first, _ = finance(pack, FALCON)
    out, _ = finance(
        pack, said, "identity", first, claim("owner_denied", "that was not me, I am on a train")
    )
    assert set(pairs(out)) == {("end_sessions", "dreyes"), ISOLATE, SHARED}
    later, _ = finance(pack, TABLES, "network", out)
    assert ISOLATE in pairs(later)


def test_a_web_server_starting_a_shell_is_proof_at_once(pack):
    alert = example(WEB + "01_shell_from_web_app.json")
    line = '"CommandLine": "sh -c id; uname -a; ulimit -a"'
    card = {"proof": claim("attacker_code", line)}
    out, _ = check(pack, alert, isolate("portal_web"), card=card)
    assert pairs(out) == [("edr_isolate_host", "portal_web")]
    out, notes = check(pack, alert, isolate("portal_web"))
    assert pairs(out) == []
    assert "CHECK NEXT, ACTIONS READY" in cardlib.render_card(out, notes, pack)


def test_a_quote_without_the_json_punctuation_still_counts(pack):
    alert = example(WEB + "01_shell_from_web_app.json")
    for line in ("CommandLine: sh -c id; uname -a", "ParentBaseFileName: php-fpm, CommandLine: sh"):
        card = {"proof": claim("attacker_code", line)}
        assert pairs(check(pack, alert, isolate("portal_web"), card=card)[0])


def test_an_employee_in_the_log_does_not_shield_a_web_shell(pack):
    alert = example(WEB + "01_shell_from_web_app.json")
    login = LOGIN.replace("bastion-01", "portal-web-01")
    line = '"CommandLine": "sh -c id; uname -a; ulimit -a"'
    out, _ = check(
        pack,
        alert,
        isolate("portal_web"),
        card={"proof": claim("attacker_code", line)},
        check_result=login,
        check_result_from="host",
    )
    assert out["case"]["staff"] == ["dreyes"]
    assert pairs(out) == [("edr_isolate_host", "portal_web")]


@pytest.mark.parametrize(
    "proof",
    [
        claim("attacker_code", "a line that is nowhere in the alert"),
        claim("attacker_code", "sh -c"),
        claim("unusual_activity", "sh -c id; uname -a; ulimit -a"),
        claim("owner_denied", "sh -c id; uname -a; ulimit -a"),
        "attacker_code",
        [],
    ],
)
def test_a_poor_proof_releases_nothing(pack, proof):
    alert = example(WEB + "01_shell_from_web_app.json")
    out, _ = check(pack, alert, isolate("portal_web"), card={"proof": proof})
    assert pairs(out) == [] and withheld(out) == [("edr_isolate_host", "portal_web")]


@pytest.mark.parametrize("name", sorted(PROOF_LINES))
def test_without_proof_a_real_attack_keeps_only_the_gentle_actions(name):
    out = replay(_tool_mod.FirstMoves(), name, proven=False)["card"]
    gentle = {p for p in EXPECTED[name] if p[0] in ("block_source_ip", "end_sessions")}
    assert set(pairs(out)) == gentle
    assert EXPECTED[name] - gentle <= set(withheld(out))


def test_the_larger_action_must_say_what_the_smaller_one_misses(pack):
    trusting = with_policy(pack, disruptive_action_proof="model_confidence")
    alert = example(WEB + "01_shell_from_web_app.json")
    out, notes = check(trusting, alert, isolate("portal_web"))
    assert "did not say what a smaller action would miss" in cardlib.render_card(
        out, notes, trusting
    )
    why = dict(isolate("portal_web"), beyond_smaller="the shell needs no account")
    out, notes = check(trusting, alert, why)
    text = cardlib.render_card(out, notes, trusting)
    assert "A smaller action would miss: the shell needs no account" in text


def test_an_owner_can_pre_approve_a_system(pack):
    tenant = cardlib.systems_by_id(pack)["portal_web"]
    tenant["pre_approved"] = {"actions": ["edr_isolate_host"], "by": "portal_owner"}
    alert = example(WEB + "01_shell_from_web_app.json")
    out, _ = check(pack, alert, isolate("portal_web"))
    assert pairs(out) == [("edr_isolate_host", "portal_web")]
    assert "pre-approved" in out["containment"][0]["note"]


def test_a_new_pack_without_disruption_levels_is_still_careful(pack):
    for act in pack["tools"]["actions"].values():
        act.pop("disruption", None)
    out, _ = finance(pack, FALCON)
    assert pairs(out) == []


# --- who is an employee ----------------------------------------------------


def test_only_a_login_the_host_recorded_names_an_employee():
    line = "sshd[1]: Accepted publickey for {} from 10.0.0.1 port 1 ssh2"
    for name in ("deploy", "root", "netadmin", "svc-etl", "www-data", "ci-runner", "ubuntu"):
        assert caselib.server_logins(line.format(name)) == []
    assert caselib.server_logins(line.format("dreyes")) == ["dreyes"]
    assert caselib.server_logins("user dreyes failed to sign in") == []


def test_a_plain_username_gets_the_two_step_reset(pack):
    out, _ = check(pack, LOGIN, revoke("dreyes"), card={"system_id": "bastion"})
    assert pairs(out) == []
    assert set(withheld(out)) == {("end_sessions", "dreyes"), ("revoke_account", "dreyes")}


# --- open questions and repeated sightings ---------------------------------


def test_questions_survive_a_stream_of_alerts(pack):
    ask = {"question": "Is the export by dreyes approved in the change register?"}
    first, _ = finance(pack, fastest_check=ask)
    other = {"question": "Which outbound connections did bastion-01 make afterwards?"}
    second, _ = finance(pack, FALCON, prior=first, fastest_check=other)
    third, notes = finance(pack, TABLES, "network", second)
    assert third["case"]["open_questions"] == [ask["question"], other["question"]]
    assert f"Also still unanswered: {ask['question']}" in cardlib.render_card(
        third, notes, pack
    )


def test_an_answer_closes_its_question_and_a_quote_closes_an_older_one(pack):
    ask = {"question": "Is the export by dreyes approved in the change register?"}
    other = {"question": "Which outbound connections did bastion-01 make afterwards?"}
    first, _ = finance(pack, fastest_check=ask)
    second, _ = finance(pack, FALCON, prior=first, fastest_check=other)
    fourth, _ = finance(pack, WHERE, "host", second)
    assert fourth["case"]["open_questions"] == [ask["question"]]
    made_up = [{"question": "Q1", "evidence": "the change register approves it all"}]
    out, _ = finance(pack, CHANGE, "identity", fourth, answered=made_up)
    assert ask["question"] in out["case"]["open_questions"]
    real = [{"question": "Q1", "evidence": "approved 2026-12-04 by the DBA lead"}]
    out, _ = finance(pack, CHANGE, "identity", fourth, answered=real)
    assert ask["question"] not in out["case"]["open_questions"]


def test_one_act_seen_by_two_systems_is_counted_once(pack):
    second, _ = finance(pack, FALCON, prior=finance(pack)[0])
    third, notes = finance(pack, TABLES, "network", second)
    assert "bastion_ro" in third["case"]["same_act"]
    assert "Count it once" in cardlib.render_card(third, notes, pack)
    later = TABLES.replace(" 22:", " 23:")
    assert finance(pack, later, "network", second)[0]["case"]["same_act"] is None


def test_the_model_is_told_what_the_case_holds(pack):
    second, _ = finance(pack, FALCON, prior=finance(pack)[0])
    llm = FakeLLM(json.dumps(good_card()))
    payload = {"alert_text": LOGIN, "check_result": TABLES, "prior_card": second}
    out = _tool_mod.FirstMoves().execute(payload, ctx(llm))
    prompt = llm.prompts[0]["prompt"]
    assert "SIGNED-IN EMPLOYEE (code-derived): dreyes" in prompt
    assert "OPEN QUESTIONS in this case: Q1:" in prompt and "count it once" in prompt
    for reason in caselib.PROOF:
        assert reason in llm.prompts[0]["system"]
    json.dumps(out.result)


@pytest.mark.parametrize("case", [None, [], "x", {"open_questions": 3, "seen": [{"times": [1]}], "staff": 2, "advised": [1, {}]}])
def test_an_older_or_broken_case_never_stops_a_card(pack, case):
    prior, _ = finance(pack)
    prior["case"] = case
    out, notes = finance(pack, FALCON, prior=prior)
    assert cardlib.render_card(out, notes, pack)


# --- undo ------------------------------------------------------------------


def test_when_the_verdict_drops_the_card_says_how_to_undo(pack):
    trusting = with_policy(pack, disruptive_action_proof="model_confidence")
    acted, _ = finance(trusting, FALCON)
    assert ISOLATE in pairs(acted)
    calm = {"assessment": dict(acted["assessment"], verdict="unclear", confidence="lower")}
    out, notes = finance(trusting, WHERE, "host", acted, **calm)
    text = cardlib.render_card(out, notes, trusting)
    assert "DID YOU ACT ON AN EARLIER CARD? Leave it in place" in text
    clear = {"assessment": dict(acted["assessment"], verdict="not_hostile")}
    out, notes = finance(trusting, CHANGE, "identity", out, **clear)
    text = cardlib.render_card(out, notes, trusting)
    assert "This looks harmless now" in text
    assert "Isolate host: bastion-01 (card 1). Undo: Release the host" in text


# --- policy and postures ---------------------------------------------------


def test_a_posture_changes_only_what_it_lists(pack):
    now_in, notes = cardlib.with_posture(pack, "high_alert", NOW)
    assert notes == [] and now_in["policy"]["posture"] == "high_alert"
    assert cardlib.policy_value(now_in, "disruptive_action_proof") == "model_confidence"
    assert cardlib.policy_value(now_in, "contain_on_sight_floor") == "off"
    out, _ = finance(now_in, FALCON)
    assert ISOLATE in pairs(out)
    assert cardlib.policy_value(pack, "disruptive_action_proof") == "evidence"


def test_the_same_code_serves_a_fast_and_a_careful_organisation(pack):
    alert = example(WEB + "01_shell_from_web_app.json").replace("portal-web-01", "fin-app-07")
    host = "fin-app-07"
    fast = with_policy(pack, disruptive_action_proof="model_confidence")
    slow = with_policy(fast, unknown_target="hold_for_lead")
    assert pairs(check(fast, alert, isolate(host))[0])
    out, _ = check(slow, alert, isolate(host))
    assert pairs(out) == [] and out["escalate_to_incident_lead"]


def test_holding_unknown_systems_does_not_send_every_employee_to_the_lead(pack):
    slow, _ = cardlib.with_posture(pack, "sensitive_period", NOW)
    out, _ = finance(slow, FALCON)
    assert ("end_sessions", "dreyes") in withheld(out)
    assert out["escalate_to_incident_lead"] == []


def test_an_unknown_or_ended_posture_falls_back_and_says_so(pack):
    now_in, notes = cardlib.with_posture(pack, "panic", NOW)
    assert now_in["policy"]["posture"] == "normal" and "not defined" in notes[0]
    dated = copy.deepcopy(pack)
    dated["policy"]["posture"] = "high_alert"
    for until, name in (("2026-12-28", "normal"), ("2026-12-29", "high_alert"), ("soon", "normal")):
        dated["policy"]["postures"]["high_alert"]["until"] = until
        now_in, notes = cardlib.with_posture(dated, None, NOW)
        assert now_in["policy"]["posture"] == name and bool(notes) == (name == "normal")


def test_check_pack_puts_the_decisions_in_front_of_the_organisation(pack, tmp_path):
    result = _tool_mod.FirstMoves().execute({"action": "check_pack"}, ctx()).result
    text = result["visualization"]
    for word in ("high_alert", "sensitive_period", "ask_minutes", "the incident lead decides"):
        assert word in text
    assert not any(g.startswith("policy") for g in result["gaps"])
    pack["_undecided"] = ["unknown_target"]
    pack["policy"].update(posture="high_alert")
    del pack["policy"]["postures"]["sensitive_period"]["approved_by"]
    gaps = " ".join(cardlib.check_pack(pack))
    assert "has not decided" in gaps and "no 'until' date" in gaps
    assert "no 'approved_by'" in gaps
    assert "NOT DECIDED" in "\n".join(cardlib.calibration(pack))


def test_the_posture_reaches_the_card(pack):
    alert = example("ai_attacks/04_iis_worker_process.json")
    llm = FakeLLM(json.dumps(RECORDED["04_iis_worker_process.json"]))
    payload = {"alert_text": alert, "posture": "high_alert"}
    out = _tool_mod.FirstMoves().execute(payload, ctx(llm)).result
    assert out["decision"] == "contain_now"
    assert "Posture: high alert" in out["visualization"]
    assert "posture high_alert" in llm.prompts[0]["prompt"]
    assert "sensitive_period" not in llm.prompts[0]["prompt"]
