"""A person's sessions end first; the password reset waits for evidence."""

import json

import pytest

from .test_accuracy import assessment, check, example, pairs, revoke, withheld
from .test_contract import FakeLLM, _tool_mod, cardlib, ctx, good_card, with_policy

USER = "p.lindqvist@corp.example"
SESSIONS, RESET = ("end_sessions", USER), ("revoke_account", USER)
SEQ = "sequences/traveller_new_phone/"
DENIED = f"Manager h.brandt called back: {USER} is on leave and did not sign in"


@pytest.fixture
def pack():
    return cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)


@pytest.fixture
def signin():
    return example(SEQ + "01_signin_new_country.json")


def trusting(pack):
    return with_policy(pack, disruptive_action_proof="model_confidence")


def because(reason, evidence, target=USER):
    return dict(revoke(target), reset_reason=reason, reset_evidence=evidence)


def test_the_sessions_end_now_and_the_reset_waits(pack, signin):
    out, notes = check(pack, signin, revoke(USER))
    assert pairs(out) == [SESSIONS] and withheld(out) == [RESET]
    assert out["decision"]["value"] == "contain_now"
    text = cardlib.render_card(out, notes, pack)
    assert "SECOND STEP, not yet: Reset credential" in text
    assert "The user signing in again is expected" in text
    assert "helps decide whether the reset is needed" in text
    assert "If the check is positive:" not in text


def test_more_alerts_alone_never_release_the_reset(pack, signin):
    prior = None
    for name in ("03_mfa_method_changed.json", "04_many_files_downloaded.json") * 3:
        out, _ = check(
            pack,
            signin,
            revoke(USER),
            check_result=example(SEQ + name),
            check_result_from="identity",
            prior_card=prior,
        )
        assert pairs(out) == [SESSIONS] and withheld(out) == [RESET]
        prior = out


@pytest.mark.parametrize(
    "reason", ["user_denied", "not_cleared", "back_on_other_device"]
)
def test_quoted_evidence_releases_it_and_it_stays_released(pack, signin, reason):
    seen = {"check_result": DENIED, "check_result_from": "identity"}
    out, _ = check(pack, signin, because(reason, "is on leave  and did not sign in"), **seen)
    assert RESET in pairs(out) and withheld(out) == []
    later, _ = check(
        pack,
        signin,
        revoke(USER),
        check_result=example(SEQ + "04_many_files_downloaded.json"),
        check_result_from="identity",
        prior_card=out,
    )
    assert RESET in pairs(later)


@pytest.mark.parametrize(
    "item",
    [
        because("user_denied", "the user said it was not them"),
        because("user_denied", ""),
        because("user_denied", "leave"),
        because("very_suspicious", "is on leave and did not sign in"),
        because(None, "is on leave and did not sign in"),
        because("user_denied", "The first attempt used a wrong password"),
    ],
    ids=["invented", "empty", "too_short", "unknown_reason", "no_reason", "from_alert"],
)
def test_a_reason_without_evidence_does_not(pack, signin, item):
    out, _ = check(
        pack, signin, item, check_result=DENIED, check_result_from="identity"
    )
    assert pairs(out) == [SESSIONS] and withheld(out) == [RESET]


@pytest.mark.parametrize(
    "name,person",
    [
        ("j.smith@corp.example", True),
        ("CORP\\jsmith", True),
        ("CORP\\svc-ldapsync", False),
        ("svc-mail@corp.example", False),
        ("netadmin", False),
        ("PORTAL_APP", False),
        ("mspbackup-connector", False),
        ("arn:aws:sts::111122223333:assumed-role/x/a@corp.example", False),
        ("AKIAEXAMPLEEXAMPLE00", False),
    ],
)
def test_only_a_clear_person_gets_two_steps(name, person):
    assert cardlib.is_person(name) is person


def test_an_administrator_loses_the_sessions_first_unless_the_policy_is_faster(pack, signin):
    admin = signin.replace("p.lindqvist@", "admin.lindqvist@")
    name = "admin.lindqvist@corp.example"
    out, _ = check(pack, admin, revoke(name))
    assert pairs(out) == [("end_sessions", name)]
    assert withheld(out) == [("revoke_account", name)]
    out, _ = check(trusting(pack), admin, revoke(name))
    assert ("revoke_account", name) in pairs(out)


def test_without_a_way_to_end_sessions_the_reset_is_not_delayed(pack, signin):
    tenant = cardlib.systems_by_id(pack)["m365_tenant"]
    tenant["disruption"]["end_sessions"] = "none"
    card = {"system_id": "m365_tenant"}
    out, _ = check(trusting(pack), signin, revoke(USER), card=card)
    assert pairs(out) == [RESET]
    out, _ = check(pack, signin, revoke(USER), card=card)
    assert out["withheld"][0]["hold"] == "proof"


def test_a_pack_can_leave_it_out(pack, signin):
    del pack["tools"]["actions"]["revoke_account"]["first_step"]
    out, _ = check(trusting(pack), signin, revoke(USER))
    assert pairs(out) == [RESET]


def test_lower_confidence_still_does_nothing(pack, signin):
    out, _ = check(
        pack, signin, revoke(USER), card={"assessment": assessment(confidence="lower")}
    )
    assert pairs(out) == []


def test_a_first_step_that_removes_the_credential_is_reported(pack):
    pack["tools"]["actions"]["revoke_account"]["first_step"] = "edr_isolate_host"
    assert any("first_step edr_isolate_host" in g for g in cardlib.check_pack(pack))


def test_the_model_is_told_the_rule(signin):
    llm = FakeLLM(json.dumps(good_card()))
    _tool_mod.FirstMoves().execute({"alert_text": signin}, ctx(llm))
    prompt = str(llm.prompts[0])
    for reason in cardlib.RESET_REASONS:
        assert reason in prompt


PHONE = "A new Microsoft Authenticator phone was added and the old one removed"


@pytest.mark.parametrize("reason", list(cardlib.RESET_REASONS))
def test_another_alert_is_not_a_check_that_went_against_the_user(pack, signin, reason):
    """Live run of 2026-12-29: the model quoted the next alert as "not_cleared"."""
    out, _ = check(
        pack,
        signin,
        because(reason, PHONE),
        check_result=example(SEQ + "03_mfa_method_changed.json"),
        check_result_from="identity",
    )
    assert pairs(out) == [SESSIONS] and withheld(out) == [RESET]


def test_an_alert_can_show_the_password_was_exposed(pack, signin):
    line = f"Password of {USER} found in a credential dump"
    alert = json.dumps({"AlertName": line, "Severity": "High"})
    seen = {"check_result": alert, "check_result_from": "identity"}
    out, _ = check(pack, signin, because("password_exposed", line), **seen)
    assert RESET in pairs(out)
    out, _ = check(
        pack, signin, because("password_exposed", "The first attempt used a wrong password")
    )
    assert withheld(out) == [RESET]


def test_an_unanswered_check_stays_on_the_card_and_in_the_prompt(pack, signin):
    alert = example(SEQ + "03_mfa_method_changed.json")
    prior, _ = check(pack, signin, revoke(USER))
    question = prior["fastest_check"]["question"]
    out, notes = check(
        pack, signin, check_result=alert, check_result_from="identity", prior_card=prior
    )
    assert out["branch"]["open_check"] == question
    assert f"Still unanswered: {question}" in cardlib.render_card(out, notes, pack)
    llm = FakeLLM(json.dumps(good_card()))
    payload = {"alert_text": signin, "prior_card": prior, "check_result": alert}
    _tool_mod.FirstMoves().execute(payload, ctx(llm))
    assert f"Still unanswered: {question}" in llm.prompts[0]["prompt"]
    answered = example(SEQ + "02_device_check.txt")
    assert cardlib.open_question(prior, answered) is None


BLOCK = {"action_id": "block_source_ip", "target": "203.0.113.77", "why": "source"}
EDGE = ("block_source_ip", "203.0.113.77")


def test_a_conditional_access_block_is_the_last_resort(pack, signin):
    card = {"system_id": "m365_tenant"}
    out, notes = check(pack, signin, BLOCK, revoke(USER), card=card)
    assert pairs(out) == [SESSIONS]
    assert set(withheld(out)) == {RESET, EDGE}
    text = cardlib.render_card(out, notes, pack)
    assert "LAST RESORT, not yet" in text and "harder to undo" in text
    options = [o["action_id"] for o in cardlib.disruption_options(pack, "m365_tenant")]
    assert options.index("end_sessions") < options.index("revoke_account")
    assert options[-1] == "block_source_ip"
    told = cardlib.options_for_prompt(pack, "ispdemo-tenant")["m365_tenant"]
    assert "LAST RESORT" in told["block_source_ip"]


def test_it_opens_once_the_account_is_done_and_the_address_is_still_seen(pack, signin):
    card = {"system_id": "m365_tenant"}
    seen = {"check_result": f"{USER} sign-in from 203.0.113.77", "check_result_from": "identity"}
    out, _ = check(pack, signin, BLOCK, card=card, contained=[USER], **seen)
    assert pairs(out) == [EDGE]
    quiet = {"check_result": f"{USER}: no new sign-ins", "check_result_from": "identity"}
    for more in (dict(contained=[USER], **quiet), seen, dict(contained=["x.y"], **seen)):
        out, _ = check(pack, signin, BLOCK, card=card, **more)
        assert pairs(out) == [] and withheld(out) == [EDGE]


def test_a_firewall_block_still_goes_first_and_waits_for_nothing(pack):
    out, _ = check(
        pack,
        example("ai_attacks/01_firewall_admin_login.txt"),
        {"action_id": "block_source_ip", "target": "203.0.113.61", "why": "source"},
        card={"system_id": "edge_firewall"},
    )
    assert pairs(out) == [("block_source_ip", "203.0.113.61")]
