"""A person's sessions end first; the password reset waits for evidence."""

import json

import pytest

from .test_accuracy import assessment, check, example, pairs, revoke, withheld
from .test_contract import FakeLLM, _tool_mod, cardlib, ctx, good_card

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
    for name in ("02_mfa_method_changed.json", "03_many_files_downloaded.json") * 3:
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
    "reason", ["user_denied", "not_cleared", "back_on_other_device", "password_exposed"]
)
def test_quoted_evidence_releases_it_and_it_stays_released(pack, signin, reason):
    seen = {"check_result": DENIED, "check_result_from": "identity"}
    out, _ = check(pack, signin, because(reason, "is on leave  and did not sign in"), **seen)
    assert RESET in pairs(out) and withheld(out) == []
    later, _ = check(
        pack,
        signin,
        revoke(USER),
        check_result=example(SEQ + "03_many_files_downloaded.json"),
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


def test_an_administrator_is_reset_without_waiting(pack, signin):
    admin = signin.replace("p.lindqvist@", "admin.lindqvist@")
    out, _ = check(pack, admin, revoke("admin.lindqvist@corp.example"))
    assert ("revoke_account", "admin.lindqvist@corp.example") in pairs(out)


def test_without_a_way_to_end_sessions_the_reset_is_not_delayed(pack, signin):
    tenant = cardlib.systems_by_id(pack)["m365_tenant"]
    tenant["disruption"]["end_sessions"] = "none"
    out, _ = check(pack, signin, revoke(USER), card={"system_id": "m365_tenant"})
    assert pairs(out) == [RESET]


def test_a_pack_can_leave_it_out(pack, signin):
    del pack["tools"]["actions"]["revoke_account"]["first_step"]
    out, _ = check(pack, signin, revoke(USER))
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
