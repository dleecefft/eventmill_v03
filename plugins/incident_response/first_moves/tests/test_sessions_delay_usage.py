"""End sessions, the delay shown on a check, and model usage under the card."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from plugins.incident_response.first_moves import tool as tool_mod
from plugins.incident_response.first_moves.tests.test_accuracy import (
    RECORDED,
    example,
    quoted,
)
from plugins.incident_response.first_moves.tests.test_contract import FakeLLM, ctx

cardlib, obslib, promptlib = tool_mod.cardlib, tool_mod.obslib, tool_mod.promptlib
FW = "01_firewall_admin_login.txt"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)


def end(target):
    return {"action_id": "end_sessions", "target": target, "why": "session open"}


@pytest.fixture
def pack():
    return cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR)


def card_with(pack, *extra, name=FW, **kwargs):
    reply = copy.deepcopy(RECORDED[name])
    reply["containment"] = [*extra, *reply["containment"]]
    reply["proof"] = quoted(name)
    text = example(f"ai_attacks/{name}")
    return cardlib.validate_card(reply, text, pack, **kwargs)


class TestEndSessions:
    def test_both_steps_on_one_account_count_once_and_run_in_order(self, pack):
        out, notes = card_with(pack, end("svc-ldapsync"))
        assert [(c["action_id"], c["target"]) for c in out["containment"]] == [
            ("block_source_ip", "203.0.113.61"),
            ("end_sessions", "svc-ldapsync"),
            ("revoke_account", "svc-ldapsync"),
            ("revoke_account", "netadmin"),
        ]
        assert "over the per-card budget" not in " ".join(notes)

    def test_the_limit_still_holds_for_different_accounts(self, pack):
        pack["rules"]["containment_budget"]["max_containment_actions_per_card"] = 1
        out, _ = card_with(pack, end("svc-ldapsync"))
        assert {c["target"] for c in out["containment"]} == {"svc-ldapsync"}
        assert out["escalate_to_incident_lead"]

    def test_an_embedded_account_goes_to_the_sme(self, pack):
        out, notes = card_with(pack, end("svc-ldapsync"))
        item = out["containment"][1]
        assert item["confirm_with"]["role"] == "device SME"
        assert "lockout_risk" not in item
        assert "Ask the SME to end every open session" in cardlib.render_card(
            out, notes, pack
        )

    def test_an_administrators_sessions_carry_a_warning(self, pack):
        out, _ = card_with(pack, end("netadmin"))
        item = next(c for c in out["containment"] if c["action_id"] == "end_sessions")
        assert "keep a way in open" in item["lockout_risk"]
        assert "changes" not in item["lockout_risk"]

    @pytest.mark.parametrize("account", ["svc-backup", "breakglass-01"])
    def test_protected_accounts_keep_their_sessions(self, pack, account):
        reply = copy.deepcopy(RECORDED[FW])
        reply["containment"] = [end(account)]
        text = example(f"ai_attacks/{FW}") + f'\nuser="{account}" logged in'
        out, _ = cardlib.validate_card(reply, text, pack)
        assert out["containment"] == []
        assert out["blocked_by_pack"][0]["action_id"] == "end_sessions"

    def test_lower_confidence_ends_nothing(self, pack):
        reply = copy.deepcopy(RECORDED[FW])
        reply["assessment"]["confidence"] = "lower"
        reply["containment"] = [end("svc-ldapsync")]
        out, _ = cardlib.validate_card(reply, example(f"ai_attacks/{FW}"), pack)
        assert out["containment"] == [] and out["withheld"]

    def test_check_pack_asks_about_a_half_protected_account(self, pack):
        assert not [g for g in cardlib.check_pack(pack) if "still allows" in g]
        pack["systems"]["protected"][0]["blocks"] = ["revoke_account"]
        assert any("still allows end_sessions" in g for g in cardlib.check_pack(pack))

    def test_a_pack_without_it_still_works(self, pack):
        del pack["tools"]["actions"]["end_sessions"]
        out, notes = card_with(pack, end("svc-ldapsync"))
        assert len(out["containment"]) == 3
        assert any("'end_sessions' is not in prep" in n for n in notes)


def profile(seconds=600, **more):
    return {
        "profile_id": "p",
        "source": "VPN log",
        "query_destination": {"tool_id": "defender_xdr", "dataset": "d"},
        "system_ids": ["portal_web"],
        "timing": {
            "event_to_queryable": {"planning_seconds": seconds, "basis": "measured"}
        },
        **more,
    }


def seen(pack, *profiles, event="2026-12-28T11:55:00Z", now=NOW, **check):
    pack[obslib.KEY] = {"schema_version": 1, "profiles": list(profiles)}
    card = {
        "system_id": "portal_web",
        "branch": {},
        "fastest_check": {"tool_id": "defender_xdr", "query": "q", **check},
    }
    obslib.annotate(card, pack, f"event at {event}", now)
    return card["fastest_check"]["observation"]


class TestDelay:
    def test_too_early_says_when_to_run_it_again(self, pack):
        got = seen(pack, profile())
        assert got["state"] == "too_early"
        assert got["not_before"] == "2026-12-28T12:05:00+00:00"
        assert "2026-12-28 12:05 UTC, in 5 minutes" in got["text"]

    def test_once_due_only_the_newest_activity_is_missing(self, pack):
        got = seen(pack, profile(), event="2026-12-28T11:50:00Z")
        assert got["state"] == "behind"
        assert "after 2026-12-28 11:50 UTC" in got["text"]

    def test_offsets_are_honoured(self, pack):
        got = seen(pack, profile(), event="2026-12-28T04:55:00-07:00")
        assert got["not_before"] == "2026-12-28T12:05:00+00:00"

    def test_no_time_zone_gives_no_false_precision(self, pack):
        got = seen(pack, profile(), event="2026-12-28 11:55:00")
        assert got["state"] == "behind" and "no time with a zone" in got["text"]

    def test_times_still_ahead_are_not_called_missing(self, pack):
        got = seen(pack, profile(), event="2026-12-28T12:30:00Z")
        assert got["state"] == "behind" and "later than this clock" in got["text"]
        assert "no time with a zone" not in got["text"]

    @pytest.mark.parametrize(
        ("entries", "state"),
        [
            ([profile(None)], "unknown"),
            ([], "unknown"),
            ([profile(system_ids=["bastion"])], "unknown"),
            ([profile(logging_status="disabled")], "logging_off"),
            ([profile(0)], "behind"),
            ([profile(1e300)], "unknown"),
            ([profile(60), profile(600, profile_id="slow")], "too_early"),
            ([profile(60), profile(None, profile_id="slow")], "unknown"),
        ],
    )
    def test_states(self, pack, entries, state):
        assert seen(pack, *entries)["state"] == state

    def test_the_named_dataset_picks_the_path(self, pack):
        fast = profile(60, query_destination={"tool_id": "defender_xdr", "dataset": "Fast"})
        slow = profile(600, profile_id="slow")
        assert seen(pack, fast, slow, query="Fast | take 1")["profile_id"] == "p"

    def test_a_system_named_in_the_query_is_a_match(self, pack):
        got = seen(pack, profile(system_ids=["bastion"]), query="where host is bastion")
        assert got["profile_id"] == "p"

    def test_samples_are_labelled_and_give_way_to_real_profiles(self, pack):
        assert "SAMPLE DATA" in seen(pack, profile(example=True))["text"]
        own = profile(system_ids=["bastion"], profile_id="own")
        assert seen(pack, profile(example=True), own)["profile_id"] is None

    def test_a_result_pasted_too_early_is_called_out(self, pack):
        prior = {"fastest_check": {"observation": {"not_before": "2026-12-28T12:05:00+00:00"}}}
        card = {"branch": {"step": 2}, "fastest_check": None}
        obslib.annotate(card, pack, "", NOW, prior)
        assert "proves nothing" in card["branch"]["early_check"]
        later = {"branch": {"step": 2}, "fastest_check": None}
        obslib.annotate(later, pack, "", NOW + timedelta(minutes=5), prior)
        assert "early_check" not in later["branch"]

    @pytest.mark.parametrize("bad", ["soon", "2026-12-28T12:05:00", 5, None])
    def test_a_bad_prior_card_is_ignored(self, pack, bad):
        prior = {"fastest_check": {"observation": {"not_before": bad}}}
        card = {"branch": {}, "fastest_check": None}
        obslib.annotate(card, pack, "", NOW, prior)
        assert card["branch"] == {}

    def test_it_never_reaches_the_model(self):
        prior = {
            "fastest_check": {"question": "q", "observation": {"text": "SECRET"}},
            "branch": {"step": 2, "early_check": "SECRET"},
        }
        text = promptlib.compact_prior(prior)
        assert "SECRET" not in text and '"question":"q"' in text
        assert "observation" in prior["fastest_check"]


def reply(text, usage, provider="gcp_gemini", model="gemini-helium"):
    return SimpleNamespace(
        ok=True,
        text=text,
        truncated=False,
        error=None,
        provider_id=provider,
        model_used=model,
        finish_reason="STOP",
        token_usage=usage,
    )


USAGE = {"prompt_tokens": 20000, "completion_tokens": 1500, "total_tokens": 22000}


def run(*replies):
    return tool_mod.FirstMoves().execute(
        {"alert_text": example(f"ai_attacks/{FW}")},
        ctx(FakeLLM(*replies) if replies else None),
    ).result


class TestUsage:
    def test_the_card_shows_what_the_result_holds(self):
        usage = {**USAGE, "thinking_tokens": 500}
        data = run(reply(json.dumps(RECORDED[FW]), usage))
        got = data["model_usage"]
        assert (got["input_tokens"], got["output_tokens"]) == (20000, 2000)
        assert got["cost_usd"] > 0 and got["cost_complete"]
        shown = data["visualization"]
        assert "MODEL USAGE: gcp_gemini/gemini-helium, 1 call" in shown
        assert "20,000 in, 2,000 out (500 of them thinking)" in shown
        assert f"about ${got['cost_usd']:.4f}" in shown

    def test_a_repair_is_added_up(self):
        got = run(reply("nonsense", USAGE), reply(json.dumps(RECORDED[FW]), USAGE))
        assert got["model_usage"]["calls"] == 2
        assert got["model_usage"]["input_tokens"] == 40000

    def test_unknown_is_not_zero(self):
        card = json.dumps(RECORDED[FW])
        unpriced = run(reply(card, USAGE, model="no-such-model"))
        assert unpriced["model_usage"]["cost_usd"] is None
        assert "Cost: unknown" in unpriced["visualization"]
        assert "of them thinking" not in unpriced["visualization"]
        silent = run(reply(card, None))
        assert silent["model_usage"]["input_tokens"] is None
        assert "Tokens: not reported" in silent["visualization"]

    def test_no_model_says_so(self):
        data = run()
        assert data["model_usage"]["calls"] == 0
        assert "MODEL USAGE: no model call" in data["visualization"]
