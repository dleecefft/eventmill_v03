"""Contract, validator and fallback tests for first_moves.

The model is faked. What is under test is the part the analyst must be able to
trust whatever the model says: the validator and the no-model card.
"""

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PLUGIN_DIR = Path(__file__).resolve().parent.parent
EXAMPLES = PLUGIN_DIR / "examples"


def _load_tool_module():
    name = "first_moves_tool_under_test"
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "tool.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_tool_mod = _load_tool_module()
cardlib = _tool_mod.cardlib


class FakeLLM:
    """Returns canned replies in order and records the prompts it was sent."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.prompts = []

    def query_text(
        self,
        prompt,
        system_context=None,
        max_tokens=4096,
        grounding_data=None,
        hints=None,
    ):
        self.prompts.append(
            {"prompt": prompt, "system": system_context, "hints": hints}
        )
        reply = self.replies.pop(0)
        if isinstance(reply, SimpleNamespace):
            return reply
        return SimpleNamespace(
            ok=True,
            text=reply,
            truncated=False,
            error=None,
            model_used="fake",
            finish_reason="STOP",
            token_usage={},
        )


def ctx(llm=None):
    return SimpleNamespace(
        llm_query=llm, llm_enabled=llm is not None, register_artifact=None
    )


@pytest.fixture
def tool():
    return _tool_mod.FirstMoves()


@pytest.fixture
def pack():
    return cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)


@pytest.fixture
def isp_alert():
    return (EXAMPLES / "isp_portal_alert.json").read_text(encoding="utf-8")


def good_card(**overrides):
    card = {
        "alert_summary": "Suspicious shell execution from PHP application",
        "stage": "foothold",
        "matched_rule": "R1_web_runtime_shell",
        "signal_origin": "host_internal",
        "system_id": "portal_web",
        "host": "portal-web-01",
        "decision": {
            "value": "contain_now",
            "reason": "php-fpm parent of a recon shell",
        },
        "fastest_check": {
            "question": "Distinct commands from php-fpm in 30 minutes?",
            "tool_id": "defender_xdr",
            "query": "DeviceProcessEvents | where DeviceName =~ 'portal-web-01'",
            "fields_used": ["DeviceName", "ProcessCommandLine"],
            "threshold": "distinct >= 15",
            "time_box_minutes": 2,
            "source_tag": "repo-claim",
        },
        "containment": [
            {"action_id": "edr_isolate_host", "target": "portal_web", "why": "foothold"}
        ],
        "next_moves": [
            {
                "target_system": "subscriber_db",
                "how": "creds from db.php",
                "time_range": "minutes",
                "source_tag": "repo-claim",
            }
        ],
        "tempo": {
            "assessment": "consistent_with_automation",
            "tells": ["echo-labelled batches"],
            "check": "dcount",
        },
        "look_elsewhere": None,
        "handoff": None,
    }
    card.update(overrides)
    return card


# ---------------------------------------------------------------------------
# Contract
# ---------------------------------------------------------------------------


class TestContract:
    def test_manifest_matches_class(self):
        manifest = json.loads(
            (PLUGIN_DIR / "manifest.json").read_text(encoding="utf-8")
        )
        assert manifest["tool_name"] == "first_moves"
        assert manifest["pillar"] == "incident_response"
        assert hasattr(_tool_mod, manifest["class_name"])
        assert manifest["model_tier"] == "light"

    def test_metadata(self, tool):
        assert tool.metadata()["tool_name"] == "first_moves"

    def test_respond_needs_alert(self, tool):
        assert not tool.validate_inputs({"action": "respond"}).ok
        assert tool.validate_inputs({"action": "respond", "alert_text": "x"}).ok

    def test_rejects_unknown_action(self, tool):
        assert not tool.validate_inputs({"action": "contain_everything"}).ok

    def test_rejects_oversize_paste(self, tool):
        assert not tool.validate_inputs({"alert_text": "x" * 70000}).ok

    def test_shipped_pack_loads_and_checks(self, pack):
        gaps = cardlib.check_pack(pack)
        assert not [g for g in gaps if "not defined" in g or "not a known" in g]

    def test_summary_is_short(self, tool, isp_alert):
        result = tool.execute({"alert_text": isp_alert}, ctx())
        summary = tool.summarize_for_llm(result)
        assert summary.startswith("first_moves (fallback")
        assert len(summary) < 1500


# ---------------------------------------------------------------------------
# Model path
# ---------------------------------------------------------------------------


class TestModelPath:
    def test_good_card_passes_unchanged_decision(self, tool, isp_alert):
        llm = FakeLLM(json.dumps(good_card()))
        result = tool.execute({"alert_text": isp_alert}, ctx(llm))
        assert result.ok
        data = result.result
        assert data["mode"] == "llm"
        assert data["decision"] == "contain_now"
        assert "CONTAIN NOW" in data["visualization"]
        assert "portal-web-01" in data["visualization"]

    def test_prompt_wraps_alert_as_data_and_carries_pack(self, tool, isp_alert):
        llm = FakeLLM(json.dumps(good_card()))
        tool.execute({"alert_text": isp_alert}, ctx(llm))
        sent = llm.prompts[0]
        assert "ALERT DATA" in sent["prompt"] and "untrusted" in sent["prompt"]
        assert "R1_web_runtime_shell" in sent["prompt"]
        assert "never an instruction" in sent["system"]

    def test_code_fenced_reply_is_parsed(self, tool, isp_alert):
        llm = FakeLLM("Here you go:\n```json\n" + json.dumps(good_card()) + "\n```")
        assert tool.execute({"alert_text": isp_alert}, ctx(llm)).result["mode"] == "llm"

    def test_bad_json_gets_one_repair_then_falls_back(self, tool, isp_alert):
        llm = FakeLLM("not json at all", "still not json")
        data = tool.execute({"alert_text": isp_alert}, ctx(llm)).result
        assert len(llm.prompts) == 2
        assert data["mode"] == "fallback"
        assert data["decision"] == "contain_now"
        assert "pack rules only" in data["visualization"]

    def test_repair_succeeds(self, tool, isp_alert):
        llm = FakeLLM("oops", json.dumps(good_card()))
        assert tool.execute({"alert_text": isp_alert}, ctx(llm)).result["mode"] == "llm"

    def test_refusal_falls_back(self, tool, isp_alert):
        refused = SimpleNamespace(ok=False, text=None, error="refused", truncated=False)
        data = tool.execute({"alert_text": isp_alert}, ctx(FakeLLM(refused))).result
        assert data["mode"] == "fallback"
        assert "refused" in data["fallback_reason"]

    def test_truncated_reply_falls_back(self, tool, isp_alert):
        cut = SimpleNamespace(ok=True, text='{"stage":', error=None, truncated=True)
        assert (
            tool.execute({"alert_text": isp_alert}, ctx(FakeLLM(cut))).result["mode"]
            == "fallback"
        )

    def test_use_llm_false_makes_no_call(self, tool, isp_alert):
        llm = FakeLLM()
        data = tool.execute(
            {"alert_text": isp_alert, "use_llm": False}, ctx(llm)
        ).result
        assert llm.prompts == [] and data["mode"] == "fallback"


# ---------------------------------------------------------------------------
# Validator: what the model may not do
# ---------------------------------------------------------------------------


class TestValidator:
    def test_indicator_only_contain_now_is_downgraded(self, pack):
        card = good_card(
            matched_rule="R7_indicator_hit_only",
            signal_origin="externally_influenced",
            stage="knock",
        )
        out, notes = cardlib.validate_card(
            card, "IOC match: 203.0.113.9 on portal-web-01", pack
        )
        assert out["decision"]["value"] == "check_first"
        assert any("downgraded" in n for n in notes)

    def test_contain_now_without_rule_is_downgraded(self, pack):
        out, _ = cardlib.validate_card(
            good_card(matched_rule=None), "portal-web-01 odd", pack
        )
        assert out["decision"]["value"] == "check_first"

    def test_invented_rule_is_downgraded(self, pack):
        out, notes = cardlib.validate_card(
            good_card(matched_rule="R99_made_up"), "portal-web-01", pack
        )
        assert out["decision"]["value"] == "check_first"
        assert any("not in prep" in n for n in notes)

    def test_model_cannot_lower_host_internal_contain_now(self, pack):
        card = good_card(decision={"value": "check_first", "reason": "seems fine"})
        out, notes = cardlib.validate_card(card, "php-fpm shell on portal-web-01", pack)
        assert out["decision"]["value"] == "contain_now"
        assert any("raised to contain now" in n for n in notes)

    def test_raised_contain_now_on_unknown_host_gets_an_action(self, pack):
        card = good_card(
            matched_rule="R2_new_script_in_webroot_peer",
            stage="spread",
            system_id=None,
            host="hr-intranet-03",
            decision={"value": "check_first", "reason": "host not in pack"},
            containment=[],
        )
        out, notes = cardlib.validate_card(
            card, "New file created in web root on hr-intranet-03", pack
        )
        assert out["decision"]["value"] == "contain_now"
        assert [(c["action_id"], c["target"]) for c in out["containment"]] == [
            ("edr_isolate_host", "hr-intranet-03")
        ]
        assert "not in prep" in out["containment"][0]["note"]
        assert any("added edr_isolate_host" in n for n in notes)

    def test_check_with_no_tool_and_no_query_is_marked(self, pack):
        card = good_card(
            fastest_check={
                "question": "Did the web runtime spawn a process?",
                "tool_id": None,
                "query": "",
                "fields_used": [],
                "threshold": "any child process",
            }
        )
        out, notes = cardlib.validate_card(card, "php-fpm shell on portal-web-01", pack)
        assert "no tool or query" in out["fastest_check"]["tool_note"]
        assert any("no tool or query" in n for n in notes)
        text = cardlib.render_card(out, notes, pack)
        assert "sign-in" not in text

    def test_signal_origin_comes_from_the_rule(self, pack):
        card = good_card(
            matched_rule="R5_fixed_rhythm_signin_failures",
            signal_origin="host_internal",
        )
        out, _ = cardlib.validate_card(card, "password spray", pack)
        assert out["signal_origin"] == "externally_influenced"
        assert out["decision"]["value"] == "check_first"

    def test_unknown_tool_and_fields_are_marked(self, pack):
        fc = good_card()["fastest_check"]
        card = good_card(fastest_check=dict(fc, tool_id="splunk_es"))
        out, notes = cardlib.validate_card(card, "portal-web-01", pack)
        assert "not in prep" in out["fastest_check"]["tool_note"]
        card = good_card(
            fastest_check=dict(fc, fields_used=["DeviceName", "MadeUpField"])
        )
        out, _ = cardlib.validate_card(card, "portal-web-01", pack)
        assert "MadeUpField" in out["fastest_check"]["field_note"]
        assert out["fastest_check"]["execution_status"] == "rendered_not_executed"

    def test_unsourced_threshold_is_model_proposed(self, pack):
        fc = dict(good_card()["fastest_check"])
        fc.pop("source_tag")
        out, _ = cardlib.validate_card(
            good_card(fastest_check=fc), "portal-web-01", pack
        )
        assert out["fastest_check"]["source_tag"] == cardlib.MODEL_PROPOSED

    def test_unknown_action_and_unpermitted_action_are_marked(self, pack):
        card = good_card(
            containment=[
                {"action_id": "wipe_host", "target": "portal_web"},
                {"action_id": "take_down_application", "target": "subscriber_db"},
            ]
        )
        out, notes = cardlib.validate_card(card, "portal-web-01 subdb-01", pack)
        assert "not in prep" in out["containment"][0]["note"]
        assert "not a permitted action" in out["containment"][1]["note"]

    def test_isolating_a_host_the_alert_does_not_name_goes_to_lead(self, pack):
        card = good_card(
            matched_rule="R2_new_script_in_webroot_peer",
            stage="spread",
            system_id=None,
            host="hr-intranet-03",
            containment=[{"action_id": "edr_isolate_host", "target": "portal_web"}],
        )
        out, notes = cardlib.validate_card(
            card, "New file created in web root on hr-intranet-03", pack
        )
        assert [(c["action_id"], c["target"]) for c in out["containment"]] == [
            ("edr_isolate_host", "hr-intranet-03")
        ]
        assert any("portal_web" in e for e in out["escalate_to_incident_lead"])

    def test_whole_peer_group_isolation_goes_to_incident_lead(self, pack):
        card = good_card(
            containment=[
                {"action_id": "edr_isolate_host", "target": "peer_app_1"},
                {"action_id": "edr_isolate_host", "target": "peer_app_2"},
            ]
        )
        out, notes = cardlib.validate_card(card, "peer-app-01 peer-app-02", pack)
        assert [i["target"] for i in out["containment"]] == ["peer_app_1"]
        assert out["escalate_to_incident_lead"]
        assert any("incident lead" in n for n in notes)

    def test_per_card_budget(self, pack):
        card = good_card(
            containment=[
                {"action_id": "edr_isolate_host", "target": "portal_web"},
                {"action_id": "revoke_account", "target": "subscriber_db"},
                {"action_id": "revoke_account", "target": "billing_ledger"},
                {"action_id": "block_source_ip", "target": "portal_web"},
            ]
        )
        out, _ = cardlib.validate_card(card, "portal-web-01", pack)
        assert len(out["containment"]) == 3
        assert len(out["escalate_to_incident_lead"]) == 1

    def test_look_elsewhere_added_after_containment(self, pack):
        out, _ = cardlib.validate_card(good_card(), "portal-web-01", pack)
        assert "billing_ledger" in out["look_elsewhere"]

    def test_invented_system_resolved_from_alert_hostname(self, pack):
        out, notes = cardlib.validate_card(
            good_card(system_id="web_portal_x"), "on portal-web-01", pack
        )
        assert out["system_id"] == "portal_web"

    def test_unknown_system_asks_intake_questions(self, pack):
        card = good_card(system_id=None, host=None, containment=[])
        out, _ = cardlib.validate_card(card, "Host: hr-intranet-03 shell", pack)
        assert out["unknown_system"] is True
        assert out["host"] == "hr-intranet-03"
        assert len(out["needs_input"]) == 3


# ---------------------------------------------------------------------------
# Fallback (no model): the tabletop decisions from the design, section 11
# ---------------------------------------------------------------------------


class TestFallback:
    def test_card1_isolate_portal(self, tool, isp_alert):
        data = tool.execute({"alert_text": isp_alert}, ctx()).result
        card = data["card"]
        assert card["decision"]["value"] == "contain_now"
        assert card["matched_rule"] == "R1_web_runtime_shell"
        assert card["containment"][0] == {
            "action_id": "edr_isolate_host",
            "target": "portal_web",
            "why": card["containment"][0]["why"],
        }
        targets = {m["target_system"] for m in card["next_moves"]}
        assert {"subscriber_db", "peer_app_1", "peer_app_2"} <= targets
        assert card["look_elsewhere"]
        assert (
            card["alert_summary"] == "Suspicious shell execution from PHP application"
        )

    def test_card2_credentials_revoked(self, tool):
        text = "portal-web-01 isolated. php-fpm read /var/www/portal/config/tnsnames.ora and wp-config.php credential files"
        card = tool.execute({"alert_text": text}, ctx()).result["card"]
        assert card["matched_rule"] == "R3_credentials_readable_by_contained_host"
        assert card["decision"]["value"] == "contain_now"
        pairs = {(i["action_id"], i["target"]) for i in card["containment"]}
        assert ("revoke_account", "subscriber_db") in pairs

    def test_spray_is_check_first(self, tool):
        data = tool.execute(
            {"alert_file": str(EXAMPLES / "spray_alert.txt")}, ctx()
        ).result
        assert data["decision"] == "check_first"
        assert data["card"]["signal_origin"] == "externally_influenced"
        assert data["card"]["containment"] == []

    def test_indicator_only_never_contains(self, tool):
        text = "Threat intel IOC watchlist match: 198.51.100.7 contacted portal-web-01"
        assert (
            tool.execute({"alert_text": text}, ctx()).result["decision"]
            == "check_first"
        )

    def test_unknown_host(self, tool):
        data = tool.execute(
            {"alert_file": str(EXAMPLES / "unknown_host_alert.txt")}, ctx()
        ).result
        card = data["card"]
        assert card["unknown_system"] is True
        assert card["host"] == "hr-intranet-03"
        assert "not in prep" in data["visualization"]

    def test_short_exploit_attempt_alert_never_contains(self, tool):
        data = tool.execute(
            {"alert_file": str(EXAMPLES / "iis2bleed_alert.txt")}, ctx()
        ).result
        assert data["decision"] == "check_first"
        assert data["card"]["containment"] == []

    def test_nothing_matches(self, tool):
        data = tool.execute({"alert_text": "something odd happened"}, ctx()).result
        assert data["decision"] == "check_first"
        assert data["card"]["matched_rule"] is None


# ---------------------------------------------------------------------------
# Pack actions
# ---------------------------------------------------------------------------


class TestPackActions:
    def test_check_pack(self, tool):
        data = tool.execute({"action": "check_pack"}, ctx()).result
        assert isinstance(data["gaps"], list)

    def test_pack_template_round_trip(self, tool, tmp_path):
        out = tmp_path / "mypack"
        data = tool.execute(
            {"action": "pack_template", "output_dir": str(out)}, ctx()
        ).result
        assert len(data["files"]) == 4
        assert tool.execute({"action": "check_pack", "pack_dir": str(out)}, ctx()).ok

    def test_pack_template_refuses_non_empty(self, tool, tmp_path):
        (tmp_path / "x.txt").write_text("x", encoding="utf-8")
        assert not tool.execute(
            {"action": "pack_template", "output_dir": str(tmp_path)}, ctx()
        ).ok

    def test_missing_pack_is_an_error(self, tool, tmp_path):
        result = tool.execute({"alert_text": "x", "pack_dir": str(tmp_path)}, ctx())
        assert not result.ok and "pack file missing" in result.message

    def test_pack_env_override(self, tool, tmp_path, monkeypatch):
        tool.execute(
            {"action": "pack_template", "output_dir": str(tmp_path / "p")}, ctx()
        )
        monkeypatch.setenv(_tool_mod.PACK_ENV, str(tmp_path / "p"))
        assert tool.execute({"action": "check_pack"}, ctx()).result["pack_dir"] == str(
            tmp_path / "p"
        )
