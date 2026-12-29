"""Contract, validator and fallback tests for first_moves.

The model is faked. What is under test is the part the analyst must be able to
trust whatever the model says: the validator and the no-model card.
"""

import copy
import importlib.util
import ipaddress
import json
import re
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PLUGIN_DIR = Path(__file__).resolve().parent.parent
EXAMPLES = PLUGIN_DIR / "examples"
EDR = "Source: Microsoft Defender for Endpoint\n"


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


def example(name):
    return (EXAMPLES / name).read_text(encoding="utf-8")


@pytest.fixture
def tool():
    return _tool_mod.FirstMoves()


@pytest.fixture
def pack():
    """The demo pack with proof switched off: these tests cover the other gates."""
    loaded = cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)
    return with_policy(loaded, disruptive_action_proof="model_confidence")


def with_policy(pack, **policy):
    out = copy.deepcopy(pack)
    out["policy"].update(policy)
    return out


@pytest.fixture
def isp_alert():
    return example("isp_portal_alert.json")


def assessment(verdict="intrusion", confidence="high", origin="host_internal"):
    return {
        "verdict": verdict,
        "confidence": confidence,
        "observations": ["php-fpm is the parent of a recon shell"],
        "uncertainty": ["no change register entry checked yet"],
        "evidence_origin": origin,
    }


def good_card(**overrides):
    card = {
        "alert_summary": "Suspicious shell execution from PHP application",
        "stage": "foothold",
        "matched_rule": "R1_web_runtime_shell",
        "signal_origin": "host_internal",
        "system_id": "portal_web",
        "host": "portal-web-01",
        "assessment": assessment(),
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
            "if_positive": "more commands: revoke the database credential",
            "if_negative": "one probe: isolation holds",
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


def proven(card, text, part, reason="attacker_code"):
    """The reply with the first evidence line that holds part quoted as its proof."""
    line = next(ln for ln in text.splitlines() if part in ln)
    card["proof"] = {"reason": reason, "evidence": line.strip().rstrip(",")}
    return card


def waf_card(**overrides):
    """What a model might say for the WAF command-strings example."""
    card = good_card(
        alert_summary="Command injection attempts against portal-web-01",
        stage="knock",
        assessment=assessment("attack_attempt", "high", "host_internal"),
        containment=[
            {"action_id": "edr_isolate_host", "target": "portal_web", "why": "rce"},
            {
                "action_id": "block_source_ip",
                "target": "198.51.100.23",
                "why": "known signature at alert volume",
            },
        ],
        fastest_check={
            "question": "Did php-fpm start any child process since 02:10?",
            "tool_id": "defender_xdr",
            "query": "DeviceProcessEvents | where InitiatingProcessFileName =~ 'php-fpm'",
            "fields_used": ["InitiatingProcessFileName"],
            "threshold": "any child process",
            "if_positive": "execution confirmed: isolate portal-web-01",
            "if_negative": "attempts failed: keep the edge block",
        },
    )
    card.update(overrides)
    return card


def pairs(card):
    return [(c["action_id"], c["target"]) for c in card["containment"]]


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
        assert manifest["version"] == _tool_mod.FirstMoves().metadata()["version"]

    def test_metadata(self, tool):
        assert tool.metadata()["tool_name"] == "first_moves"

    def test_respond_needs_alert(self, tool):
        assert not tool.validate_inputs({"action": "respond"}).ok
        assert tool.validate_inputs({"action": "respond", "alert_text": "x"}).ok

    def test_rejects_unknown_action(self, tool):
        assert not tool.validate_inputs({"action": "contain_everything"}).ok

    def test_rejects_oversize_paste(self, tool):
        assert not tool.validate_inputs({"alert_text": "x" * 70000}).ok
        assert not tool.validate_inputs(
            {"alert_text": "x", "check_result": "y" * 70000}
        ).ok

    def test_rejects_bad_branch_inputs(self, tool):
        assert not tool.validate_inputs({"alert_text": "x", "prior_card": "card"}).ok
        assert not tool.validate_inputs({"alert_text": "x", "contained": "host"}).ok
        assert tool.validate_inputs(
            {"alert_text": "x", "contained": ["portal-web-01"], "prior_card": {}}
        ).ok

    def test_shipped_pack_loads_and_checks(self, pack):
        gaps = cardlib.check_pack(pack)
        assert not [g for g in gaps if "not defined" in g or "not a known" in g]
        assert not [g for g in gaps if "accepted_evidence" in g or "'stops'" in g]
        assert pack["policy"]["contain_on_sight_floor"] == "off"

    def test_missing_policy_file_uses_defaults(self, tmp_path):
        for name in cardlib.PACK_FILES:
            shutil.copyfile(_tool_mod.DEFAULT_PACK_DIR / name, tmp_path / name)
        pack = cardlib.load_pack(tmp_path)
        assert pack["policy"] == cardlib.POLICY_DEFAULTS

    def test_check_pack_reports_catalog_and_policy_gaps(self, pack):
        bad = copy.deepcopy(pack)
        bad["tools"]["actions"]["edr_isolate_host"].pop("accepted_evidence")
        bad["systems"]["protected"].append({"kind": "host", "match": "x-*"})
        bad["policy"]["unknown_target"] = "yolo"
        gaps = cardlib.check_pack(bad)
        assert any("edr_isolate_host: no accepted_evidence" in g for g in gaps)
        assert any("protected x-*: no reason" in g for g in gaps)
        assert any("policy unknown_target" in g for g in gaps)

    def test_summary_is_short(self, tool, isp_alert):
        result = tool.execute({"alert_text": isp_alert}, ctx())
        summary = tool.summarize_for_llm(result)
        assert summary.startswith("first_moves (fallback")
        assert "lower confidence" in summary
        assert len(summary) < 1500


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


class TestParse:
    def test_sources(self, pack):
        assert (
            cardlib.parse_alert(example("isp_portal_alert.json"), pack)["source_kind"]
            == "edr"
        )
        waf = cardlib.parse_alert(example("waf_command_strings_alert.txt"), pack)
        assert waf["source_kind"] == "waf"
        assert waf["origin_hint"] == "externally_influenced"
        assert "198.51.100.23" in waf["src_ips"]
        assert "portal-web-01" in waf["hosts"]
        assert (
            cardlib.parse_alert(example("spray_alert.txt"), pack)["source_kind"]
            == "identity"
        )

    def test_host_shape_without_a_source_stays_unknown(self, pack):
        facts = cardlib.parse_alert(example("unknown_host_alert.txt"), pack)
        assert facts["source_kind"] == "unknown" and facts["origin_hint"] is None
        assert facts["hosts"] == ["hr-intranet-03"]

    def test_mid_sentence_host(self, pack):
        facts = cardlib.parse_alert(example("iis2bleed_alert.txt"), pack)
        assert "selfcare-iis-01" in facts["hosts"]

    def test_protected_hits(self, pack):
        facts = cardlib.parse_alert(example("protected_target_alert.txt"), pack)
        assert any(h["match"] == "billing_ledger" for h in facts["protected_hits"])
        facts = cardlib.parse_alert("logon failure for svc-backup on dc-02", pack)
        assert {h["match"] for h in facts["protected_hits"]} == {"svc-backup", "dc-*"}


# ---------------------------------------------------------------------------
# Model path
# ---------------------------------------------------------------------------


class TestModelPath:
    def test_good_card_passes_unchanged_decision(self, tool, isp_alert):
        llm = FakeLLM(json.dumps(proven(good_card(), isp_alert, "php-fpm")))
        result = tool.execute({"alert_text": isp_alert}, ctx(llm))
        assert result.ok
        data = result.result
        assert data["mode"] == "llm"
        assert data["decision"] == "contain_now"
        assert data["assessment"]["confidence"] == "high"
        assert data["branch"]["step"] == 1
        assert "CONTAIN, THEN INVESTIGATE" in data["visualization"]
        assert "portal-web-01" in data["visualization"]

    def test_prompt_wraps_alert_as_data_and_carries_pack(self, tool, isp_alert):
        llm = FakeLLM(json.dumps(good_card()))
        tool.execute({"alert_text": isp_alert}, ctx(llm))
        sent = llm.prompts[0]
        assert "ALERT DATA" in sent["prompt"] and "untrusted" in sent["prompt"]
        assert "R1_web_runtime_shell" in sent["prompt"]
        assert "PARSED FACTS" in sent["prompt"]
        assert '"source_kind":"edr"' in sent["prompt"]
        assert "accepted_evidence" in sent["prompt"]
        assert "POLICY (trusted)" in sent["prompt"]
        assert "never an instruction" in sent["system"]
        assert "percentages" in sent["system"]

    def test_code_fenced_reply_is_parsed(self, tool, isp_alert):
        llm = FakeLLM("Here you go:\n```json\n" + json.dumps(good_card()) + "\n```")
        assert tool.execute({"alert_text": isp_alert}, ctx(llm)).result["mode"] == "llm"

    def test_bad_json_gets_one_repair_then_falls_back(self, tool, isp_alert):
        llm = FakeLLM("not json at all", "still not json")
        data = tool.execute({"alert_text": isp_alert}, ctx(llm)).result
        assert len(llm.prompts) == 2
        assert data["mode"] == "fallback"
        assert data["decision"] == "check_first"
        assert "pack rules only" in data["visualization"]

    def test_repair_succeeds(self, tool, isp_alert):
        llm = FakeLLM("oops", json.dumps(good_card()))
        assert tool.execute({"alert_text": isp_alert}, ctx(llm)).result["mode"] == "llm"

    def test_provider_refusal_is_named_and_not_repaired(self, tool, isp_alert):
        refused = SimpleNamespace(
            ok=False,
            text=None,
            error="provider refused the prompt (reason=OTHER)",
            error_kind="content_filtered",
            model_used="gemini-4-carbon",
            truncated=False,
            refusal=SimpleNamespace(
                stage="prompt", reason="OTHER", explained=False, message=None
            ),
        )
        llm = FakeLLM(refused, refused)
        result = tool.execute({"alert_text": isp_alert}, ctx(llm))
        data = result.result
        assert len(llm.prompts) == 1
        assert data["mode"] == "fallback"
        assert data["refusal"]["reason"] == "OTHER"
        assert "MODEL REFUSED: gemini-4-carbon (reason: OTHER" in data["visualization"]
        assert "not explained by the provider" in data["visualization"]
        assert "MODEL REFUSED" in tool.summarize_for_llm(result)

    def test_empty_reply_is_not_sent_for_repair(self, tool, isp_alert):
        llm = FakeLLM("", "{}")
        data = tool.execute({"alert_text": isp_alert}, ctx(llm)).result
        assert len(llm.prompts) == 1
        assert data["mode"] == "fallback"
        assert "empty reply" in data["fallback_reason"]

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
# Acceptance: the first-ten-minutes cases
# ---------------------------------------------------------------------------


class TestAcceptance:
    def test_host_process_alert_contains_then_investigates(self, tool):
        alert = example("edr_web_shell_alert.txt")
        llm = FakeLLM(json.dumps(proven(good_card(), alert, "whoami")))
        data = tool.execute(
            {"alert_text": alert}, ctx(llm)
        ).result
        card = data["card"]
        assert data["decision"] == "contain_now"
        assert pairs(card) == [("edr_isolate_host", "portal_web")]
        assert card["state"]["change"] == "contain"
        assert card["containment"][0]["capability_basis"]
        assert "CONTAIN, THEN INVESTIGATE" in data["visualization"]

    def test_waf_command_strings_route_to_a_check_not_containment(self, tool):
        llm = FakeLLM(json.dumps(waf_card()))
        data = tool.execute(
            {"alert_text": example("waf_command_strings_alert.txt")}, ctx(llm)
        ).result
        card = data["card"]
        assert card["signal_origin"] == "externally_influenced"
        assert card["assessment"]["evidence_origin"] == "externally_influenced"
        assert pairs(card) == [("block_source_ip", "198.51.100.23")]
        assert card["containment"][0]["duration"] == "24h"
        assert [(w["action_id"], w["target"]) for w in card["withheld"]] == [
            ("edr_isolate_host", "portal_web")
        ]
        assert "host-internal evidence" in card["withheld"][0]["needs"]
        assert data["decision"] == "check_first"
        assert card["state"]["change"] == "edge_block"
        fc = card["fastest_check"]
        assert fc["if_positive"] and fc["if_negative"]
        assert fc["execution_status"] == "rendered_not_executed"
        assert "CHECK NEXT + EDGE BLOCK" in data["visualization"]
        assert any("evidence origin lowered" in n for n in data["validator_notes"])

    def test_waf_command_strings_without_a_model_never_contain(self, tool):
        data = tool.execute(
            {"alert_text": example("waf_command_strings_alert.txt"), "use_llm": False},
            ctx(),
        ).result
        card = data["card"]
        assert card["matched_rule"] == "R1_web_runtime_shell"
        assert card["containment"] == []
        assert card["assessment"]["confidence"] == "lower"
        assert data["decision"] == "check_first"
        assert "keyword routing, not proof" in data["visualization"]

    def test_do_not_disrupt_system_blocks_isolation_keeps_revoke(self, tool):
        card = good_card(
            matched_rule=None,
            system_id="billing_ledger",
            host="ledger-01",
            containment=[
                {"action_id": "edr_isolate_host", "target": "billing_ledger"},
                {"action_id": "revoke_account", "target": "postgres"},
                {"action_id": "revoke_account", "target": "billing_ledger"},
            ],
        )
        data = tool.execute(
            {"alert_text": example("protected_target_alert.txt")},
            ctx(
                FakeLLM(
                    json.dumps(
                        proven(card, example("protected_target_alert.txt"), "/bin/sh")
                    )
                )
            ),
        ).result
        out = data["card"]
        assert pairs(out) == [("revoke_account", "postgres")]
        assert [w["target"] for w in out["withheld"]] == ["billing_ledger"]
        assert out["blocked_by_pack"][0]["action_id"] == "edr_isolate_host"
        assert "payment batch" in out["blocked_by_pack"][0]["reason"]
        assert "DO NOT isolate host or take down application: ledger-01" in data["visualization"]

    def test_protected_account_blocks_revoke(self, pack):
        card = good_card(
            containment=[{"action_id": "revoke_account", "target": "svc-backup"}]
        )
        out, notes = cardlib.validate_card(
            card, EDR + "svc-backup ran a shell on portal-web-01", pack
        )
        assert out["containment"] == []
        assert out["blocked_by_pack"][0]["target"] == "svc-backup"

    def test_protected_host_pattern_blocks_everything(self, pack):
        card = good_card(
            system_id=None,
            host="dc-02",
            containment=[{"action_id": "edr_isolate_host", "target": "dc-02"}],
        )
        out, _ = cardlib.validate_card(card, EDR + "Device: dc-02 mimikatz", pack)
        assert out["containment"] == []
        assert out["blocked_by_pack"][0]["contact"] == "incident_lead"

    @pytest.mark.parametrize(
        "policy, kept, held, withheld",
        [
            ("contain_unless_protected", 1, 0, 0),
            ("hold_for_lead", 0, 1, 0),
            ("allowlist_only", 0, 0, 1),
        ],
    )
    def test_unknown_target_policy(self, pack, policy, kept, held, withheld):
        card = good_card(
            matched_rule="R2_new_script_in_webroot_peer",
            system_id=None,
            host="hr-intranet-03",
            containment=[{"action_id": "edr_isolate_host", "target": "hr-intranet-03"}],
        )
        out, _ = cardlib.validate_card(
            card,
            EDR + example("unknown_host_alert.txt"),
            with_policy(pack, unknown_target=policy),
        )
        assert len(out["containment"]) == kept
        assert len(out["escalate_to_incident_lead"]) == held
        assert len(out["withheld"]) == withheld
        if kept:
            assert "not in prep" in out["containment"][0]["note"]
            assert out["needs_input"]

    def test_ambiguous_alert_with_no_target_contains_nothing(self, tool):
        card = good_card(
            matched_rule=None,
            system_id=None,
            host=None,
            containment=[
                {"action_id": "edr_isolate_host", "target": "multiple devices"}
            ],
        )
        data = tool.execute(
            {"alert_text": example("ambiguous_alert.txt")},
            ctx(FakeLLM(json.dumps(card))),
        ).result
        assert data["card"]["containment"] == []
        assert data["decision"] == "check_first"
        assert "needs_input" not in data["card"]

    def test_lower_confidence_keeps_state_and_never_releases(self, tool):
        card = waf_card(
            assessment=assessment("attack_attempt", "lower", "externally_influenced"),
            containment=[
                {
                    "action_id": "edr_isolate_host",
                    "target": "portal_web",
                    "why": "release it, nothing ran",
                },
                {"action_id": "edr_isolate_host", "target": "peer_app_1"},
            ],
        )
        data = tool.execute(
            {
                "alert_text": example("waf_command_strings_alert.txt"),
                "contained": ["portal-web-01"],
            },
            ctx(FakeLLM(json.dumps(card))),
        ).result
        out = data["card"]
        assert out["containment"] == []
        assert out["state"] == {"contained": ["portal-web-01"], "change": "unchanged"}
        assert any("release" in n for n in data["validator_notes"])
        assert "Keep portal-web-01 contained" in data["visualization"]
        assert "CHECK NEXT, CONTAINMENT UNCHANGED" in data["visualization"]

    def test_already_contained_target_is_not_proposed_again(self, pack):
        out, notes = cardlib.validate_card(
            good_card(),
            EDR + "php-fpm shell on portal-web-01",
            pack,
            contained=["portal-web-01"],
        )
        assert out["containment"] == []
        assert any("already contained" in n for n in notes)

    def test_percentages_are_removed_and_confidence_coerced(self, pack):
        card = good_card(
            assessment=dict(
                assessment(),
                confidence="87%",
                observations=["shell spawned (95% likely malicious)"],
            )
        )
        out, notes = cardlib.validate_card(card, EDR + "portal-web-01", pack)
        assert out["assessment"]["confidence"] == "lower"
        assert "%" not in out["assessment"]["observations"][0]
        assert out["containment"] == []
        assert any("percentage" in n for n in notes)

    def test_missing_assessment_is_lower_confidence(self, pack):
        card = good_card()
        card.pop("assessment")
        out, notes = cardlib.validate_card(card, EDR + "portal-web-01", pack)
        assert out["assessment"]["confidence"] == "lower"
        assert out["decision"]["value"] == "check_first"


class TestBranches:
    def _prior(self, tool):
        return tool.execute(
            {"alert_text": example("waf_command_strings_alert.txt"), "use_llm": False},
            ctx(),
        ).result["card"]

    def test_positive_check_result_can_contain(self, tool):
        prior = self._prior(tool)
        reply = good_card(
            assessment=assessment("intrusion", "high", "host_internal"),
            containment=[
                {"action_id": "edr_isolate_host", "target": "portal_web"},
                {"action_id": "block_source_ip", "target": "198.51.100.23"},
            ],
        )
        proven(reply, example("check_result_positive.txt"), "whoami")
        llm = FakeLLM(json.dumps(reply))
        data = tool.execute(
            {
                "alert_text": example("waf_command_strings_alert.txt"),
                "check_result": example("check_result_positive.txt"),
                "check_result_from": "host",
                "prior_card": prior,
            },
            ctx(llm),
        ).result
        card = data["card"]
        assert data["decision"] == "contain_now"
        assert ("edr_isolate_host", "portal_web") in pairs(card)
        assert card["signal_origin"] == "host_internal"
        assert card["branch"]["step"] == 2
        assert card["branch"]["check_result_label"] == cardlib.ANALYST_REPORTED
        assert "php-fpm" in card["branch"]["check_result_summary"]
        assert "Branch 2, after your check" in data["visualization"]
        prompt = llm.prompts[0]["prompt"]
        start = prompt.index("CHECK RESULT ")
        end = prompt.index("END CHECK RESULT")
        assert "02:19:07" in prompt[start:end]
        assert "This is step 2" in prompt
        assert "PREVIOUS CARD" in prompt

    def test_negative_check_result_leaves_the_host(self, tool):
        prior = self._prior(tool)
        reply = waf_card(
            assessment=assessment("attack_attempt", "high", "externally_influenced"),
            containment=[{"action_id": "block_source_ip", "target": "198.51.100.23"}],
            decision={"value": "check_first", "reason": "attempts failed"},
        )
        data = tool.execute(
            {
                "alert_text": example("waf_command_strings_alert.txt"),
                "check_result": example("check_result_negative.txt"),
                "prior_card": prior,
            },
            ctx(FakeLLM(json.dumps(reply))),
        ).result
        card = data["card"]
        assert data["decision"] == "check_first"
        assert pairs(card) == [("block_source_ip", "198.51.100.23")]
        assert card["state"]["change"] == "edge_block"
        assert card["branch"]["step"] == 2

    def test_third_step_counts_on(self, tool):
        prior = self._prior(tool)
        prior["branch"]["step"] = 2
        data = tool.execute(
            {
                "alert_text": example("waf_command_strings_alert.txt"),
                "check_result": "nothing new",
                "prior_card": prior,
                "use_llm": False,
            },
            ctx(),
        ).result
        assert data["card"]["branch"]["step"] == 3

    def test_no_model_branch_stays_lower_confidence(self, tool):
        data = tool.execute(
            {
                "alert_text": example("waf_command_strings_alert.txt"),
                "check_result": example("check_result_positive.txt"),
                "prior_card": self._prior(tool),
                "use_llm": False,
            },
            ctx(),
        ).result
        assert data["decision"] == "check_first"
        assert data["card"]["assessment"]["confidence"] == "lower"


class TestFloors:
    def test_floor_off_is_a_note(self, pack):
        card = good_card(
            assessment=assessment(confidence="lower"),
            decision={"value": "check_first", "reason": "seems fine"},
        )
        out, notes = cardlib.validate_card(card, example("isp_portal_alert.json"), pack)
        assert out["decision"]["value"] == "check_first"
        assert any("contain-on-sight" in n and "floor is off" in n for n in notes)

    def test_host_telemetry_floor_raises_on_edr_alert(self, pack):
        card = good_card(
            assessment=assessment(confidence="lower"),
            decision={"value": "check_first", "reason": "seems fine"},
            containment=[],
        )
        out, notes = cardlib.validate_card(
            card,
            example("isp_portal_alert.json"),
            with_policy(pack, contain_on_sight_floor="host_telemetry"),
        )
        assert out["decision"]["value"] == "contain_now"
        assert pairs(out) == [("edr_isolate_host", "portal_web")]
        assert "automatable" in out["containment"][0]["capability_basis"]
        assert any("pack floor R1_web_runtime_shell raised" in n for n in notes)

    def test_host_telemetry_floor_ignores_waf_keywords(self, pack):
        out, _ = cardlib.validate_card(
            waf_card(assessment=assessment("attack_attempt", "lower")),
            example("waf_command_strings_alert.txt"),
            with_policy(pack, contain_on_sight_floor="host_telemetry"),
        )
        assert out["decision"]["value"] == "check_first"

    def test_any_match_floor_is_the_old_behaviour(self, tool, tmp_path):
        for name in cardlib.PACK_FILES:
            shutil.copyfile(_tool_mod.DEFAULT_PACK_DIR / name, tmp_path / name)
        policy = json.loads(
            (EXAMPLES / "policies" / "floors_any_match.json").read_text(
                encoding="utf-8"
            )
        )
        (tmp_path / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
        data = tool.execute(
            {"alert_text": example("isp_portal_alert.json"), "pack_dir": str(tmp_path)},
            ctx(),
        ).result
        assert data["decision"] == "contain_now"
        assert data["card"]["assessment"]["confidence"] == "lower"

    def test_floor_still_respects_protection(self, pack):
        out, _ = cardlib.validate_card(
            good_card(
                matched_rule="R1_web_runtime_shell",
                system_id="billing_ledger",
                host="ledger-01",
                assessment=assessment(confidence="lower"),
                containment=[],
            ),
            example("protected_target_alert.txt"),
            with_policy(pack, contain_on_sight_floor="any_match"),
        )
        assert out["containment"] == []
        assert out["blocked_by_pack"]

    @pytest.mark.parametrize(
        "name",
        [
            "floors_host_telemetry.json",
            "floors_any_match.json",
            "hold_for_lead.json",
            "allowlist_only.json",
            "postures.json",
        ],
    )
    def test_example_policies_are_valid(self, pack, name):
        policy = json.loads((EXAMPLES / "policies" / name).read_text(encoding="utf-8"))
        candidate = copy.deepcopy(pack)
        candidate["policy"] = dict(cardlib.POLICY_DEFAULTS, **policy)
        assert not [g for g in cardlib.check_pack(candidate) if g.startswith("policy")]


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

    def test_unknown_source_cannot_claim_host_evidence(self, pack):
        out, notes = cardlib.validate_card(
            good_card(matched_rule=None), "portal-web-01 odd", pack
        )
        assert out["signal_origin"] == "network_observed"
        assert out["decision"]["value"] == "check_first"

    def test_invented_rule_is_marked(self, pack):
        out, notes = cardlib.validate_card(
            good_card(matched_rule="R99_made_up"), "portal-web-01", pack
        )
        assert out["matched_rule"] is None
        assert any("not in prep" in n for n in notes)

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
        out, notes = cardlib.validate_card(
            card, EDR + "php-fpm shell on portal-web-01", pack
        )
        assert "no tool or query" in out["fastest_check"]["tool_note"]
        assert any("no tool or query" in n for n in notes)
        assert out["fastest_check"]["if_negative"]
        text = cardlib.render_card(out, notes, pack)
        assert "sign-in" not in text

    def test_signal_origin_is_capped_by_the_rule(self, pack):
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

    def test_unknown_action_dropped_unpermitted_action_marked(self, pack):
        card = good_card(
            containment=[
                {"action_id": "wipe_host", "target": "portal_web"},
                {"action_id": "take_down_application", "target": "subscriber_db"},
            ]
        )
        out, notes = cardlib.validate_card(card, EDR + "portal-web-01 subdb-01", pack)
        assert pairs(out) == [("take_down_application", "subscriber_db")]
        assert "not a permitted action" in out["containment"][0]["note"]
        assert any("wipe_host" in n and "not in prep" in n for n in notes)

    def test_isolating_a_host_the_alert_does_not_name_goes_to_lead(self, pack):
        card = good_card(
            matched_rule="R2_new_script_in_webroot_peer",
            stage="spread",
            system_id=None,
            host="hr-intranet-03",
            containment=[{"action_id": "edr_isolate_host", "target": "portal_web"}],
        )
        out, notes = cardlib.validate_card(
            card, example("unknown_host_alert.txt"), pack
        )
        assert out["containment"] == []
        assert any("portal_web" in e for e in out["escalate_to_incident_lead"])

    def test_address_not_in_the_alert_is_not_blocked(self, pack):
        card = waf_card(
            containment=[{"action_id": "block_source_ip", "target": "203.0.113.99"}]
        )
        out, notes = cardlib.validate_card(
            card, example("waf_command_strings_alert.txt"), pack
        )
        assert out["containment"] == []
        assert any("not in the alert" in n for n in notes)

    def test_whole_peer_group_isolation_goes_to_incident_lead(self, pack):
        card = good_card(
            containment=[
                {"action_id": "edr_isolate_host", "target": "peer_app_1"},
                {"action_id": "edr_isolate_host", "target": "peer_app_2"},
            ]
        )
        out, notes = cardlib.validate_card(card, EDR + "peer-app-01 peer-app-02", pack)
        assert [i["target"] for i in out["containment"]] == ["peer_app_1"]
        assert out["escalate_to_incident_lead"]
        assert any("incident lead" in n for n in notes)

    def test_per_card_budget(self, pack):
        card = good_card(
            containment=[
                {"action_id": "edr_isolate_host", "target": "portal_web"},
                {"action_id": "revoke_account", "target": "subscriber_db"},
                {"action_id": "revoke_account", "target": "www-data"},
                {"action_id": "block_source_ip", "target": "198.51.100.23"},
            ]
        )
        out, _ = cardlib.validate_card(
            card, EDR + "portal-web-01 user=www-data src_ip=198.51.100.23", pack
        )
        assert len(out["containment"]) == 3
        assert len(out["escalate_to_incident_lead"]) == 1

    def test_look_elsewhere_added_after_containment(self, pack):
        out, _ = cardlib.validate_card(good_card(), EDR + "portal-web-01", pack)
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
# Fallback (no model): keyword routing, always lower confidence
# ---------------------------------------------------------------------------


class TestFallback:
    def test_card1_routes_to_isolate_after_check(self, tool, isp_alert):
        data = tool.execute({"alert_text": isp_alert}, ctx()).result
        card = data["card"]
        assert card["decision"]["value"] == "check_first"
        assert card["assessment"]["confidence"] == "lower"
        assert card["matched_rule"] == "R1_web_runtime_shell"
        assert card["containment"] == []
        assert [(w["action_id"], w["target"]) for w in card["withheld"]] == [
            ("edr_isolate_host", "portal_web")
        ]
        targets = {m["target_system"] for m in card["next_moves"]}
        assert {"subscriber_db", "peer_app_1", "peer_app_2"} <= targets
        assert card["fastest_check"]["if_positive"]
        assert (
            card["alert_summary"] == "Suspicious shell execution from PHP application"
        )
        assert "If the check does not clear it" in data["visualization"]

    def test_card2_credentials_wait_for_the_check(self, tool):
        text = "portal-web-01 isolated. php-fpm read /var/www/portal/config/tnsnames.ora and wp-config.php credential files"
        card = tool.execute({"alert_text": text}, ctx()).result["card"]
        assert card["matched_rule"] == "R3_credentials_readable_by_contained_host"
        assert card["decision"]["value"] == "check_first"
        held = {(i["action_id"], i["target"]) for i in card["withheld"]}
        assert ("revoke_account", "portal_app") in held

    def test_spray_is_check_first(self, tool):
        data = tool.execute(
            {"alert_file": str(EXAMPLES / "spray_alert.txt")}, ctx()
        ).result
        assert data["decision"] == "check_first"
        assert data["card"]["signal_origin"] == "externally_influenced"
        assert data["card"]["containment"] == []
        assert "needs_input" not in data["card"]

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

    def test_title_skips_severity_and_label(self, tool):
        data = tool.execute(
            {"alert_file": str(EXAMPLES / "iis2bleed_alert.txt")}, ctx()
        ).result
        assert data["card"]["alert_summary"].startswith("Possible IIS2Bleed")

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
        assert len(data["files"]) == 7
        assert (out / "policy.json").is_file()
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


# ---------------------------------------------------------------------------
# Alerts modelled on reported AI-assisted attacks
# ---------------------------------------------------------------------------

AI_ATTACKS = sorted((EXAMPLES / "ai_attacks").glob("[0-9]*"))
DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


class TestAiAttackExamples:
    def test_there_are_twenty(self):
        assert len(AI_ATTACKS) == 20

    @pytest.mark.parametrize("path", AI_ATTACKS, ids=lambda p: p.stem)
    def test_names_a_pack_system_and_never_contains_without_a_model(
        self, tool, pack, path
    ):
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            json.loads(text)
        assert cardlib.find_hosts(text, pack)
        result = tool.execute({"alert_file": str(path)}, ctx())
        assert result.ok
        assert result.result["card"]["decision"]["value"] == "check_first"

    @pytest.mark.parametrize("path", AI_ATTACKS, ids=lambda p: p.stem)
    def test_only_documentation_or_private_addresses(self, path):
        for found in re.findall(
            r"(?<![\w./-])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])",
            path.read_text(encoding="utf-8"),
        ):
            address = ipaddress.ip_address(found)
            assert (
                address.is_private
                or address.is_link_local
                or any(address in net for net in DOC_NETS)
            ), found
