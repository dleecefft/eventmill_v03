"""Accuracy fixes of v0.3 phase 1, each written first as a failing test.

The replies are scripted, or recorded from the 2026-12-22 Gemini Helium run and
replayed. No test calls a model.
"""

import copy
import json
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from .test_contract import (
    EDR,
    EXAMPLES,
    PLUGIN_DIR,
    FakeLLM,
    assessment,
    cardlib,
    ctx,
    example,
    good_card,
    pairs,
    waf_card,
    with_policy,
)
from .test_contract import _tool_mod as tool_mod

RECORDED = json.loads(
    (PLUGIN_DIR / "tests" / "recorded_helium_cards.json").read_text(encoding="utf-8")
)["cards"]


@pytest.fixture
def pack():
    """The demo pack with proof switched off: these tests cover the other gates."""
    loaded = cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR)
    return with_policy(loaded, disruptive_action_proof="model_confidence")


@pytest.fixture
def tool():
    return tool_mod.FirstMoves()


def isolate(target):
    return {"action_id": "edr_isolate_host", "target": target, "why": "foothold"}


def revoke(target, why="used by the attacker"):
    return {"action_id": "revoke_account", "target": target, "why": why}


def block(target):
    return {"action_id": "block_source_ip", "target": target, "why": "source"}


def check(pack, alert, *items, **kw):
    overrides = {"matched_rule": None, "system_id": None, "host": None}
    overrides.update(kw.pop("card", {}))
    card = good_card(containment=list(items), **overrides)
    return cardlib.validate_card(card, alert, pack, **kw)


# The line in each real alert that shows an attacker. The replies were recorded before
# proof was asked for, so the tests add what a current reply has to quote.
PROOF_LINES = {
    "01_firewall_admin_login.txt": (
        "used_from_elsewhere", 'user="svc-ldapsync" group="vpn-staff"'),
    "03_backup_server_credentials.json": (
        "attacker_code", "powershell.exe -NoProfile -EncodedCommand"),
    "04_iis_worker_process.json": ("attacker_code", "w3wp.exe"),
    "07_service_principal_admin.json": ("access_added", "Global Administrator"),
    "08_secrets_read_burst.txt": ("used_from_elsewhere", "11 distinct"),
    "09_lambda_to_admin.json": ("access_added", "AdministratorAccess"),
    "10_notebook_container.json": ("attacker_code", "/terminal/ws"),
    "11_bastion_parallel_sessions.txt": ("used_from_elsewhere", "6 source addresses"),
    "12_automation_credential_export.txt": ("attacker_code", "n8n export:credentials"),
    "13_ci_workflow_secrets.json": ("attacker_code", "workflow"),
    "14_developer_workstation_package.json": ("attacker_code", "node"),
    "15_checkout_file_added.json": ("attacker_code", ".php"),
    "17_assistant_tool_call.json": ("used_from_elsewhere", "198.51.100.7"),
}


def quoted(name):
    """The first whole line of the alert that holds the proof."""
    reason, part = PROOF_LINES[name]
    line = next(ln for ln in example(f"ai_attacks/{name}").splitlines() if part in ln)
    return {"reason": reason, "evidence": line.strip().rstrip(",")}


def replay(tool, name, proven=True):
    recorded = dict(RECORDED[name])
    if proven and name in PROOF_LINES:
        recorded["proof"] = quoted(name)
    reply = json.dumps(recorded)
    data = tool.execute(
        {"alert_text": example(f"ai_attacks/{name}")}, ctx(FakeLLM(reply))
    ).result
    assert data["mode"] == "llm"
    return data


def withheld(card):
    return [(w["action_id"], w["target"]) for w in card["withheld"]]


class TestTargets:
    @pytest.mark.parametrize(
        "target", ["LEDGER-01", "ledger-01.corp.example", "Billing_Ledger"]
    )
    def test_protection_holds_however_the_target_is_written(self, pack, target):
        out, _ = check(pack, EDR + "Device: ledger-01 shell", isolate(target))
        assert out["containment"] == []
        assert out["blocked_by_pack"]

    def test_protected_pattern_matches_a_full_domain_name(self, pack):
        out, _ = check(
            pack, EDR + "Device: dc-02.corp.example", isolate("DC-02.corp.example")
        )
        assert out["containment"] == [] and out["blocked_by_pack"]

    def test_protected_account_with_a_domain_prefix(self, pack):
        out, _ = check(
            pack,
            EDR + "Device: portal-web-01 user=CORP\\svc-backup",
            revoke("CORP\\svc-backup"),
        )
        assert out["containment"] == [] and out["blocked_by_pack"]

    def test_permitted_action_found_for_a_hostname(self, pack):
        out, _ = check(
            pack, EDR + "Device: portal-web-01", isolate("Portal-Web-01.corp.example")
        )
        assert pairs(out) == [("edr_isolate_host", "portal_web")]
        assert "note" not in out["containment"][0]

    def test_whole_peer_group_by_hostname_is_held(self, pack):
        out, _ = check(
            pack,
            EDR + "peer-app-01 peer-app-02",
            isolate("peer-app-01"),
            isolate("PEER-APP-02"),
        )
        assert len(out["containment"]) == 1
        assert out["escalate_to_incident_lead"]

    def test_one_host_of_several_never_becomes_all_of_them(self, pack):
        out, notes = check(
            pack, EDR + "Device: dev-ws-14", isolate("developer_workstations")
        )
        assert pairs(out) == [("edr_isolate_host", "dev-ws-14")]
        assert "dev-ws-22" not in cardlib.render_card(out, notes, pack)

    def test_every_host_of_a_one_system_group_is_held(self, pack):
        out, _ = check(
            pack,
            EDR + "dev-ws-14 and dev-ws-22",
            isolate("dev-ws-14"),
            isolate("dev-ws-22"),
        )
        assert len(out["containment"]) == 1
        assert out["escalate_to_incident_lead"]

    def test_the_same_host_twice_is_one_action(self, pack):
        out, _ = check(
            pack, EDR + "portal-web-01", isolate("portal_web"), isolate("portal-web-01")
        )
        assert len(out["containment"]) == 1

    def test_a_system_only_the_model_names_is_not_isolated(self, pack):
        out, _ = check(
            pack,
            EDR + "Device: hr-intranet-03",
            isolate("portal_web"),
            card={"system_id": "portal_web", "host": "portal-web-01"},
        )
        assert out["containment"] == []

    def test_contained_host_matches_any_spelling(self, pack):
        out, _ = check(
            pack,
            EDR + "portal-web-01",
            isolate("portal_web"),
            contained=["PORTAL-WEB-01.corp.example"],
        )
        assert out["containment"] == []

    def test_the_last_host_of_a_group_goes_to_the_lead(self, pack):
        out, notes = check(
            pack,
            EDR + "dev-ws-14 dev-ws-22",
            isolate("dev-ws-22"),
            contained=["dev-ws-14"],
        )
        assert out["containment"] == []
        assert "dev-ws-22" in out["escalate_to_incident_lead"][0]
        assert not any("already contained" in n for n in notes)


class TestSource:
    def test_central_is_not_entra(self, pack):
        facts = cardlib.parse_alert("Source: Central log server\nportal-web-01", pack)
        assert facts["source_kind"] == "unknown"

    def test_no_label_is_never_edr(self, pack):
        facts = cardlib.parse_alert(example("unknown_host_alert.txt"), pack)
        assert facts["source_kind"] == "unknown"

    def test_product_name_inside_the_payload_does_not_count(self, pack):
        text = (
            "Alert: odd request\nSource: Acme proxy\n"
            "Detail: GET /?q=crowdstrike+falcon to portal-web-01"
        )
        assert cardlib.parse_alert(text, pack)["source_kind"] == "unknown"

    def test_a_label_deep_in_json_does_not_count(self, pack):
        text = json.dumps(
            {
                "source": "Acme proxy",
                "events": [{"body": {"product": "CrowdStrike Falcon"}}],
            }
        )
        assert cardlib.parse_alert(text, pack)["source_kind"] == "unknown"

    def test_conflicting_labels_are_unknown(self, pack):
        text = "Source: F5 WAF\nSource: CrowdStrike Falcon\nportal-web-01"
        facts = cardlib.parse_alert(text, pack)
        assert facts["source_kind"] == "unknown"
        assert "conflict" in facts["source_note"]

    def test_a_label_far_down_the_text_does_not_count(self, pack):
        text = "Alert: x\n" + "log line\n" * 30 + "Source: CrowdStrike Falcon\n"
        assert cardlib.parse_alert(text, pack)["source_kind"] == "unknown"

    @pytest.mark.parametrize(
        "name, kind, origin",
        [
            ("10_notebook_container.json", "host_monitor", "host_internal"),
            ("11_bastion_parallel_sessions.txt", "host_login", "host_internal"),
            ("15_checkout_file_added.json", "host_monitor", "host_internal"),
            ("16_controller_tag_writes.txt", "ids", "network_observed"),
            ("18_web_scan_burst.txt", "ids", "network_observed"),
        ],
    )
    def test_example_sources(self, pack, name, kind, origin):
        facts = cardlib.parse_alert(example(f"ai_attacks/{name}"), pack)
        assert (facts["source_kind"], facts["origin_hint"]) == (kind, origin)

    def test_llm_gateway_log_is_not_host_evidence(self, pack):
        facts = cardlib.parse_alert(
            example("ai_attacks/17_assistant_tool_call.json"), pack
        )
        assert facts["origin_hint"] == "network_observed"

    def test_failed_logins_in_a_host_log_stay_outside_evidence(self, pack):
        text = (
            "Source: Linux auth log (sshd)\nHost: bastion-01\n"
            "bastion-01 sshd[9]: Failed password for invalid user "
            "sshd[1]: Accepted publickey for x from 198.51.100.9 port 1"
        )
        facts = cardlib.parse_alert(text, pack)
        assert facts["origin_hint"] == "externally_influenced"

    def test_site_mapping_is_used_and_an_unmapped_source_is_named(self, tool, pack):
        text = "Source: Acme Host Watch\nportal-web-01 shell from php-fpm"
        out, notes = check(pack, text, isolate("portal_web"))
        assert out["containment"] == []
        assert "Acme Host Watch" in cardlib.render_card(out, notes, pack)
        mapped = copy.deepcopy(pack)
        mapped["tools"]["alert_sources"] = [
            {"match": "acme host watch", "evidence": "host_internal"}
        ]
        out, _ = check(mapped, text, isolate("portal_web"))
        assert pairs(out) == [("edr_isolate_host", "portal_web")]

    def test_check_pack_reports_a_bad_mapping(self, pack):
        bad = copy.deepcopy(pack)
        bad["tools"]["alert_sources"] = [{"match": "x", "evidence": "certain"}]
        assert any("alert_sources" in g for g in cardlib.check_pack(bad))


class TestCheckResult:
    ALERT = "waf_command_strings_alert.txt"

    def _out(self, pack, result, source=None):
        return check(
            pack,
            example(self.ALERT),
            isolate("portal_web"),
            check_result=result,
            check_result_from=source,
        )

    def test_needs_the_analyst_to_say_host(self, pack):
        result = example("check_result_positive.txt")
        out, notes = self._out(pack, result)
        assert out["containment"] == []
        assert any("--from host" in n for n in notes)
        out, _ = self._out(pack, result, "host")
        assert pairs(out) == [("edr_isolate_host", "portal_web")]

    @pytest.mark.parametrize(
        "text",
        [
            "Could not run it",
            "couldn't run the check, no access",
            "Unable to query Defender right now",
            "query timed out",
        ],
    )
    def test_a_check_that_did_not_run_unlocks_nothing(self, pack, text):
        out, _ = self._out(pack, text, "host")
        assert out["containment"] == []

    def test_identity_result_supports_a_revoke_not_an_isolation(self, pack):
        out, _ = check(
            pack,
            example("spray_alert.txt"),
            revoke("j.smith@corp.example"),
            isolate("portal_web"),
            check_result="Success for j.smith@corp.example at 13:58, then portal-web-01",
            check_result_from="identity",
        )
        assert pairs(out) == [("end_sessions", "j.smith@corp.example")]
        assert ("revoke_account", "j.smith@corp.example") in withheld(out)

    def test_bad_value_is_refused(self, tool):
        assert not tool.validate_inputs(
            {"alert_text": "x", "check_result": "y", "check_result_from": "moon"}
        ).ok


class TestBlock:
    def test_an_address_we_called_is_not_a_source(self, pack):
        text = EDR + "portal-web-01 outbound connection to 198.51.100.212"
        out, notes = check(pack, text, block("198.51.100.212"))
        assert out["containment"] == []
        assert any("not identified as the source" in n for n in notes)

    def test_a_download_site_is_not_a_source(self, pack):
        text = EDR + "portal-web-01 downloaded a file from 198.51.100.77"
        out, _ = check(pack, text, block("198.51.100.77"))
        assert out["containment"] == []

    def test_the_usual_address_is_not_a_source(self, pack):
        text = EDR + "portal-web-01\nBaseline: signs in from 203.0.113.5 only."
        assert check(pack, text, block("203.0.113.5"))[0]["containment"] == []

    @pytest.mark.parametrize("ip", ["10.20.250.14", "127.0.0.1", "192.0.2.200"])
    def test_our_own_addresses_are_never_blocked(self, pack, ip):
        out, notes = check(pack, EDR + f"portal-web-01\nsrc_ip: {ip}", block(ip))
        assert out["containment"] == []
        assert any("external" in n for n in notes)

    @pytest.mark.parametrize("target", ["portal_web", "198.51.100.0/24", "the source"])
    def test_only_one_address_can_be_blocked(self, pack, target):
        text = EDR + "portal-web-01 requests from 198.51.100.0/24"
        assert check(pack, text, block(target))[0]["containment"] == []

    def test_a_named_source_is_blocked(self, pack):
        out, _ = check(
            pack, EDR + "portal-web-01\nsrc_ip: 198.51.100.9", block("198.51.100.9")
        )
        assert pairs(out) == [("block_source_ip", "198.51.100.9")]


class TestRevoke:
    def test_a_whole_system_is_not_a_credential(self, pack):
        out, notes = check(
            pack, EDR + "Device: dev-ws-14 read a key", revoke("aws_prod", "a key")
        )
        assert out["containment"] == []
        assert withheld(out) == [("revoke_account", "aws_prod")]
        fc = out["fastest_check"]
        assert "which key, role, session or account" in fc["question"].lower()
        text = cardlib.render_card(out, notes, pack)
        assert "find the credential first" in text
        assert "111122223333" not in text

    def test_a_linked_credential_is_named(self, pack):
        out, notes = check(
            pack, EDR + "Device: portal-web-01 read db.php", revoke("subscriber_db")
        )
        assert pairs(out) == [("revoke_account", "portal_app")]
        assert "portal_app (subscriber_db)" in cardlib.render_card(out, notes, pack)

    def test_an_account_the_alert_does_not_name_is_dropped(self, pack):
        out, notes = check(pack, EDR + "portal-web-01", revoke("svc-invented"))
        assert out["containment"] == []
        assert any("svc-invented" in n for n in notes)

    def test_an_account_number_is_not_a_credential(self, pack):
        out, _ = check(
            pack,
            EDR + "portal-web-01 AWS account: 111122223333 (isp-prod)",
            revoke("AWS account 111122223333"),
        )
        assert out["containment"] == []


class TestSignIn:
    def _alert(self, result="0", user="m.okafor@corp.example"):
        return json.dumps(
            {
                "product": "Microsoft Sentinel",
                "events": [
                    {
                        "table": "SigninLogs",
                        "UserPrincipalName": user,
                        "IPAddress": "198.51.100.88",
                        "ResultType": result,
                    }
                ],
                "note": "a.novak@corp.example works at portal-web-01",
            }
        )

    def test_a_completed_sign_in_supports_a_revoke(self, pack):
        out, _ = check(pack, self._alert(), revoke("m.okafor@corp.example"))
        assert out["signal_origin"] == "identity_confirmed"
        assert pairs(out) == [("end_sessions", "m.okafor@corp.example")]
        assert withheld(out) == [("revoke_account", "m.okafor@corp.example")]

    def test_a_failed_sign_in_does_not(self, pack):
        out, _ = check(pack, self._alert("50126"), revoke("m.okafor@corp.example"))
        assert out["signal_origin"] == "externally_influenced"
        assert out["containment"] == []

    def test_another_account_is_not_covered(self, pack):
        out, _ = check(pack, self._alert(), revoke("a.novak@corp.example"))
        assert out["containment"] == []

    def test_it_never_isolates_even_if_the_pack_says_so(self, pack):
        loose = copy.deepcopy(pack)
        loose["tools"]["actions"]["edr_isolate_host"]["accepted_evidence"].append(
            "identity_confirmed"
        )
        out, _ = check(loose, self._alert(), isolate("portal_web"))
        assert out["containment"] == []

    def test_a_host_check_does_not_undo_it(self, pack):
        out, _ = check(
            pack,
            self._alert(),
            revoke("m.okafor@corp.example"),
            card={"assessment": assessment(origin="externally_influenced")},
            check_result="no odd processes on DESKTOP-7Q2K1",
            check_result_from="host",
        )
        assert pairs(out) == [("end_sessions", "m.okafor@corp.example")]
        assert withheld(out) == [("revoke_account", "m.okafor@corp.example")]

    def test_lower_confidence_still_holds_it(self, pack):
        out, _ = check(
            pack,
            self._alert(),
            revoke("m.okafor@corp.example"),
            card={"assessment": assessment(confidence="lower")},
        )
        assert out["containment"] == []

    def test_a_protected_account_is_still_blocked(self, pack):
        out, _ = check(
            pack,
            self._alert(user="breakglass-1@corp.example"),
            revoke("breakglass-1@corp.example"),
        )
        assert out["containment"] == [] and out["blocked_by_pack"]

    def test_the_model_cannot_claim_it(self, pack):
        out, _ = check(
            pack,
            "Source: F5 WAF\nuser=j.smith portal-web-01",
            revoke("j.smith"),
            card={"assessment": assessment(origin="identity_confirmed")},
        )
        assert out["signal_origin"] == "externally_influenced"
        assert out["containment"] == []


class TestReplies:
    def test_restore_in_a_reason_does_not_cancel_an_isolation(self, pack):
        item = dict(isolate("portal_web"), why="Attacker deleted restore points")
        out, _ = check(pack, EDR + "portal-web-01", item)
        assert pairs(out) == [("edr_isolate_host", "portal_web")]

    JUNK = [None, 7, True, "text", [], ["x"], {}, {"a": 1}, [[1]], [{"b": [2]}]]
    FIELDS = list(good_card()) + ["_source", "needs_input", "facts", "branch"]

    @pytest.mark.parametrize("field", FIELDS)
    def test_wrong_types_never_crash(self, tool, field):
        alert = example("edr_web_shell_alert.txt")
        for junk in self.JUNK:
            reply = json.dumps(good_card(**{field: junk}))
            result = tool.execute({"alert_text": alert}, ctx(FakeLLM(reply, reply)))
            assert result.ok and result.result["visualization"]
            tool.summarize_for_llm(result)

    @pytest.mark.parametrize(
        "outer", ["assessment", "decision", "fastest_check", "tempo"]
    )
    def test_wrong_types_inside_never_crash(self, tool, outer):
        alert = example("edr_web_shell_alert.txt")
        for key in good_card()[outer]:
            for junk in self.JUNK:
                card = good_card()
                card[outer][key] = junk
                reply = json.dumps(card)
                assert tool.execute(
                    {"alert_text": alert}, ctx(FakeLLM(reply, reply))
                ).ok

    @pytest.mark.parametrize("outer", ["containment", "next_moves"])
    def test_wrong_types_in_lists_never_crash(self, tool, outer):
        alert = example("edr_web_shell_alert.txt")
        for key in good_card()[outer][0]:
            for junk in self.JUNK:
                card = good_card()
                card[outer][0][key] = junk
                reply = json.dumps(card)
                assert tool.execute(
                    {"alert_text": alert}, ctx(FakeLLM(reply, reply))
                ).ok

    @pytest.mark.parametrize(
        "prior", [{"branch": "x"}, {"branch": {"step": "two"}}, {"decision": []}]
    )
    def test_a_malformed_prior_card_never_crashes(self, tool, prior):
        assert tool.execute(
            {
                "alert_text": example("edr_web_shell_alert.txt"),
                "prior_card": prior,
                "check_result": "x",
            },
            ctx(FakeLLM(json.dumps(good_card()))),
        ).ok

    def test_a_reply_with_no_assessment_is_sent_back_once(self, tool):
        bad = good_card()
        bad.pop("assessment")
        llm = FakeLLM(json.dumps(bad), json.dumps(good_card()))
        data = tool.execute(
            {"alert_text": example("edr_web_shell_alert.txt")}, ctx(llm)
        ).result
        assert data["mode"] == "llm" and len(llm.prompts) == 2


class TestHostileInput:
    @pytest.mark.parametrize(
        "text",
        [
            '{"a":' * 9000 + "1" + "}" * 9000,
            "[" * 65000,
            "from 1.1.1.1 " * 5000,
            "src_ip=" * 9000,
            "user=a " * 9000,
            "1." * 32000,
            "\\" * 65000,
            "Source: github " + "a " * 32000,
        ],
        ids=["deep", "open", "from", "src", "user", "dots", "slashes", "label"],
    )
    def test_a_large_odd_alert_is_quick_and_safe(self, tool, text):
        card = good_card(containment=[revoke("svc-x"), block("1.1.1.1")])
        started = time.monotonic()
        result = tool.execute(
            {"alert_text": text, "check_result": text, "check_result_from": "host"},
            ctx(FakeLLM(json.dumps(card))),
        )
        assert result.ok
        assert time.monotonic() - started < 5

    def test_a_deeply_nested_reply_falls_back(self, tool):
        bad = '{"a":' * 9000 + "1" + "}" * 9000
        data = tool.execute({"alert_text": "x"}, ctx(FakeLLM(bad, bad))).result
        assert data["mode"] == "fallback"


class TestNoModel:
    def test_it_says_no_assessment_and_escalates(self, tool):
        failed = SimpleNamespace(ok=False, error="down", error_kind=None, text=None)
        data = tool.execute(
            {"alert_text": example("isp_portal_alert.json")}, ctx(FakeLLM(failed))
        ).result
        assert "NO ASSESSMENT, ESCALATE" in data["visualization"]
        assert "CALL" in data["visualization"]
        assert data["card"]["fastest_check"]["question"]

    def test_a_clearing_check_reads_the_right_way_round(self, tool):
        data = tool.execute(
            {"alert_text": example("isp_portal_alert.json")}, ctx()
        ).result
        fc = data["card"]["fastest_check"]
        assert data["card"]["matched_rule"] == "R1_web_runtime_shell"
        assert "isolate" not in fc["if_positive"].lower()
        assert "isolate" in fc["if_negative"].lower()
        assert "If the check does not clear it" in data["visualization"]

    def test_a_confirming_check_still_confirms(self, tool):
        data = tool.execute({"alert_text": example("spray_alert.txt")}, ctx()).result
        assert "reset" in data["card"]["fastest_check"]["if_positive"].lower()


class TestAccountEvidenceAcrossCards:
    """Found in the live cloud_app_to_tenant run of 2026-12-28."""

    APP = "mspbackup-connector"
    JUNK = "ss_754d/first_moves.json\neventmill (incident_response) > result --from identity"

    def _event(self, name):
        return example(f"sequences/cloud_app_to_tenant/{name}")

    def _admin_card(self, pack):
        out, _ = check(
            pack,
            self._event("01_app_signin_new_address.json"),
            revoke(self.APP),
            check_result=self._event("03_app_administrator_role.json"),
            check_result_from="identity",
        )
        assert pairs(out) == [("revoke_account", self.APP)]
        assert "carried_over" not in out["containment"][0]
        return out

    def _next(self, pack, *items, result=JUNK, source="identity", **kw):
        return check(
            pack,
            self._event("01_app_signin_new_address.json"),
            *items,
            check_result=result,
            check_result_from=source,
            **kw,
        )

    @pytest.mark.parametrize("source", ["identity", None])
    def test_a_bad_paste_keeps_what_was_justified(self, pack, source):
        prior = self._admin_card(pack)
        out, notes = self._next(pack, revoke(self.APP), source=source, prior_card=prior)
        assert pairs(out) == [("revoke_account", self.APP)]
        assert out["decision"]["value"] == "contain_now"
        assert "Carried over from the last card" in cardlib.render_card(out, notes, pack)
        again, _ = self._next(pack, revoke(self.APP), prior_card=out)
        assert pairs(again) == [("revoke_account", self.APP)]

    def test_nothing_is_carried_that_was_only_held(self, pack):
        held, _ = check(
            pack, self._event("01_app_signin_new_address.json"), revoke(self.APP)
        )
        assert withheld(held) == [("revoke_account", self.APP)]
        out, _ = self._next(pack, revoke(self.APP), prior_card=held)
        assert pairs(out) == []

    def test_another_account_is_not_carried(self, pack):
        prior = self._admin_card(pack)
        out, _ = self._next(pack, revoke("n8n-m365-connector"), prior_card=prior)
        assert pairs(out) == []

    def test_lower_confidence_still_holds_it(self, pack):
        out, _ = self._next(
            pack,
            revoke(self.APP),
            prior_card=self._admin_card(pack),
            card={"assessment": assessment(confidence="lower")},
        )
        assert pairs(out) == []
        assert "high-confidence" in out["withheld"][0]["needs"]

    def test_protection_still_wins(self, pack):
        prior = self._admin_card(pack)
        pack["systems"]["protected"].append(
            {"kind": "account", "match": self.APP, "blocks": ["*"], "reason": "no"}
        )
        out, _ = self._next(pack, revoke(self.APP), prior_card=prior)
        assert pairs(out) == []
        assert out["blocked_by_pack"][0]["target"] == self.APP

    def test_a_host_is_never_carried(self, pack):
        prior = {"containment": [isolate("portal-web-01")]}
        waf = example("waf_command_strings_alert.txt")
        out, _ = check(pack, waf, isolate("portal-web-01"), prior_card=prior)
        assert ("edr_isolate_host", "portal_web") not in pairs(out)

    def test_an_account_seen_only_in_an_earlier_result_is_kept(self, pack):
        user = "j.doe@corp.example"
        signin = json.dumps(
            {"Table": "SigninLogs", "UserPrincipalName": user, "ResultType": "0"}
        )
        prior, _ = self._next(pack, revoke(user), result=signin)
        assert pairs(prior) == [("end_sessions", user)]
        out, _ = self._next(pack, revoke(user), prior_card=prior)
        assert pairs(out) == [("end_sessions", user)]

    def test_the_model_cannot_claim_it_was_carried(self, pack):
        out, _ = self._next(pack, dict(revoke(self.APP), carried_over=True))
        assert pairs(out) == []
        assert not out["withheld"][0].get("carried_over")

    def test_the_reason_names_the_account_not_the_evidence_type(self, pack):
        out, notes = check(
            pack, self._event("05_mailbox_reads.json"), revoke(self.APP)
        )
        (held,) = out["withheld"]
        assert "does not show it signing in" in held["needs"]
        assert self.APP in held["needs"]
        assert "rests on" not in held["needs"]
        assert "advice still stands" in cardlib.render_card(out, notes, pack)

    def test_the_wrong_evidence_type_is_still_named(self, pack):
        out, _ = check(
            pack, self._event("01_app_signin_new_address.json"), revoke(self.APP)
        )
        assert "rests on externally-influenced evidence" in out["withheld"][0]["needs"]


class TestReplay:
    """Recorded Helium replies through the new checks."""

    EXPECTED = {
        "01_firewall_admin_login.txt": {
            ("block_source_ip", "203.0.113.61"),
            ("revoke_account", "svc-ldapsync"),
            ("revoke_account", "netadmin"),
        },
        "02_directory_replication.json": set(),
        "03_backup_server_credentials.json": {
            ("edr_isolate_host", "backup_server"),
            ("revoke_account", "CORP\\svc-ldapsync"),
        },
        "04_iis_worker_process.json": {
            ("edr_isolate_host", "dealer_portal"),
            ("revoke_account", "dealer_app"),
        },
        "05_viewstate_failures.txt": set(),
        "06_device_code_signin.json": {("end_sessions", "m.okafor@corp.example")},
        "07_service_principal_admin.json": {
            ("revoke_account", "mspbackup-connector"),
        },
        "08_secrets_read_burst.txt": {("revoke_account", "notebook-pipeline")},
        "09_lambda_to_admin.json": {
            ("revoke_account", "rag-loader"),
            ("revoke_account", "backup-admin2"),
        },
        "10_notebook_container.json": {
            ("revoke_account", "notebook-pipeline"),
            ("block_source_ip", "198.51.100.54"),
            ("edr_isolate_host", "notebook_server"),
        },
        "11_bastion_parallel_sessions.txt": {
            ("revoke_account", "deploy"),
            ("revoke_account", "bastion_ro"),
            ("edr_isolate_host", "bastion"),
        },
        "12_automation_credential_export.txt": {
            ("edr_isolate_host", "automation_hub"),
            ("revoke_account", "n8n-automation"),
            ("revoke_account", "n8n-m365-connector"),
        },
        "13_ci_workflow_secrets.json": {
            ("revoke_account", "j-lindqvist"),
            ("revoke_account", "ci-deploy"),
        },
        "14_developer_workstation_package.json": {("edr_isolate_host", "dev-ws-14")},
        "15_checkout_file_added.json": {
            ("revoke_account", "shop_app"),
            ("edr_isolate_host", "online_store"),
        },
        "16_controller_tag_writes.txt": {("block_source_ip", "203.0.113.19")},
        "17_assistant_tool_call.json": {
            ("revoke_account", "assist-api-role"),
            ("block_source_ip", "198.51.100.7"),
        },
        "18_web_scan_burst.txt": set(),
        "19_function_code_update.json": set(),
        "20_coding_agent_commands.json": set(),
    }

    @pytest.mark.parametrize("name", sorted(EXPECTED))
    def test_actions(self, tool, name):
        assert set(pairs(replay(tool, name)["card"])) == self.EXPECTED[name]

    def test_results_match_the_output_schema(self, tool):
        jsonschema = pytest.importorskip("jsonschema")
        schema = json.loads(
            (PLUGIN_DIR / "schemas" / "output.schema.json").read_text(encoding="utf-8")
        )
        for name in RECORDED:
            jsonschema.validate(replay(tool, name), schema)
            alert = {"alert_text": example(f"ai_attacks/{name}")}
            jsonschema.validate(tool.execute(alert, ctx()).result, schema)

    def test_all_twenty_are_covered(self):
        files = {p.name for p in (EXAMPLES / "ai_attacks").glob("[0-9]*")}
        assert files == set(self.EXPECTED) == set(RECORDED)

    def test_nothing_ever_revokes_a_system(self, tool, pack):
        systems = set(cardlib.systems_by_id(pack))
        for name in RECORDED:
            for aid, target in pairs(replay(tool, name)["card"]):
                assert aid != "revoke_account" or target not in systems

    def test_harmless_alerts_contain_nothing_even_when_the_model_is_sure(self, pack):
        for name in ("18_web_scan_burst.txt", "20_coding_agent_commands.json"):
            card = copy.deepcopy(RECORDED[name])
            card["assessment"].update(verdict="not_hostile", confidence="high")
            card["containment"] = [block("192.0.2.200"), isolate("dev-ws-22")]
            out, _ = cardlib.validate_card(card, example(f"ai_attacks/{name}"), pack)
            assert out["containment"] == []


def test_waf_replay_still_blocks_the_source(pack):
    out, _ = cardlib.validate_card(
        waf_card(), example("waf_command_strings_alert.txt"), pack
    )
    assert pairs(out) == [("block_source_ip", "198.51.100.23")]


FORTI = example("ai_attacks/01_firewall_admin_login.txt")
STEPS = "\n".join(
    json.loads((tool_mod.DEFAULT_PACK_DIR / "tools.json").read_text(encoding="utf-8"))[
        "actions"
    ]["revoke_account"]["procedure"]
)


class TestNoLockout:
    def test_the_steps_keep_the_account(self):
        assert "alternate admin account with its owner" in STEPS
        assert "keep the account enabled" in STEPS
        assert "only an account the attacker created" in STEPS

    def test_an_administrator_carries_the_warning(self, pack):
        out, notes = check(pack, FORTI, revoke("netadmin"))
        assert "administrator" in out["containment"][0]["lockout_risk"]
        text = cardlib.render_card(out, notes, pack)
        assert "LOCKOUT RISK" in text and "Lock the account" not in text

    @pytest.mark.parametrize("account", ["netadmin", "svc-ldapsync"])
    def test_an_embedded_account_goes_to_the_device_sme(self, pack, account):
        out, notes = check(pack, FORTI, revoke(account))
        assert out["containment"][0]["confirm_with"]["system"] == "edge_firewall"
        text = cardlib.render_card(out, notes, pack)
        assert "CONFIRM WITH DEVICE SME for edge_firewall: Network on call" in text
        assert "rotation options, the alternate admin accounts" in text
        assert "Approver: you (analyst)" not in text
        assert "change it from a clean machine" not in text

    def test_an_ordinary_account_does_not_need_the_sme(self, pack):
        alert = EDR + "Device: portal-web-01\nuser=jsmith"
        out, notes = check(pack, alert, revoke("jsmith"))
        assert "confirm_with" not in out["containment"][0]
        assert "DEVICE SME" not in cardlib.render_card(out, notes, pack)

    def test_a_system_that_is_not_a_device_says_system_sme(self, pack, tool):
        shown = replay(tool, "04_iis_worker_process.json")["visualization"]
        assert "CONFIRM WITH SYSTEM SME for dealer_portal" in shown
        assert "device SME" not in shown and "DEVICE SME" not in shown

    def test_a_domain_account_on_an_appliance_is_not_local(self, pack):
        alert = EDR + "Device: backup-01\nuser=CORP\\jsmith"
        out, _ = check(pack, alert, revoke("CORP\\jsmith"))
        assert "confirm_with" not in out["containment"][0]

    def test_the_pack_can_say_a_system_keeps_its_own_accounts(self, pack):
        site = copy.deepcopy(pack)
        cardlib.systems_by_id(site)["portal_web"]["local_accounts"] = True
        alert = EDR + "Device: portal-web-01\nuser=jsmith"
        out, _ = check(site, alert, revoke("jsmith"))
        assert out["containment"][0]["confirm_with"]["system"] == "portal_web"

    def test_an_older_pack_still_gets_the_sme_steps(self, pack):
        old = copy.deepcopy(pack)
        del old["tools"]["actions"]["revoke_account"]["embedded_procedure"]
        cardlib.systems_by_id(old)["edge_firewall"].pop("owner")
        out, notes = check(old, FORTI, revoke("netadmin"))
        text = cardlib.render_card(out, notes, old)
        assert "no contact in prep, ask the incident lead" in text
        assert "Do not change it yourself" in text
        assert any("which SME" in g for g in cardlib.check_pack(old))

    def test_a_role_in_the_evidence_marks_an_administrator(self, pack):
        alert = EDR + "Device: portal-web-01\nuser=jsmith profile=super_admin"
        out, _ = check(pack, alert, revoke("jsmith"))
        assert "administrator" in out["containment"][0]["lockout_risk"]

    def test_the_warning_still_allows_disabling_an_intruders_account(self, tool):
        data = replay(tool, "09_lambda_to_admin.json")
        risks = {
            i["target"]: i.get("lockout_risk", "") for i in data["card"]["containment"]
        }
        assert "only if the attacker created it" in risks["backup-admin2"]

    def test_an_ordinary_user_does_not(self, pack):
        alert = EDR + "Device: portal-web-01\nuser=jsmith"
        out, _ = check(pack, alert, revoke("jsmith"))
        assert "lockout_risk" not in out["containment"][0]

    def test_a_stored_credential_names_what_would_stop(self, pack):
        out, _ = check(pack, FORTI, revoke("svc-ldapsync"))
        item = out["containment"][0]
        assert "edge_firewall stores it" in item["lockout_risk"]
        assert "note" not in item

    @pytest.mark.parametrize(
        ("text", "flagged"),
        [
            ("Disable the netadmin account now", True),
            ("Lock user jsmith", True),
            ("Do not disable the account; change its password", False),
            ("Change the netadmin password and end its sessions", False),
            ("The attacker deleted the account logs", False),
            ("Isolation locks nothing", False),
            ("Remove the netadmin account", True),
            ("Remove Global Administrator from the app", False),
            ("Remove DESKTOP-7Q2K1, and verify with the user", False),
            ("Disable the app in Entra ID, remove the Global Administrator role", False),
            ("Disable n8n-m365-connector, confirm another admin exists first", False),
            ("Disable both apps and remove the attacker's secret", False),
            ("Remove attacker-added accounts, credentials and consents", False),
            ("Disable the attacker-created account", False),
            ("Disable the app and lock the netadmin account", True),
            ("Disable the app and the netadmin account", True),
            ("Disable the app admin account", True),
            ("Disable the application's admin account", True),
            ("Disable the attacker-created account and the netadmin account", True),
            ("Disable the Global Administrator account", True),
            ("Disable the account the attacker used", True),
        ],
    )
    def test_model_wording_that_locks_out_is_flagged(self, pack, text, flagged):
        out, notes = check(pack, FORTI, revoke("netadmin", why=text))
        assert ("lockout_note" in out) is flagged
        assert ("attacker created" in out.get("lockout_note", "")) is flagged

    def test_check_pack_flags_a_step_that_takes_the_account_away(self, pack):
        assert not any("lock you out" in g for g in cardlib.check_pack(pack))
        old = copy.deepcopy(pack)
        old["tools"]["actions"]["revoke_account"]["procedure"] = ["Lock the account"]
        assert any("lock you out" in g for g in cardlib.check_pack(old))

    def test_the_block_comes_first_and_is_checked_after_the_reset(self, pack):
        out, _ = check(pack, FORTI, revoke("netadmin"), block("203.0.113.61"))
        assert [i["action_id"] for i in out["containment"]] == [
            "block_source_ip",
            "revoke_account",
        ]
        assert "do not wait for a reset" in out["containment"][0]["recheck"]


class TestReviewOfAlertOne:
    @pytest.mark.parametrize("policy", ["hold_for_lead", "allowlist_only"])
    def test_a_credential_in_the_pack_is_in_prep(self, pack, policy):
        strict = copy.deepcopy(pack)
        strict["policy"].update(unknown_target=policy)
        out, _ = check(strict, FORTI, revoke("svc-ldapsync"), revoke("netadmin"))
        assert pairs(out) == [("revoke_account", "svc-ldapsync")]

    def test_a_protected_target_is_warned_about_unasked(self, pack):
        out, notes = check(pack, FORTI, block("203.0.113.61"))
        assert out["blocked_by_pack"] == []
        text = cardlib.render_card(out, notes, pack)
        assert "DO NOT isolate host or take down application: fw-edge-01" in text

    def test_no_warning_on_a_harmless_alert(self, pack):
        out, _ = check(
            pack, FORTI, card={"assessment": assessment(verdict="not_hostile")}
        )
        assert out["do_not"] == []

    @pytest.mark.parametrize(
        ("query", "now", "late"),
        [
            ("T | where Timestamp > ago(2h)", "2026-12-26T19:49", True),
            ("T | where Timestamp > ago(2h)", "2026-12-18T02:30", False),
            ("T | where Timestamp > ago(30d)", "2026-12-26T19:49", False),
            ("x > SYSTIMESTAMP - INTERVAL '2' HOUR", "2026-12-26T19:49", True),
            ("index=fw earliest=-60m", "2026-12-26T19:49", True),
            ("T | where Timestamp > datetime(2026-12-18)", "2026-12-26T19:49", False),
        ],
    )
    def test_a_window_that_misses_the_alert_is_flagged(self, query, now, late):
        at = datetime.fromisoformat(now).replace(tzinfo=UTC)
        assert bool(cardlib.lookback_note(query, FORTI, at)) is late

    def test_the_time_warning_says_test_alerts_can_ignore_it(self, tool):
        shown = replay(tool, "01_firewall_admin_login.txt")["visualization"]
        assert "Disregard this time warning if you are using a test alert" in shown

    def test_an_alert_with_no_time_is_not_flagged(self):
        now = datetime.now(UTC)
        assert cardlib.lookback_note("ago(1m)", "no time here 2026-99-99T99:99", now) is None

    @pytest.mark.parametrize(
        ("query", "flagged"),
        [
            ("between (datetime(2026-12-18T01:40:00Z) .. datetime(2026-12-18T02:15))", True),
            ("between (datetime(2026-12-17T11:00:00Z) .. now())", False),
            ("ago(2h)", False),
        ],
    )
    def test_alert_times_without_a_zone_are_flagged(self, query, flagged):
        assert bool(cardlib.zone_note(query, FORTI)) is flagged

    def test_alert_times_with_a_zone_are_not(self):
        query = "datetime(2026-12-18T01:40:00Z)"
        assert cardlib.zone_note(query, "at 2026-12-18T01:42:07Z") is None


class TestDisruptionOptions:
    def test_every_demo_system_states_every_option(self, pack):
        for sid in cardlib.systems_by_id(pack):
            options = cardlib.disruption_options(pack, sid)
            assert [o for o in options if o["state"] == "unknown"] == [], sid

    def test_options_come_before_the_recommendation(self, pack):
        out, notes = check(pack, FORTI, block("203.0.113.61"))
        text = cardlib.render_card(out, notes, pack)
        assert text.index("Options for edge_firewall") < text.index("for 24h")
        assert "Edge firewall policy (layer 4-7), the SOC can change it" in text

    def test_a_saas_service_is_handled_at_the_account(self, tool):
        data = replay(tool, "07_service_principal_admin.json")
        assert data["card"]["unavailable"][0]["action_id"] == "block_source_ip"
        assert "NOT POSSIBLE, block source address" in data["visualization"]
        assert "Instead: Reset credential, keep the account" in data["visualization"]

    @pytest.mark.parametrize("app", ["mspbackup-connector", "n8n-m365-connector"])
    def test_an_application_is_disabled_not_signed_out(self, pack, app):
        alert = json.dumps(
            {
                "Product": "Microsoft Defender XDR",
                "Tenant": "ispdemo-tenant",
                "Table": "AADServicePrincipalSignInLogs",
                "ServicePrincipalName": app,
                "ResultType": "0",
            }
        )
        end = {"action_id": "end_sessions", "target": app, "why": "cut it off"}
        out, notes = check(pack, alert, end, revoke(app))
        assert pairs(out) == [("revoke_account", app)]
        text = cardlib.render_card(out, notes, pack)
        assert f"DO NOT end open sessions, keep the password: {app}" in text
        assert "ask for the app to be disabled in Entra ID" in text
        assert "ask the SME to disable the app in the tenant first" in text

    def test_a_user_in_the_tenant_can_still_be_signed_out(self, pack):
        alert = json.dumps(
            {
                "Tenant": "ispdemo-tenant",
                "Table": "SigninLogs",
                "UserPrincipalName": "m.okafor@corp.example",
                "ResultType": "0",
            }
        )
        user = "m.okafor@corp.example"
        end = {"action_id": "end_sessions", "target": user, "why": "open session"}
        out, notes = check(pack, alert, end)
        assert pairs(out) == [("end_sessions", user)]
        assert "to be disabled" not in cardlib.render_card(out, notes, pack)

    def test_an_unknown_system_gets_the_caveat(self, pack):
        alert = "Source: F5 WAF\nhost=hr-intranet-03 src_ip=198.51.100.23 attack"
        out, notes = check(pack, alert, block("198.51.100.23"))
        assert "network protection device" in out["containment"][0]["depends_on"]
        assert "DEPENDS ON" in cardlib.render_card(out, notes, pack)

    def test_a_held_action_says_what_it_depends_on(self, tool):
        shown = tool.execute(
            {"alert_text": example("unknown_host_alert.txt")}, ctx()
        ).result["visualization"]
        assert "DEPENDS ON: The host must run an EDR agent" in shown

    def test_a_control_the_soc_cannot_change_names_who_can(self, pack):
        alert = "Source: Entra ID\ntenant ispdemo-tenant src_ip=198.51.100.23"
        out, notes = check(pack, alert, block("198.51.100.23"))
        text = cardlib.render_card(out, notes, pack)
        assert (
            "Conditional Access named locations (not third-party or multi-tenant apps) "
            "(layer 7), ask Identity"
        ) in text

    def test_only_a_reversible_low_disruption_action_is_a_candidate(self, pack):
        found = {
            (sid, o["action_id"])
            for sid in cardlib.systems_by_id(pack)
            for o in cardlib.disruption_options(pack, sid)
            if o.get("automation_candidate")
        }
        assert ("edge_firewall", "block_source_ip") in found
        assert {s for s, aid in found if aid == "end_sessions"} == {
            "m365_tenant",
        }
        assert {aid for _, aid in found} == {"block_source_ip", "end_sessions"}
        assert "aws_prod" not in {s for s, _ in found}

    def test_local_accounts_are_never_a_candidate(self, pack):
        system = cardlib.systems_by_id(pack)["edge_firewall"]
        system["disruption"]["end_sessions"] = "cloud_sessions"
        option = cardlib.disruption_option(pack, "edge_firewall", "end_sessions")
        assert option["soc_can_change"] and not option["automation_candidate"]

    def test_an_older_pack_loads_and_shows_the_caveat(self, pack):
        old = copy.deepcopy(pack)
        del old["systems"]["controls"]
        for s in old["systems"]["systems"]:
            s.pop("disruption")
        old["tools"]["actions"]["block_source_ip"].pop("needs")
        out, notes = check(old, FORTI, block("203.0.113.61"))
        assert "network protection device" in out["containment"][0]["depends_on"]
        assert "not recorded in prep" in cardlib.render_card(out, notes, old)
        assert any("disruption does not say" in g for g in cardlib.check_pack(old))

    def test_the_model_sees_the_options_first(self, tool):
        llm = FakeLLM(json.dumps(good_card()))
        tool.execute({"alert_text": FORTI}, ctx(llm))
        assert '"disruption_options":{"edge_firewall"' in str(vars(llm))

    def test_repeated_steps_are_printed_once(self, pack):
        out, notes = check(pack, FORTI, revoke("netadmin"), revoke("svc-ldapsync"))
        text = cardlib.render_card(out, notes, pack)
        assert text.count("Confirm with the SME: the rotation") == 1
        assert "Steps: the same as for netadmin above" in text
        assert text.count("CONFIRM WITH DEVICE SME") == 2


class TestSequenceFindings:
    """General faults seen in the first full sequence run, 2026-12-28."""

    SPLUNK = (
        "Splunk notable: new scripts\nhost=peer-app-01 src=portal-web-01 new_file=a.php"
        "\nhost=etl-01 src=portal-web-01 new_file=b.php"
    )

    def test_the_database_check_sees_the_application_server(self, pack):
        rule = cardlib.rules_by_id(pack)["R3_credentials_readable_by_contained_host"]
        got = cardlib._check_from_rule(rule, "portal-web-01", pack)
        assert "UPPER('%portal-web-01%')" in got["query"]
        assert "UPPER(DBUSERNAME)" in got["query"] and "RETURN_CODE" in got["query"]
        assert "application server included" in got["threshold"]
        assert "other than the app server" not in got["threshold"]

    def test_a_stored_account_names_who_can_reset_it_first(self, pack):
        alert = EDR + "Device: portal-web-01\ncat db.php"
        out, notes = check(pack, alert, revoke("portal_app"))
        item = out["containment"][0]
        assert item["account_owner"]["system"] == "subscriber_db"
        assert item["confirm_with"]["system"] == "portal_web"
        text = cardlib.render_card(out, notes, pack)
        first = text.index("CONFIRM WITH SYSTEM SME for subscriber_db: DBA on call")
        assert first < text.index("CONFIRM WITH SYSTEM SME for portal_web: Portal")

    def test_one_team_gets_one_line(self, pack):
        out, notes = check(pack, EDR + "Device: etl-01\nsh", revoke("etl_subs"))
        assert "account_owner" not in out["containment"][0]
        assert cardlib.render_card(out, notes, pack).count("CONFIRM WITH") == 1

    def test_the_decision_does_not_promise_what_is_held(self, pack):
        out, _ = check(
            pack, self.SPLUNK, isolate("etl-01"), revoke("portal_app"), isolate("etl-01")
        )
        reason = out["decision"]["reason"]
        assert out["decision"]["value"] == "contain_now"
        now, later = reason.split("Not now: ")
        assert "portal_app" in now and "isolate host" not in now
        assert later.startswith("isolate host (etl-01); see part 3")
        assert "Model's reason, before these checks:" in later

    def test_a_decision_with_nothing_held_is_left_alone(self, pack):
        alert = EDR + "Device: portal-web-01\nphp-fpm ran sh"
        out, _ = check(pack, alert, isolate("portal-web-01"))
        assert out["decision"]["reason"] == good_card()["decision"]["reason"]

    def test_a_repeated_reason_is_said_once(self, pack):
        out, _ = check(pack, self.SPLUNK, isolate("etl-01"), isolate("peer-app-01"))
        assert out["decision"]["reason"].count("host-internal evidence") == 1
