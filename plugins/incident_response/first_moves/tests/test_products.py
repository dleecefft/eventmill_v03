"""Product records: every example query must be runnable, and the right one shown."""

import copy
import importlib.util
import json
import re
import shutil
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from .test_contract import EXAMPLES, FakeLLM, _tool_mod, cardlib, ctx, good_card

lib = cardlib.productlib
NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)
RECORDS = sorted(lib.PRODUCTS_DIR.glob("*.json"))
SEQUENCES = EXAMPLES / "sequences"
PLACEHOLDERS = {
    "host",
    "account",
    "ip",
    "start",
    "end",
    "start_epoch",
    "end_epoch",
    "app id",
    "user name",
    "access key id",
    "firewall log file",
    "auth log file",
    "postgresql log file",
}


@pytest.fixture
def pack():
    return cardlib.load_pack(_tool_mod.DEFAULT_PACK_DIR)


def events(name):
    return sorted((SEQUENCES / name).glob("0*"))


def tool_for(pack, path):
    return cardlib.tools_in_play(pack, path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", RECORDS, ids=lambda p: p.stem)
def test_a_record_is_complete_and_its_examples_use_its_own_fields(path):
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["product_id"] == path.stem
    assert record["reviewed"] is None or date.fromisoformat(record["reviewed"])
    for key in ("name", "kind", "query_language", "basis", "alert_match"):
        assert record[key]
    fields = {f for t in record["tables"] for f in t["fields"]}
    for table in record["tables"]:
        assert table["fields"] and table["check"] in ("columns", "mentions", "by_hand")
        assert all(u.startswith("https://") for u in table["sources"])
    ids = [e["question_id"] for e in record["examples"]]
    assert ids and len(ids) == len(set(ids))
    for example in record["examples"]:
        assert set(example["fields_used"]) <= fields
        used = set(re.findall(r"<([a-z_ ]+)>", example["query"]))
        assert used <= PLACEHOLDERS
        assert record["query_language"] == "text_search" or "start" in used or (
            "start_epoch" in used
        )


def test_every_product_and_every_system_tool_in_the_demo_pack_resolves(pack):
    gaps = lib.check(pack, NOW)
    assert len(gaps) == 2 and "never tested here" in gaps[1]
    assert "nginx_access_logs: product record has no reviewed date" in gaps[0]
    assert all(t["tables"] for t in pack["tools"]["query_tools"])


@pytest.mark.parametrize(
    "sequence,expected,absent",
    [
        ("cloud_app_to_tenant", {"sentinel_m365"}, {"crowdstrike_falcon", "splunk"}),
        (
            "web_app_to_database",
            {"crowdstrike_falcon", "splunk", "oracle_audit"},
            {"defender_xdr", "sentinel_m365"},
        ),
        (
            "firewall_to_backup_server",
            {"defender_xdr", "sentinel_infra"},
            {"splunk", "oracle_audit"},
        ),
        ("cloud_key_to_admin", {"sentinel_aws", "aws_cloudtrail_cli"}, {"oracle_audit"}),
        ("notebook_to_database", {"splunk"}, {"defender_xdr", "sentinel_m365"}),
        ("traveller_new_phone", {"sentinel_m365"}, {"splunk", "crowdstrike_falcon"}),
        ("quarterly_finance_copy", {"splunk"}, {"sentinel_m365", "oracle_audit"}),
    ],
)
def test_each_scenario_gets_its_own_tools(pack, sequence, expected, absent):
    for path in events(sequence):
        found = set(tool_for(pack, path))
        assert expected <= found, path.name
        assert not absent & found, path.name


def test_the_backup_scenario_covers_crowdstrike_microsoft_and_syslog(pack):
    found = {t for p in events("firewall_to_backup_server") for t in tool_for(pack, p)}
    assert {"crowdstrike_falcon", "defender_xdr", "syslog_server"} <= found


def test_the_product_that_raised_the_alert_comes_first(pack):
    edr = "Source: {}\nDeviceName: portal-web-01\nphp-fpm spawned sh -c id"
    falcon = cardlib.tools_in_play(pack, edr.format("CrowdStrike Falcon"))
    defender = cardlib.tools_in_play(pack, edr.format("Microsoft Defender for Endpoint"))
    assert falcon[0] == "crowdstrike_falcon" and "defender_xdr" not in falcon
    assert defender[0] == "defender_xdr" and "crowdstrike_falcon" not in defender


def test_event_field_names_in_the_records_are_real(pack):
    """A sample row that names a table uses that table's published columns."""
    tables = {
        t["name"].lower(): {*t["fields"], *t.get("more_fields", [])}
        for tool in pack["tools"]["query_tools"]
        for t in tool["tables"]
    }
    seen = 0
    for path in SEQUENCES.glob("*/0*.json"):
        for row in cardlib._dicts(json.loads(path.read_text(encoding="utf-8"))):
            name = str(row.get("event_simpleName") or "").lower()
            if name:
                seen += 1
                assert set(row) - {"Timestamp", "event_simpleName"} <= tables[name] | {
                    "UserName"
                }, path.name
    assert seen >= 14
    mail = json.loads(events("cloud_app_to_tenant")[4].read_text(encoding="utf-8"))
    office = [r for r in mail["Timeline"] if r["Table"] == "OfficeActivity"]
    assert office
    for row in office:
        assert set(row) - {"Time", "Table"} <= tables["officeactivity"]


def test_only_the_tools_in_play_reach_the_model_in_full(pack):
    path = events("web_app_to_database")[0]
    llm = FakeLLM(json.dumps(good_card()))
    _tool_mod.FirstMoves().execute(
        {"alert_text": path.read_text(encoding="utf-8")}, ctx(llm)
    )
    prompt = llm.prompts[0]["prompt"]
    assert "NewScriptWritten" in prompt and "UNIFIED_AUDIT_TRAIL" in prompt
    assert "AADServicePrincipalSignInLogs" not in prompt
    assert "DeviceProcessEvents" not in prompt
    assert "more_fields" not in prompt and "learn.microsoft.com" not in prompt
    assert "2026-12-01T13:00:00Z" in prompt and "<start>" not in prompt
    everything = cardlib.compact_pack_text(pack)
    chosen = cardlib.compact_pack_text(pack, tool_for(pack, path))
    assert len(chosen) < len(everything)


def test_the_no_model_card_asks_in_the_product_this_system_uses():
    out = _tool_mod.FirstMoves().execute(
        {
            "alert_text": events("web_app_to_database")[0].read_text(encoding="utf-8"),
            "use_llm": False,
        },
        ctx(),
    )
    check = out.result["card"]["fastest_check"]
    assert check["tool_id"] == "crowdstrike_falcon"
    assert "portal-web-01" in check["query"] and "<" not in check["query"].replace(
        "(?<", ""
    )
    assert "not tested here yet" in out.result["visualization"]


def validated(pack, text, **check):
    card = good_card(
        fastest_check=dict(good_card()["fastest_check"], **check),
        _source={"mode": "llm"},
    )
    return cardlib.validate_card(card, text, pack, now=NOW)[0]["fastest_check"]


def test_a_published_field_is_not_called_unknown(pack, isp_text):
    ok = validated(pack, isp_text, fields_used=["DeviceName", "SHA256"])
    assert "field_note" not in ok
    bad = validated(pack, isp_text, fields_used=["DeviceName", "MadeUpField"])
    assert "MadeUpField" in bad["field_note"]


@pytest.fixture
def isp_text():
    return (EXAMPLES / "isp_portal_alert.json").read_text(encoding="utf-8")


def test_the_note_says_documented_tested_or_stale(pack, isp_text):
    def with_tool(**values):
        out = copy.deepcopy(pack)
        next(
            t for t in out["tools"]["query_tools"] if t["tool_id"] == "defender_xdr"
        ).update(values)
        return validated(out, isp_text)["schema_note"]

    assert "not tested here yet" in with_tool()
    assert "not reviewed yet" in with_tool(reviewed=None)
    assert "tested here on 2026-12-20" in with_tool(tested_here="2026-12-20")
    old = (NOW - timedelta(days=91)).date().isoformat()
    assert "STALE" in with_tool(reviewed=old) and "still usable" in with_tool(
        reviewed=old
    )
    edge = (NOW - timedelta(days=90)).date().isoformat()
    assert "STALE" not in with_tool(reviewed=edge)


def test_a_tool_that_does_not_cover_the_system_is_flagged(pack):
    text = "Source: CrowdStrike Falcon\nComputerName: portal-web-01\nsh -c id"
    note = validated(pack, text, tool_id="sentinel_m365", fields_used=["AppId"])
    assert "does not list sentinel_m365 for portal_web" in note["tool_note"]


def test_code_fills_times_the_model_left_open(pack):
    text = "Source: CrowdStrike Falcon\nTime: 2026-12-28T10:00:00Z\nhost: portal-web-01"
    check = validated(
        pack, text, tool_id="splunk", query="earliest=<start_epoch> latest=<end>"
    )
    start = int(datetime(2026, 12, 28, 9, tzinfo=UTC).timestamp())
    assert check["query"] == f"earliest={start} latest=2026-12-28T12:00:00Z"


def test_the_window_allows_for_a_missing_time_zone():
    assert lib.search_window("at 2026-12-28 10:00:00", NOW)["start"].startswith(
        "2026-12-27T20:00"
    )
    assert lib.search_window("2026-12-28 10:00:00 UTC", NOW)["start"].startswith(
        "2026-12-28T09:00"
    )
    assert lib.search_window("no time here", NOW) == {}


def test_a_pack_with_its_own_tables_and_no_products_still_works(tmp_path):
    folder = tmp_path / "older"
    shutil.copytree(_tool_mod.DEFAULT_PACK_DIR, folder)
    tools = json.loads((folder / "tools.json").read_text(encoding="utf-8"))
    tools["query_tools"] = [
        {
            "tool_id": "defender_xdr",
            "kind": "edr",
            "query_language": "kql",
            "tables": [{"name": "DeviceProcessEvents", "fields": ["DeviceName"]}],
        }
    ]
    (folder / "tools.json").write_text(json.dumps(tools), encoding="utf-8")
    systems = json.loads((folder / "systems.json").read_text(encoding="utf-8"))
    for system in systems["systems"]:
        del system["query_tools"]
    (folder / "systems.json").write_text(json.dumps(systems), encoding="utf-8")
    old = cardlib.load_pack(folder)
    assert cardlib.tools_in_play(old, "host portal-web-01") is None
    assert '"fields":["DeviceName"]' in cardlib.compact_pack_text(old)
    assert not any("product record" in g for g in lib.check(old, NOW))


@pytest.mark.parametrize("product", ["no_such_product", "../pack/tools"])
def test_a_missing_product_is_reported_and_never_blocks_a_card(tmp_path, product):
    folder = tmp_path / "site"
    shutil.copytree(_tool_mod.DEFAULT_PACK_DIR, folder)
    tools = json.loads((folder / "tools.json").read_text(encoding="utf-8"))
    tools["query_tools"][1]["product"] = product
    (folder / "tools.json").write_text(json.dumps(tools), encoding="utf-8")
    pack = cardlib.load_pack(folder)
    assert any("product" in g and "crowdstrike" in g for g in lib.check(pack, NOW))
    out = _tool_mod.FirstMoves().execute(
        {
            "alert_text": "Source: CrowdStrike Falcon\nhost: portal-web-01\nsh -c id",
            "pack_dir": str(folder),
            "use_llm": False,
        },
        ctx(),
    )
    assert out.ok


def test_a_site_copy_of_a_record_wins(tmp_path):
    folder = tmp_path / "site"
    shutil.copytree(_tool_mod.DEFAULT_PACK_DIR, folder)
    (folder / "products").mkdir()
    record = lib.load_product("splunk_web_db", [lib.PRODUCTS_DIR])
    record["name"] = "Our Splunk"
    (folder / "products" / "splunk_web_db.json").write_text(
        json.dumps(record), encoding="utf-8"
    )
    tools = cardlib.query_tools_by_id(cardlib.load_pack(folder))
    assert tools["splunk"]["name"] == "Our Splunk"


# --- scripts/refresh_product_schemas.py, with no network ---


def _script():
    path = Path(__file__).resolve().parents[4] / "scripts/refresh_product_schemas.py"
    spec = importlib.util.spec_from_file_location("refresh_product_schemas", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _page(names):
    rows = "".join(f"<tr><td>{n}</td><td>string</td></tr>" for n in names)
    return f"<table>{rows}</table>"


@pytest.fixture
def refresh(tmp_path, monkeypatch):
    script = _script()
    record = {
        "product_id": "demo",
        "reviewed": "2026-01-01",
        "tables": [
            {
                "name": "T",
                "fields": ["One", "Two"],
                "more_fields": ["Three", "Four", "Five"],
                "check": "columns",
                "sources": ["https://example.com/t"],
            }
        ],
    }
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(record), encoding="utf-8")

    def run(names, *args):
        page = None if names is None else _page(names)
        monkeypatch.setattr(script, "fetch", lambda url: page)
        code = script.main(["demo", "--dir", str(tmp_path), *args])
        return code, json.loads(path.read_text(encoding="utf-8")), record

    return run


ALL = ["One", "Two", "Three", "Four", "Five"]


def test_a_report_changes_nothing(refresh, capsys):
    code, after, before = refresh([*ALL, "Six"])
    assert code == 1 and after == before
    assert "new Six" in capsys.readouterr().out


def test_approval_adds_new_columns_and_dates_the_review(refresh):
    code, after, _ = refresh([*ALL, "Six"], "--approve")
    assert code == 0
    assert after["tables"][0]["more_fields"][-1] == "Six"
    assert after["reviewed"] == datetime.now(UTC).date().isoformat()


@pytest.mark.parametrize("names", [None, ["One"], ["One", *ALL[2:], "Six"]])
def test_a_missing_field_or_unread_page_cannot_be_approved(refresh, names):
    code, after, before = refresh(names, "--approve")
    assert code == 1 and after == before


def test_approval_needs_a_named_product():
    with pytest.raises(SystemExit):
        _script().main(["--approve"])


def test_the_script_writes_records_in_their_own_style():
    script = _script()
    for path in RECORDS:
        text = path.read_text(encoding="utf-8")
        assert script.dump(json.loads(text)) == text, path.name


class TestResultFrom:
    """The paste hint names who recorded the log the check reads."""

    @pytest.mark.parametrize(
        ("tool_id", "query", "system_id", "expected"),
        [
            ("sentinel_m365", "OfficeActivity | take 5", "m365_tenant", "identity"),
            ("crowdstrike_falcon", "#event_simpleName=ProcessRollup2", "portal_web", "host"),
            ("defender_xdr", "DeviceProcessEvents | take 5", "backup_server", "host"),
            ("defender_xdr", "IdentityLogonEvents | take 5", "domain_controllers", "identity"),
            ("defender_xdr", "union DeviceLogonEvents, IdentityLogonEvents", "x", None),
            ("oracle_audit", "SELECT * FROM UNIFIED_AUDIT_TRAIL", "subscriber_db", "network"),
            ("splunk", "index=os sourcetype=linux_secure", "bastion", None),
            ("splunk", "index=web sourcetype=access_combined", "portal_web", "network"),
            ("sentinel_aws", "AWSCloudTrail | take 5", "aws_prod", "identity"),
            (None, "Entra AuditLogs for the app", "msp_backup_app", "identity"),
            (None, "any log for the app", "m365_tenant", "identity"),
            (None, "any log for the server", "portal_web", None),
            (None, "any log", None, None),
        ],
    )
    def test_source(self, pack, tool_id, query, system_id, expected):
        check = {"tool_id": tool_id, "query": query}
        assert lib.result_from(check, pack, system_id) == expected

    def test_records_use_known_values(self):
        for path in RECORDS:
            for table in json.loads(path.read_text(encoding="utf-8"))["tables"]:
                assert table.get("result_from") in (None, *lib.RESULT_FROM), path.name

    def test_the_card_shows_it_or_asks(self, pack):
        alert = (EXAMPLES / "edr_web_shell_alert.txt").read_text(encoding="utf-8")
        out, notes = cardlib.validate_card(good_card(), alert, pack)
        for source in lib.RESULT_FROM:
            out["fastest_check"]["result_from"] = source
            assert f"result --from {source}" in cardlib.render_card(out, notes, pack)
        out["fastest_check"]["result_from"] = None
        text = cardlib.render_card(out, notes, pack)
        assert "result --from <who recorded it>" in text and "Not sure: network" in text


def test_the_model_can_ask_about_the_device_and_about_inbox_rules(pack):
    llm = FakeLLM(json.dumps(good_card()))
    path = events("traveller_new_phone")[0]
    _tool_mod.FirstMoves().execute(
        {"alert_text": path.read_text(encoding="utf-8")}, ctx(llm)
    )
    prompt = llm.prompts[0]["prompt"]
    assert "DeviceDetail.isManaged" in prompt and "AuthenticationDetails" in prompt
    assert "UpdateInboxRules" in prompt and "MfaDetail" not in prompt
    tool = next(t for t in pack["tools"]["query_tools"] if t["tool_id"] == "sentinel_m365")
    for question in ("usual_device", "inbox_rules"):
        example = next(e for e in tool["examples"] if e["question_id"] == question)
        check = validated(
            pack,
            path.read_text(encoding="utf-8"),
            tool_id="sentinel_m365",
            query=lib.fill(
                example["query"],
                {
                    "account": "p.lindqvist@corp.example",
                    "start": "2026-12-10T16:12:08Z",
                    "end": "2026-12-10T20:00:00Z",
                },
            ),
            fields_used=example["fields_used"],
        )
        assert check["result_from"] == "identity"
        assert not check.get("field_note") and not check.get("time_note")
