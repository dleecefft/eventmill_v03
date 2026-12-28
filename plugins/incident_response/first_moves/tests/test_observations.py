"""Observation profiles: captured faithfully, shown on the card, deciding nothing."""

from __future__ import annotations

import copy
import json
import shutil

import pytest

from plugins.incident_response.first_moves import tool as tool_mod
from plugins.incident_response.first_moves.tests.test_contract import (
    FakeLLM,
    ctx,
    good_card,
)

cardlib, obslib = tool_mod.cardlib, tool_mod.obslib
ALERT = "Source: Microsoft Defender for Endpoint\nDevice: portal-web-01\nphp-fpm ran sh"


def with_profiles(*entries, **top):
    pack = cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR)
    pack[obslib.KEY] = {"schema_version": 1, "profiles": list(entries), **top}
    return pack


def delay(value, **more):
    return {"profile_id": "p", "timing": {"delivery": {"planning_seconds": value, **more}}}


@pytest.fixture
def legacy(tmp_path):
    folder = tmp_path / "legacy"
    shutil.copytree(tool_mod.DEFAULT_PACK_DIR, folder)
    (folder / obslib.FILE_NAME).unlink()
    return folder


def card_for(pack_dir):
    check = dict(good_card()["fastest_check"], tool_id="crowdstrike_falcon")
    llm = FakeLLM(json.dumps(good_card(fastest_check=check)))
    out = tool_mod.FirstMoves().execute(
        {"alert_text": ALERT, "pack_dir": str(pack_dir)}, ctx(llm)
    )
    assert out.ok
    return out.result["card"]


def test_an_older_pack_works_and_only_gets_advice(legacy):
    pack = cardlib.load_pack(legacy)
    assert obslib.profiles(pack) == []
    invalid, advisory = obslib.check(pack)
    assert invalid == [] and len(advisory) == 1


def test_profiles_change_neither_the_prompt_nor_a_decision(legacy):
    new, old = cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR), cardlib.load_pack(legacy)
    assert obslib.KEY in new
    assert cardlib.compact_pack_text(new) == cardlib.compact_pack_text(old)
    with_delay, without = card_for(tool_mod.DEFAULT_PACK_DIR), card_for(legacy)
    assert with_delay["fastest_check"].pop("observation")["profile_id"]
    assert without["fastest_check"].pop("observation")["state"] == "unknown"
    assert with_delay == without


@pytest.mark.parametrize("content", ["{not json", "[]", '{"schema_version": 2}'])
def test_a_broken_file_is_reported_and_never_blocks_a_card(legacy, content):
    expected = card_for(legacy)
    (legacy / obslib.FILE_NAME).write_text(content, encoding="utf-8")
    assert card_for(legacy) == expected
    gaps = tool_mod.FirstMoves().execute(
        {"action": "check_pack", "pack_dir": str(legacy)}, ctx()
    )
    assert any("observation profiles, invalid" in g for g in gaps.result["gaps"])


def test_template_load_and_read_keep_the_meaning(legacy, tmp_path):
    out = tmp_path / "mine"
    tool_mod.FirstMoves().execute(
        {"action": "pack_template", "pack_dir": str(legacy), "output_dir": str(out)},
        ctx(),
    )
    result = tool_mod.FirstMoves().execute(
        {"action": "check_pack", "pack_dir": str(out)}, ctx()
    )
    found = result.result["observation_profiles"]
    assert all(p["example"] for p in found)
    first, second = found[0], found[-1]
    assert (out / "observation_constraints.README.md").is_file()
    assert first["scope"].startswith("Demo perimeter")
    assert first["owner"]["name"] == "Network on call"
    total = first["timing"]["event_to_queryable"]
    assert (total["planning_seconds"], total["basis"]) == (960, "estimated")
    assert "not a maximum" in total["qualifier"]
    assert second["timing"]["event_to_queryable"]["planning_seconds"] is None


def test_zero_and_unknown_stay_different():
    pack = with_profiles(delay(0, basis="measured"))
    timing = obslib.profiles(pack)[0]["timing"]
    assert timing["delivery"]["planning_seconds"] == 0
    assert timing["delivery"]["basis"] == "measured"
    assert timing["collection"]["planning_seconds"] is None
    assert timing["collection"]["basis"] == "unknown"
    assert obslib.check(pack)[0] == []


@pytest.mark.parametrize(
    "value", [-1, "300", True, float("nan"), float("inf"), [5], {"a": 1}]
)
def test_a_wrong_delay_is_reported_and_reads_as_unknown(value):
    pack = with_profiles(delay(value, basis="measured"))
    invalid, _ = obslib.check(pack)
    assert any("planning_seconds" in i for i in invalid)
    assert obslib.profiles(pack)[0]["timing"]["delivery"]["planning_seconds"] is None


@pytest.mark.parametrize(
    "entry",
    [
        "text",
        {},
        {"profile_id": "p", "logging_status": "on"},
        {"profile_id": "p", "timing": []},
        {"profile_id": "p", "timing": {"delivrey": {}}},
        {"profile_id": "p", "timing": {"delivery": 300}},
        {"profile_id": "p", "query_destination": "siem"},
        {"profile_id": "p", "system_ids": "edge_firewall"},
        {"profile_id": "p", "reviewed_at": "last week"},
        {"profile_id": "p", "scope": 5},
        delay(5, basis="guess"),
    ],
)
def test_wrong_types_are_reported_without_failing(entry):
    invalid, _ = obslib.check(with_profiles(entry))
    assert len(invalid) == 1


def test_a_partial_profile_is_usable_and_its_gaps_are_advice():
    entry = {"profile_id": "p", "query_destination": {"tool_id": "defender_xdr"}}
    pack = with_profiles(entry)
    before = copy.deepcopy(pack)
    invalid, advisory = obslib.check(pack)
    assert invalid == []
    assert any("how long after an event" in g for g in advisory)
    assert any("owner_contact" in g for g in advisory)
    assert obslib.profiles(pack)[0]["profile_id"] == "p"
    assert pack == before


def gap_pack(delays, needs, **profile):
    options = [
        {"option_id": f"o{n}", "event_to_queryable_seconds": d}
        for n, d in enumerate(delays)
    ]
    rows = [
        {"need_id": f"n{n}", "profile_id": "p", "seconds_available": s, "basis": b}
        for n, (s, b) in enumerate(needs)
    ]
    entry = {"profile_id": "p", "options": options, **profile}
    return with_profiles(entry, response_needs=rows, check_and_act_seconds=60)


def test_a_response_is_in_time_only_with_time_to_spare():
    needs = [(361, "reported"), (360, "reported"), (1000, "assumed")]
    gap = obslib.response_gap(gap_pack([900, 300, None], needs))
    options = gap["paths"][0]["options"]
    assert [o["in_time"] for o in options] == [["n2"], ["n0", "n2"], None]
    assert [r["unlocked"] for r in gap["overall"]] == [0, 1]
    assert gap["overall"][1]["stalled_today"] == 2
    assert gap["overall_without_assumed_timing"][1]["total"] == 2


def test_the_sample_numbers_match_the_readme():
    pack = cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR)
    assert obslib.check(pack)[0] == []
    gap = obslib.response_gap(pack)
    assert gap["example"]
    assert [r["in_time"] for r in gap["overall"]] == [4, 11, 17]
    readme = (tool_mod.DEFAULT_PACK_DIR / cardlib.OBSERVATION_README).read_text(
        encoding="utf-8"
    )
    for name, rows in (
        ("All 20", gap["overall"]),
        ("Reported timing only", gap["overall_without_assumed_timing"]),
    ):
        cells = [f"{r['in_time']} of {r['total']}" for r in rows]
        assert f"| {name} | {' | '.join(cells)} |" in readme
    for p in gap["paths"]:
        cells = [str(len(o["in_time"])) for o in p["options"]]
        row = f"| `{p['profile_id']}` | {len(p['needs'])} | {' | '.join(cells)} |"
        assert row in readme


def test_real_profiles_replace_the_samples_in_the_numbers():
    pack = cardlib.load_pack(tool_mod.DEFAULT_PACK_DIR)
    raw = pack[obslib.KEY]
    raw["profiles"].append(
        {
            "profile_id": "ours",
            "options": [{"option_id": "now", "event_to_queryable_seconds": 10}],
        }
    )
    raw["response_needs"].append(
        {
            "need_id": "x",
            "profile_id": "ours",
            "seconds_available": 100,
            "basis": "measured",
        }
    )
    gap = obslib.response_gap(pack)
    assert not gap["example"]
    assert gap["overall"][0]["total"] == 1


@pytest.mark.parametrize(
    "top",
    [
        {"response_needs": "x"},
        {"response_needs": ["x"]},
        {"response_needs": [{"need_id": "n", "profile_id": "nope"}]},
        {"response_needs": [{"need_id": "n", "profile_id": "p", "basis": "reported"}]},
        {"check_and_act_seconds": -1},
    ],
)
def test_wrong_needs_are_reported(top):
    pack = with_profiles({"profile_id": "p"}, **top)
    assert len(obslib.check(pack)[0]) == 1
    assert obslib.response_gap(pack) is None
