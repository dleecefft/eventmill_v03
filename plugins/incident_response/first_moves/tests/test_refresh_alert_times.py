"""The example time shifter: every stamp moves together, nothing else changes."""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location(
    "refresh_alert_times", ROOT / "scripts" / "refresh_alert_times.py"
)
tool = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = tool
SPEC.loader.exec_module(tool)

NOW = datetime(2027, 1, 1, 0, 3, 0)
SEQUENCES = sorted(p for p in tool.SEQUENCES.iterdir() if p.is_dir())


def move(text: str, **kw) -> str:
    return tool.refresh([text], NOW, **kw).texts[0]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("2026-12-18T01:42:07Z", "2026-12-31T23:58:00Z"),
        ("2026-12-18T01:42:07.203+0000", "2026-12-31T23:58:00.203+0000"),
        ("2026-12-18T03:42:07+02:00", "2027-01-01T01:58:00+02:00"),
        ("2026-12-18 13:40-13:55 UTC", "2026-12-31 23:58-00:13 UTC"),
        ("date=2026-12-18 time=01:42:07", "date=2026-12-31 time=23:58:00"),
        ("[18/Dec/2026:01:42:07 +0000]", "[31/Dec/2026:23:58:00 +0000]"),
        ("2026-12-18 23:59:50 to 00:00:20", "2026-12-31 23:58:00 to 23:58:30"),
        ("2026-12-18T00:00:00Z ts=1797552010.5", "2026-12-31T23:58:00Z ts=1798761490.5"),
    ],
)
def test_each_format_moves_in_its_own_style(before, after):
    assert move(before) == after


def test_syslog_lines_take_the_year_from_the_record():
    text = "seen 2026-12-18T01:42:07Z\nDec 18 01:42:09 bastion-01 sshd[41102]: ok"
    assert "Dec 31 23:58:02 bastion-01" in move(text)


def test_older_context_moves_too_but_is_not_the_first_event():
    text = "window 2026-12-16 22:10:00 UTC, change closed 2026-12-14 09:30, on 2026-12-14"
    out = move(text)
    assert "window 2026-12-31 23:58:00 UTC" in out
    assert "closed 2026-12-29 11:18" in out
    assert out.endswith("on 2026-12-29")


@pytest.mark.parametrize(
    "keep",
    [
        "arn:aws:iam::111122223333:user/x",
        "00:11:22:33:44:55",
        "CVE-2026-145705",
        "203.0.113.61:8443",
        "SHA256:DEMO",
        "14.0 -> 60.0",
        "2001:db8::10:20",
        "phone 1797552010123456",
    ],
)
def test_things_that_are_not_times_stay(keep):
    assert move(f"2026-12-18T01:42:07Z {keep}").endswith(keep)


@pytest.mark.parametrize("folder", SEQUENCES, ids=lambda p: p.name)
def test_sequences_keep_their_gaps_and_order(folder):
    texts = [p.read_text(encoding="utf-8") for p in tool.records([str(folder)])]
    moved = tool.refresh(texts, NOW).texts
    old = [[u for _, _, u in tool.stamps(t, 2026)] for t in texts]
    new = [[u for _, _, u in tool.stamps(t, 2026)] for t in moved]
    assert all(old)
    deltas = {b - a for o, n in zip(old, new) for a, b in zip(o, n)}
    assert len(deltas) == 1
    assert min(t for n in new for t in n) == NOW - timedelta(minutes=5)
    assert min(new[0]) == NOW - timedelta(minutes=5)
    firsts = [min(n) for n in new]
    assert firsts == sorted(firsts)


@pytest.mark.parametrize("folder", SEQUENCES, ids=lambda p: p.name)
def test_sequences_are_valid_and_use_documentation_addresses(folder):
    demo = [
        ipaddress.ip_network(n)
        for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")
    ]
    for path in tool.records([str(folder)]):
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            json.loads(text)
        for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text):
            assert any(ipaddress.ip_address(ip) in net for net in demo), ip


def test_the_originals_are_untouched_and_copies_never_overwritten(tmp_path):
    source = tmp_path / "a.txt"
    source.write_bytes(b"2026-12-18T01:42:07Z one\r\n")
    out = tmp_path / "out"
    assert tool.main([str(source), "--out", str(out)]) == 0
    assert source.read_bytes() == b"2026-12-18T01:42:07Z one\r\n"
    assert (out / "a.txt").read_bytes().endswith(b"Z one\r\n")
    with pytest.raises(SystemExit):
        tool.main([str(source), "--out", str(out)])
    with pytest.raises(SystemExit):
        tool.main([str(source), "--out", str(tmp_path)])


def folder_schedule(folder):
    paths = tool.records([str(folder)])
    names = [p.name for p in paths]
    done = tool.refresh([p.read_text(encoding="utf-8") for p in paths], NOW)
    return names, done, folder / tool.SIDECAR


def write_sequence(folder, texts, **meta):
    folder.mkdir(exist_ok=True)
    for name, text in texts.items():
        (folder / name).write_text(text, encoding="utf-8")
    if meta:
        body = {"schema_version": 1, **meta}
        (folder / tool.SIDECAR).write_text(json.dumps(body), encoding="utf-8")
    names, done, sidecar = folder_schedule(folder)
    read = tool.read_sidecar(sidecar, names) if sidecar.exists() else None
    return tool.schedule(names, done, read), done


def after_start(release, done):
    return (release.at - done.anchor - done.delta).total_seconds()


@pytest.mark.parametrize("with_sidecar", [True, False])
def test_the_ssh_summary_waits_for_the_end_of_its_window(with_sidecar):
    """It says "to 19:32:23", 91 seconds after its last fully dated line."""
    names, done, path = folder_schedule(tool.SEQUENCES / "notebook_to_database")
    sidecar = tool.read_sidecar(path, names) if with_sidecar else None
    found = {r.name: r for r in tool.schedule(names, done, sidecar)}
    assert after_start(found["04_bastion_parallel_sessions.txt"], done) == 4119


@pytest.mark.parametrize("folder", SEQUENCES, ids=lambda p: p.name)
def test_bundled_metadata_matches_the_records(folder):
    names, done, path = folder_schedule(folder)
    sidecar = tool.read_sidecar(path, names)
    assert list(sidecar.entries) == names
    stated = tool.schedule(names, done, sidecar)
    inferred = {r.name: r.at for r in tool.schedule(names, done)}
    assert not [r.name for r in stated if r.warning]
    assert all(abs(r.at - inferred[r.name]) < timedelta(seconds=1) for r in stated)


A, B = "2026-12-18T01:00:00Z start", "2026-12-18 01:01:00 to 01:05:00 UTC"


def test_a_delivery_delay_moves_with_the_sequence_and_changes_no_event(tmp_path):
    late = {
        "file": "b.txt",
        "evidence_window_end_offset_seconds": 300,
        "available_offset_seconds": 900,
        "availability_basis": "assumed",
        "notes": "ten minute export",
    }
    plain, _ = write_sequence(tmp_path / "x", {"a.txt": A, "b.txt": B})
    found, done = write_sequence(
        tmp_path / "x", {"a.txt": A, "b.txt": B}, records=[late]
    )
    assert [r.text for r in found] == [r.text for r in plain]
    assert after_start(found[1], done) == 900
    assert "assumed, 600 s after" in found[1].why
    assert "inferred" in found[0].why  # partial metadata is fine


def test_arrival_order_can_differ_from_file_order_and_overlap(tmp_path):
    texts = {"a.txt": A, "b.txt": B, "c.txt": "2026-12-18T01:02:00Z overlaps b"}
    found, _ = write_sequence(tmp_path / "x", texts)
    assert [r.name for r in found] == ["a.txt", "c.txt", "b.txt"]


def test_offsets_count_from_the_stated_sequence_start(tmp_path):
    entry = {"file": "a.txt", "available_offset_seconds": 3600}
    found, done = write_sequence(
        tmp_path / "x",
        {"a.txt": A},
        sequence_start="2026-12-18T00:30:00Z",
        records=[entry],
    )
    assert after_start(found[0], done) == 1800


def test_no_date_means_unknown_until_it_is_stated(tmp_path):
    texts = {"a.txt": A, "b.txt": "no time here"}
    found, _ = write_sequence(tmp_path / "x", texts)
    assert found[1].at is None and "unknown" in found[1].why
    entry = {"file": "b.txt", "available_offset_seconds": 60}
    found, done = write_sequence(tmp_path / "x", texts, records=[entry])
    assert after_start(found[1], done) == 60


@pytest.mark.parametrize(
    "entry",
    [
        {"file": "b.txt", "available_offset_seconds": 299},
        {
            "file": "b.txt",
            "evidence_window_end_offset_seconds": 400,
            "available_offset_seconds": 350,
        },
        {"file": "b.txt", "available_offset_seconds": "300"},
        {"file": "b.txt", "available_offset_seconds": True},
        {"file": "b.txt", "available_offset_seconds": float("nan")},
        {"file": "b.txt", "available_offset_seconds": float("inf")},
        {"file": "b.txt", "availability_basis": "guess"},
        {"file": "missing.txt"},
    ],
)
def test_impossible_metadata_is_refused(tmp_path, entry):
    with pytest.raises(SystemExit):
        write_sequence(tmp_path / "x", {"a.txt": A, "b.txt": B}, records=[entry])


def test_the_metadata_is_never_a_record(tmp_path, capsys):
    folder = tool.SEQUENCES / "notebook_to_database"
    everything = [str(p) for p in folder.iterdir() if p.is_file()]
    assert len(tool.records([str(folder)])) == len(tool.records([p for p in everything if not p.endswith(".md")])) == 5
    out = tmp_path / "out"
    assert tool.main([str(folder), "--show", "--out", str(out)]) == 0
    assert "schema_version" not in capsys.readouterr().out
    assert not list(out.glob("*.meta.json"))
    with pytest.raises(SystemExit):
        tool.records([str(folder / tool.SIDECAR)])
