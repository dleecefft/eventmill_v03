"""Move a sequence of example alerts to the present, keeping its rhythm.

Every timestamp in the records moves by the same amount, so the gaps between
events stay as written. The first event lands five minutes before you run this.
The originals are never changed: fresh copies go to workspace/artifacts/.

Usage:
    python scripts/refresh_alert_times.py --list
    python scripts/refresh_alert_times.py web_app_to_database
    python scripts/refresh_alert_times.py web_app_to_database --show
    python scripts/refresh_alert_times.py notebook_to_database --minutes-ago 75
    python scripts/refresh_alert_times.py traveller_new_phone --answers
    python scripts/refresh_alert_times.py my_first.json my_second.txt

A long sequence runs past the present. Those records are written too, and the
schedule says when each one becomes available, so you can paste it as a live alert.

A record is never released before the evidence in it has happened. To say it
arrives later than that, because logs are collected or delivered late, set
available_offset_seconds in sequence.meta.json beside the records.

An answers/ folder beside the records holds what people and company records might
say. Those move by the same amount and are copied too, but have no place in the
schedule: paste one when the card asks for it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEQUENCES = ROOT / "plugins/incident_response/first_moves/examples/sequences"
OUTPUT = ROOT / "workspace/artifacts/fresh_alerts"
SIDECAR = "sequence.meta.json"
ANSWERS = "answers"
BASES = ("reported", "measured", "assumed", "unknown")
SUFFIXES = {".json", ".txt", ".log", ".csv"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
MON = "|".join(MONTHS)
OFFSET = r"[+-](?:0\d|1[0-4]):?(?:00|30|45)(?![:\d])"

STAMP = re.compile(
    # 2026-12-18T01:42:07.123Z, 2026-12-18 01:42 UTC
    r"(?P<iso_d>\d{4}-\d\d-\d\d)(?P<iso_sep>[T ])(?P<iso_t>\d\d:\d\d(?::\d\d)?)"
    r"(?P<iso_rest>(?:[.,]\d+)?)(?P<iso_z>Z|(?<=\d:\d\d:\d\d)" + OFFSET + r"|"
    r"(?<=[.,]\d{3})" + OFFSET + r"|(?<=[.,]\d{6})" + OFFSET + r")?"
    # date=2026-12-18 time=01:42:07 (firewall key=value logs)
    r'|(?P<kv_a>\bdate="?)(?P<kv_d>\d{4}-\d\d-\d\d)(?P<kv_b>"?[ ,]+time="?)'
    r"(?P<kv_t>\d\d:\d\d:\d\d)"
    # 18/Dec/2026:01:42:07 +0000 (web access logs)
    r"|(?P<web_d>\d\d/(?:" + MON + r")/\d{4}):(?P<web_t>\d\d:\d\d:\d\d)"
    r"(?P<web_z> [+-]\d{4})?"
    # Dec 18 01:42:07 (syslog, no year)
    r"|\b(?P<sys_m>" + MON + r") (?P<sys_d>[ \d]?\d) (?P<sys_t>\d\d:\d\d:\d\d)"
    # 2026-12-18 on its own
    r"|(?<![\w-])(?P<day>\d{4}-\d\d-\d\d)(?![\w-])"
    # 1766022127 or 1766022127000 (epoch seconds or milliseconds)
    r"|(?<![\w.:-])(?P<ep>1[6-9]\d{8})(?P<ep_ms>\d{3})?(?![\w-])"
    # 01:42:07 or 01:42 on its own, dated by the stamp nearest before it
    r"|(?<![\w:.])(?P<clk>(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?)(?=Z\b|(?![\w:]*\w))"
)
LEFT_BEHIND = re.compile(r"(?<![\w/])\d{1,2}/\d{1,2}/\d{4}(?![\w/])")


def _wall(day: str, clock: str) -> datetime | None:
    try:
        return datetime.fromisoformat(f"{day}T{clock}")
    except ValueError:
        return None


def _offset(zone: str | None) -> timedelta:
    zone = (zone or "").strip().replace(":", "")
    if len(zone) != 5:
        return timedelta(0)
    size = timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5]))
    return -size if zone[0] == "-" else size


def read_stamp(m: re.Match[str], year: int) -> tuple[datetime, datetime] | None:
    """A full stamp as (time as written, the same instant in UTC), or None."""
    g = m.groupdict()
    if g["iso_d"]:
        wall, zone = _wall(g["iso_d"], g["iso_t"]), g["iso_z"]
    elif g["kv_d"]:
        wall, zone = _wall(g["kv_d"], g["kv_t"]), None
    elif g["web_d"]:
        d, mon, y = g["web_d"].split("/")
        month = MONTHS.index(mon) + 1
        wall, zone = _wall(f"{y}-{month:02}-{d}", g["web_t"]), g["web_z"]
    elif g["sys_m"]:
        month, d = MONTHS.index(g["sys_m"]) + 1, int(g["sys_d"])
        wall, zone = _wall(f"{year}-{month:02}-{d:02}", g["sys_t"]), None
    else:
        return None
    return (wall, wall - _offset(zone)) if wall else None


def stamps(text: str, year: int) -> list[tuple[int, datetime, datetime]]:
    """Every full stamp in the text: (position, as written, UTC)."""
    found = []
    for m in STAMP.finditer(text):
        value = read_stamp(m, year)
        if value:
            found.append((m.start(), *value))
    return found


def guess_year(texts: list[str], default: int) -> int:
    """The year for syslog lines, which carry none."""
    for text in texts:
        m = re.search(r"\b(20\d\d)-\d\d-\d\d(?!\d)|/(20\d\d):\d\d:", text)
        if m:
            return int(m.group(1) or m.group(2))
    return default


def first_event(text: str, year: int) -> datetime | None:
    """The earliest stamp in the record, ignoring context more than a day older."""
    times = [utc for _, _, utc in stamps(text, year)]
    if not times:
        return None
    return min(t for t in times if t >= max(times) - timedelta(hours=24))


def clock_time(ref: datetime, clock: str) -> datetime:
    """A clock time with no date, on the day that puts it nearest to ref."""
    days = (str(ref.date() + timedelta(days=n)) for n in (-1, 0, 1))
    options = [wall for day in days if (wall := _wall(day, clock))]
    return min(options, key=lambda t: abs(t - ref))


def evidence_end(text: str, year: int) -> datetime | None:
    """The latest time in the record (UTC), window ends like "to 19:32:23" too."""
    full = stamps(text, year)
    if not full:
        return None
    times = [utc for _, _, utc in full]
    for m in STAMP.finditer(text):
        if m.group("clk"):
            before = [f for f in full if f[0] < m.start()]
            _, wall, utc = before[-1] if before else full[0]
            times.append(clock_time(wall, m.group("clk")) - (wall - utc))
    return max(times)


def shift(text: str, delta: timedelta, anchor: datetime, year: int) -> str:
    """The text with every timestamp moved by delta, each in its own format."""
    full = stamps(text, year)
    days = (anchor + delta).date() - anchor.date()

    def clock_ref(at: int) -> datetime:
        before = [wall for pos, wall, _ in full if pos < at]
        return before[-1] if before else (full[0][1] if full else anchor)

    def move(m: re.Match[str]) -> str:
        g = m.groupdict()
        value = read_stamp(m, year)
        if value:
            new = value[0] + delta
            if g["iso_d"]:
                clock = new.strftime("%H:%M:%S" if len(g["iso_t"]) > 5 else "%H:%M")
                return (
                    f"{new:%Y-%m-%d}{g['iso_sep']}{clock}{g['iso_rest']}"
                    f"{g['iso_z'] or ''}"
                )
            if g["kv_d"]:
                return f"{g['kv_a']}{new:%Y-%m-%d}{g['kv_b']}{new:%H:%M:%S}"
            if g["web_d"]:
                return (
                    f"{new.day:02}/{MONTHS[new.month - 1]}/{new.year}:"
                    f"{new:%H:%M:%S}{g['web_z'] or ''}"
                )
            day = f"{new.day:>{len(g['sys_d'])}}"
            if g["sys_d"].startswith("0"):
                day = f"{new.day:02}"
            return f"{MONTHS[new.month - 1]} {day} {new:%H:%M:%S}"
        if g["day"]:
            try:
                return str(datetime.fromisoformat(g["day"]).date() + days)
            except ValueError:
                return m.group()
        if g["ep"]:
            when = datetime.fromtimestamp(int(g["ep"]), UTC)
            if abs(when.replace(tzinfo=None) - anchor) > timedelta(days=3):
                return m.group()
            return f"{int(g['ep']) + int(delta.total_seconds())}{g['ep_ms'] or ''}"
        if g["clk"]:
            new = clock_time(clock_ref(m.start()), g["clk"]) + delta
            return new.strftime("%H:%M:%S" if len(g["clk"]) > 5 else "%H:%M")
        return m.group()

    return STAMP.sub(move, text)


def is_sidecar(path: Path) -> bool:
    return path.name.lower().endswith(".meta.json")


def records(names: list[str]) -> list[Path]:
    """The files of one sequence, in order, without its metadata."""
    found: list[Path] = []
    for name in names:
        path = Path(name)
        if not path.exists() and (SEQUENCES / name).is_dir():
            path = SEQUENCES / name
        if path.is_dir():
            found += sorted(p for p in path.iterdir() if p.suffix.lower() in SUFFIXES)
        elif path.is_file():
            found.append(path)
        else:
            raise SystemExit(f"Not found: {name}. Try --list.")
    found = [p for p in found if not is_sidecar(p)]
    if not found:
        raise SystemExit("No .json, .txt, .log or .csv records there.")
    if len({p.name for p in found}) != len(found):
        raise SystemExit("Two records have the same file name; rename one.")
    return found


@dataclass
class Entry:
    """What the sidecar says about one record; offsets are seconds."""

    window_end: float | None = None
    available: float | None = None
    basis: str = "unknown"
    notes: str = ""


@dataclass
class Sidecar:
    entries: dict[str, Entry]
    start: str | None = None


def read_sidecar(path: Path, names: list[str]) -> Sidecar:
    """The availability metadata of a sequence, checked."""

    def fail(why: str) -> SystemExit:
        return SystemExit(f"{path}: {why}")

    def seconds(entry: dict, key: str) -> float | None:
        value = entry.get(key)
        if value is None:
            return None
        number = isinstance(value, int | float) and not isinstance(value, bool)
        if not number or not abs(value) < 366 * 86400:  # NaN fails this too
            raise fail(f"{entry['file']}: {key} must be a number of seconds")
        return value

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise fail(f"cannot be read: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise fail("schema_version must be 1")
    listed = data.get("records", [])
    if not isinstance(listed, list) or not all(isinstance(e, dict) for e in listed):
        raise fail("records must be a list of objects")
    start = data.get("sequence_start")
    if start is not None and not (isinstance(start, str) and stamps(start, 2000)):
        raise fail("sequence_start needs a date and time: 2026-12-18T01:42:07Z")
    entries: dict[str, Entry] = {}
    for item in listed:
        name = item.get("file")
        if name not in names:
            raise fail(f"{name} is not a record in this sequence")
        if name in entries:
            raise fail(f"{name} is listed twice")
        basis = item.get("availability_basis", "unknown")
        if basis not in BASES:
            raise fail(f"{name}: availability_basis must be one of {', '.join(BASES)}")
        entry = Entry(
            seconds(item, "evidence_window_end_offset_seconds"),
            seconds(item, "available_offset_seconds"),
            basis,
            str(item.get("notes") or ""),
        )
        if None not in (entry.available, entry.window_end):
            if entry.available < entry.window_end:
                raise fail(f"{name}: available before the end of its evidence window")
        entries[name] = entry
    return Sidecar(entries, start)


@dataclass
class Refreshed:
    texts: list[str]
    ends: list[datetime | None]  # last evidence in each record, moved, UTC
    anchor: datetime  # the original first event, UTC
    delta: timedelta


@dataclass
class Release:
    """When one record can be pasted, and why we think so."""

    name: str
    text: str
    at: datetime | None
    why: str
    notes: str = ""
    warning: str = ""


def schedule(
    names: list[str], done: Refreshed, sidecar: Sidecar | None = None
) -> list[Release]:
    """Every record in the order it becomes available; unknown ones last."""
    base = done.anchor
    if sidecar and sidecar.start:
        base = stamps(sidecar.start, base.year)[0][2]
    out = []
    for name, text, seen in zip(names, done.texts, done.ends, strict=True):
        entry = sidecar.entries.get(name, Entry()) if sidecar else Entry()
        end, notes, warning = seen, "", ""
        if entry.window_end is not None:
            end = base + done.delta + timedelta(seconds=entry.window_end)
            if seen and seen.replace(microsecond=0) > end:
                warning = "has times later than its stated evidence window"
        if entry.available is not None:
            at = base + done.delta + timedelta(seconds=entry.available)
            if end and at < end.replace(microsecond=0):
                raise SystemExit(
                    f"{SIDECAR}: {name} would be available before its last evidence. "
                    "If a later time in it is not evidence, state "
                    "evidence_window_end_offset_seconds."
                )
            late = round((at - end).total_seconds()) if end else 0
            why = f"{entry.basis}, "
            why += f"{late} s after its evidence ends" if late else "no delay added"
            notes = entry.notes if late else ""
        elif end:
            at, why = end, "inferred from its last evidence, delivery time not known"
        else:
            at, why = None, "availability unknown: no date and time in the record"
        out.append(Release(name, text, at, why, notes, warning))
    return sorted(out, key=lambda r: (r.at is None, r.at or done.anchor))


def refresh(
    texts: list[str], now: datetime, minutes_ago: float = 5, start: str | None = None
) -> Refreshed:
    """Every text moved by one offset, so the first event is minutes_ago old."""
    year = guess_year(texts, now.year)
    if start:
        given = stamps(start, year)
        if not given:
            raise SystemExit("--start needs a date and time: 2026-12-18T01:42:07Z")
        anchor = given[0][2]
    else:
        found = first_event(texts[0], year)
        if found is None:
            raise SystemExit("No date and time in the first record; give --start.")
        anchor = found
    target = now.replace(microsecond=0) - timedelta(minutes=minutes_ago)
    delta = target - anchor
    delta = timedelta(seconds=int(delta.total_seconds()))
    moved = [shift(t, delta, anchor, year) for t in texts]
    ends = [evidence_end(t, year) for t in texts]
    return Refreshed(moved, [e + delta if e else None for e in ends], anchor, delta)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Copy a sequence of example alerts with its times moved to now."
    )
    parser.add_argument("records", nargs="*", help="a sequence name, folder or files")
    parser.add_argument("--list", action="store_true", help="list the sequences")
    parser.add_argument(
        "--minutes-ago",
        type=float,
        default=5,
        help="how long ago the first event happened (default 5)",
    )
    parser.add_argument("--start", help="which original time counts as the first event")
    parser.add_argument(
        "--meta",
        type=Path,
        help=f"availability metadata, if not {SIDECAR} in the sequence folder",
    )
    parser.add_argument("--out", type=Path, help="folder for the copies")
    parser.add_argument(
        "--show", action="store_true", help="also print the records, to paste"
    )
    parser.add_argument(
        "--answers", action="store_true", help="also print the example answers, to paste"
    )
    args = parser.parse_args(argv)
    if args.list or not args.records:
        for folder in sorted(p for p in SEQUENCES.iterdir() if p.is_dir()):
            print(f"{folder.name}: {len(records([str(folder)]))} records")
        return 0

    paths = records(args.records)
    names = [p.name for p in paths]
    texts = [p.read_bytes().decode("utf-8") for p in paths]
    meta = args.meta
    if meta is None and len(args.records) == 1 and len({p.parent for p in paths}) == 1:
        beside = paths[0].parent / SIDECAR
        # A single file is not the whole sequence, so its offsets would not apply.
        if beside.is_file() and not Path(args.records[0]).is_file():
            meta = beside
    sidecar = read_sidecar(meta, names) if meta else None
    now = datetime.now(UTC).replace(tzinfo=None)
    start = args.start or (sidecar.start if sidecar else None)
    done = refresh(texts, now, args.minutes_ago, start)
    releases = schedule(names, done, sidecar)

    replies: list[Path] = []
    if len(args.records) == 1 and len({p.parent for p in paths}) == 1:
        beside = paths[0].parent / ANSWERS
        if beside.is_dir() and not Path(args.records[0]).is_file():
            replies = sorted(p for p in beside.iterdir() if p.suffix.lower() in SUFFIXES)
    year = guess_year(texts, now.year)
    moved = {
        p.name: shift(p.read_bytes().decode("utf-8"), done.delta, done.anchor, year)
        for p in replies
    }

    label = Path(args.records[0]).stem
    out = args.out or OUTPUT / f"{label}_{now:%Y%m%d_%H%M%S}"
    if any((out / p.name).exists() for p in paths):
        raise SystemExit(f"{out} already has these files; choose another --out.")
    out.mkdir(parents=True, exist_ok=True)
    for path, text in zip(paths, done.texts, strict=True):
        (out / path.name).write_bytes(text.encode("utf-8"))
    if moved:
        (out / ANSWERS).mkdir(exist_ok=True)
        for name, text in moved.items():
            (out / ANSWERS / name).write_bytes(text.encode("utf-8"))

    print(f"First event: {done.anchor} moved to {args.minutes_ago:g} minutes ago (UTC).")
    print(f"Copies in {out}\n")
    print("Paste each record when it becomes available:")
    for item in releases:
        when = item.at
        if when is None:
            state = "set it in the metadata"
        else:
            local = when.replace(tzinfo=UTC).astimezone()
            wait = (when - now).total_seconds()
            state = f"{when:%H:%M:%S} UTC, {local:%H:%M:%S} local, "
            state += "ready now" if wait <= 0 else f"in {int(wait // 60) + 1} min"
        print(f"  {item.name}: {state} [{item.why}]")
        if item.notes:
            print(f"    {item.notes}")
        if item.warning:
            print(f"    ! {item.warning}")
        if LEFT_BEHIND.search(item.text):
            print("    ! has dates like 12/18/2026, which are not moved")
    if moved:
        print(f"\nExample answers, for when a card asks ({out / ANSWERS}):")
        print("  " + ", ".join(Path(name).stem for name in moved))
    if args.show:
        for item in releases:
            print(f"\n===== {item.name}\n{item.text.rstrip()}")
    if args.answers:
        for name, text in moved.items():
            print(f"\n===== {ANSWERS}/{name}\n{text.rstrip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
