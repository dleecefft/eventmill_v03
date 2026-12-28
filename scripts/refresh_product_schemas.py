"""Compare First Moves product records with the vendors' published pages.

Reads plugins/incident_response/first_moves/products/*.json, fetches each source
page and reports what changed. It changes nothing unless you approve a product.

Usage:
    python scripts/refresh_product_schemas.py                      # report all
    python scripts/refresh_product_schemas.py defender_xdr         # report one
    python scripts/refresh_product_schemas.py defender_xdr --approve

Read the report first. --approve records today as the review date and adds newly
published columns to more_fields. It refuses a product with a field that has gone
or a page that could not be read: fix the record by hand, then approve.

Exit code: 0 nothing to do, 1 something needs a person. Safe to run on a schedule.
Only public pages are requested; nothing about your organisation is sent.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PRODUCTS = ROOT / "plugins/incident_response/first_moves/products"
STALE_DAYS = 90
TIMEOUT = 30
MAX_BYTES = 10_000_000
AGENT = "Mozilla/5.0 (compatible; schema-review/1.0)"
_ROW = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S)
_CELL = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
_TAG = re.compile(r"<[^>]+>")
_NAME = re.compile(r"[A-Za-z]\w*")
_STRING_LIST = re.compile(r'\[\n\s+("[^\n]*"(?:,\n\s+"[^\n]*")*)\n\s+\]')


def fetch(url: str) -> str | None:
    if not url.startswith("https://"):
        return None
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as reply:
            return reply.read(MAX_BYTES).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def published_columns(page: str) -> list[str]:
    """First cell of each table row that looks like a column name."""
    names = []
    for row in _ROW.findall(page):
        cells = [html.unescape(_TAG.sub("", c)).strip() for c in _CELL.findall(row)]
        if len(cells) >= 2 and _NAME.fullmatch(cells[0]):
            names.append(cells[0])
    return [n for n in dict.fromkeys(names) if n not in ("Categories", "Solutions")]


def mentions(text: str, name: str) -> bool:
    return bool(re.search(rf"(?<![\w@]){re.escape(name)}(?!\w)", text))


def compare(table: dict[str, Any], pages: dict[str, str | None]) -> dict[str, Any]:
    """{"gone", "new", "unread", "by_hand"} for one table."""
    out: dict[str, Any] = {"gone": [], "new": [], "unread": [], "by_hand": False}
    urls = table.get("sources") or []
    if table.get("check") == "by_hand" or not urls:
        out["by_hand"] = True
        return out
    out["unread"] = [u for u in urls if not pages.get(u)]
    read = [pages[u] for u in urls if pages.get(u)]
    skip = {*table.get("built_in", []), *table.get("unconfirmed", [])}
    held = [*table.get("fields", []), *table.get("more_fields", [])]
    if not read:
        return out
    if table.get("check") == "columns":
        found = published_columns("\n".join(read))
        if len(found) < 5:
            out["unread"] = urls
            return out
        out["gone"] = [f for f in held if f not in found and f not in skip]
        out["new"] = [f for f in found if f not in held]
    elif not out["unread"]:
        text = html.unescape(_TAG.sub(" ", "\n".join(read)))
        out["gone"] = [f for f in held if f not in skip and not mentions(text, f)]
    return out


def dump(record: dict[str, Any]) -> str:
    text = json.dumps(record, indent=2, ensure_ascii=False)
    joined = _STRING_LIST.sub(
        lambda m: "[" + re.sub(r",\n\s+", ", ", m.group(1)) + "]", text
    )
    return (joined if json.loads(joined) == record else text) + "\n"


def approve(record: dict[str, Any], results: list[dict[str, Any]], today: date) -> None:
    for table, result in zip(record["tables"], results, strict=True):
        if result["new"]:
            table["more_fields"] = [*table.get("more_fields", []), *result["new"]]
    record["reviewed"] = today.isoformat()


def review(
    path: Path, pages: dict[str, str | None], do_approve: bool, today: date
) -> bool:
    """Print one product's report. True when a person has something to do."""
    record = json.loads(path.read_text(encoding="utf-8"))
    results = [compare(t, pages) for t in record["tables"]]
    try:
        age = (today - date.fromisoformat(str(record.get("reviewed")))).days
    except ValueError:
        age = None
    stale = age is None or age > STALE_DAYS
    seen = "never reviewed" if age is None else f"reviewed {age} days ago"
    print(f"\n{path.stem}: {seen}{', STALE' if stale else ''}")
    blocked = False
    changed = False
    for table, result in zip(record["tables"], results, strict=True):
        if result["by_hand"]:
            print(f"  {table['name']}: check by hand {' '.join(table['sources'])}")
        if result["unread"]:
            blocked = True
            print(f"  {table['name']}: could not read {', '.join(result['unread'])}")
        if result["gone"]:
            blocked = True
            print(f"  {table['name']}: NO LONGER PUBLISHED {', '.join(result['gone'])}")
        if result["new"]:
            changed = True
            print(f"  {table['name']}: new {', '.join(result['new'])}")
        if table.get("unconfirmed"):
            print(
                f"  {table['name']}: never confirmed by a public page "
                f"{', '.join(table['unconfirmed'])}"
            )
    if not blocked and not changed:
        print("  no change")
    if do_approve and blocked:
        print("  NOT approved: fix the record by hand first")
        return True
    if do_approve:
        approve(record, results, today)
        path.write_text(dump(record), encoding="utf-8", newline="\n")
        print(f"  approved, reviewed set to {today}")
        return False
    return blocked or changed or stale


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("products", nargs="*", help="product ids; all when left out")
    parser.add_argument("--approve", action="store_true")
    parser.add_argument("--dir", type=Path, default=PRODUCTS, help="products folder")
    args = parser.parse_args(argv)
    if args.approve and not args.products:
        parser.error("name the products you have reviewed, then --approve")
    paths = [args.dir / f"{p}.json" for p in args.products] or sorted(
        args.dir.glob("*.json")
    )
    missing = [p.stem for p in paths if not p.is_file()]
    if missing:
        parser.error(f"no product record: {', '.join(missing)}")
    urls = {
        u
        for p in paths
        for t in json.loads(p.read_text(encoding="utf-8"))["tables"]
        if t.get("check") != "by_hand"
        for u in t.get("sources", [])
    }
    with ThreadPoolExecutor(max_workers=6) as pool:
        pages = dict(zip(urls, pool.map(fetch, urls), strict=True))
    today = datetime.now(UTC).date()
    needs = [review(p, pages, args.approve, today) for p in paths]
    return 1 if any(needs) else 0


if __name__ == "__main__":
    sys.exit(main())
