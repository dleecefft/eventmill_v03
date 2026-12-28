# ADR 0005: Keep each product's tables and queries as reviewed data

- **Status:** Accepted, built in First Moves 0.4.0
- **Date:** 2026-12-28
- **Applies to:** `plugins/incident_response/first_moves`, `scripts/refresh_product_schemas.py`
- **Related:** ADR 0002, ADR 0003, ADR 0006, change log `2026-12-28-first-moves-product-records.md`

## Context

Cards often said "fields not in prep, verify". Most of those names are published by the
vendor, so the analyst was asked to check something we could have looked up. The pack held
three tools, so a Falcon or Splunk site had to write its own.

## Decision

1. **A product is a data file**: tables, fields, example queries, source links, review date.
   The pack says which products a site has; each system says which of them cover it.
2. **Published facts only.** A name we could not find on a public page is marked
   `unconfirmed`, and the card says so. Weak or third-party sources are named in `basis`.
   A record nobody has compared with its source has no review date, and says "not
   reviewed yet".
3. **Documented is not tested.** `tested_here` belongs to the site's pack, is empty at
   first, and shows on the card.
4. **Old means stale, not invalid.** After 90 days a record is flagged and still used.
5. **A script reports, a person approves.** It never edits a record unasked, and refuses to
   approve one with a missing field or an unreadable page.
6. **Send only what the alert needs.** Products covering the systems named go to the model
   in full, the others by name.

## Why not the telemetry library

`framework/reference_data/telemetry_library.json` describes what a source can observe and
leaves search syntax out on purpose. These records exist for the syntax. The review date
and source link follow its approach.

## Consequences

- Prompts are roughly 11 to 28 percent longer than in 0.3.6. Sending every record would
  have added about 60 percent.
- Example queries have not been run against live products by us.
- The script cannot vouch for every record. nginx, the Linux login log and two Splunk tables
  need a person. The CrowdStrike check covers public examples, not its full reference.
- Except for Microsoft's tables, the script notices a name that disappears, not a new one.
- A new product is a new file, with no code.
- Product records change no verdict, evidence rule or action.
