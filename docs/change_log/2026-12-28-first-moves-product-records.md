# First Moves 0.4.0: product records and tools per system

- **14 product records** in `first_moves/products/`: tables, fields and example queries for
  Defender XDR, Sentinel, CrowdStrike Falcon, Splunk, AWS CloudTrail, Oracle, PostgreSQL,
  nginx and syslog. Each has its source, review date and the basis for its names.
- **Two labels corrected the same day.** The nginx record had a review date, but nobody had
  read the nginx page, and its field names are our own. It now has no date and says so.
  The CrowdStrike record now says that some names come from third-party samples (Sekoia).
- **`query_tools` on every system** in `systems.json`. Checks from the pack's rules are
  rewritten for the product that covers the system. `tools.json` now names products;
  packs with their own tables still work.
- **Card:** a `Fields:` line (documented, tested here, stale), a warning when the model picks
  a tool that does not cover the system, and search times filled in by code.
- **`check_pack`** reports stale records, products never tested here, and unknown tools.
- **`scripts/refresh_product_schemas.py`** compares records with the vendors' pages.
- **Events:** `web_app_to_database` 01, 02, 05 and 06 are now CrowdStrike Falcon detections,
  with the same times and story. In 06 the two file changes are shown as the commands that
  made them, because no public page confirms a Falcon event for them.
  `cloud_app_to_tenant` 05 used two columns `OfficeActivity` does not have; fixed.
- The sample delay profile for the web servers' endpoint sensor now points at CrowdStrike.

Example queries were checked against published names, not run on live products. No model
was called. Decision: ADR 0005. Lessons from the session: ADR 0006 and
`2026-12-28-first-moves-lessons.md`.
