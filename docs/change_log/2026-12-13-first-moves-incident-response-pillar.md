# 2026-12-13 — First Moves: `incident_response` pillar, `first_moves` tool, `alert` command

Prototype, branch `first-moves-prototype`. Design source: the incident assist
design (draft 4) in the eventmill_v03 workspace, `docs/specs/incident_assist_design.md`,
cut down to a paste-in front door.

## Why

AI attack harnesses move from foothold to data in minutes. Analysts need the
right first two or three moves before anyone knows whether the attacker is a
person or an agent. Two existing approaches sit either side: an LLM case
assistant (flexible, can invent steps that do not exist here) and an
orchestration decision tree (safe, slow to author). First Moves is a third: one
grounded LLM turn per pasted alert, checked in code against a pack the
organisation prepared beforehand.

## What changed

- **New pillar `incident_response`.** Registered in the five closed lists:
  `Pillar` (`framework/session/models.py`), `PILLAR_SLUGS`
  (`framework/cloud/resolver.py`, slug `incident-response`), the `pillar` and
  `also_useful_in` enums in `docs/specs/manifest_schema.json`,
  `framework/routing/config/pillars.json`, `framework/routing/config/keywords.json`.
  No bucket is provisioned yet; a missing pillar bucket lists as empty (the
  resolver swallows list errors), so Cloud Run starts cleanly.
- **New tool `plugins/incident_response/first_moves/`.** Actions `respond`,
  `check_pack`, `pack_template`. Model tier light, one call plus at most one
  repair call, `thinking_level` low, `needs_structured_output`. Sibling modules
  `card.py` (pack, validator, no-model card, renderer) and `prompt.py`, loaded by
  file location like `attack_path_detection_designer`. The demo pack is JSON,
  not YAML, because PyYAML is not a dependency.
- **New shell command `alert`** (`framework/cli/shell.py`). The web TTY is ttyd
  over `cmd.Cmd`, which reads one line per command, so a multi-line paste ran
  each line as a command. `alert` capture mode reads pasted lines as data until
  a `.` line or Ctrl-D, caps at 64 KB, reports line and character counts, and
  warns at a 4095/4096-character line. It also takes `--file` (path or loaded
  artifact), a one-line alert, `--no-llm` and `--note`. It calls `do_run`, so
  timeout, execution tracking and artifact persistence are unchanged.
- `pillar` help text lists the new pillar.

## Tests

- `plugins/incident_response/first_moves/tests/test_contract.py`: 39 tests.
  Contract; model path with a fake client (good card, fenced JSON, repair,
  refusal, truncation); validator (downgrade without a host-internal rule,
  no lowering by the model, signal origin from the rule, unknown
  tool/field/action/system marked, peer-group and per-card budgets,
  look-elsewhere); the no-model card against the design's tabletop; pack actions.
- `tests/framework/test_cli_alert.py`: 13 tests. A 40-line paste reaches the
  tool as one alert and nothing reaches `default()`; terminator, Ctrl-D, cap,
  command guard, one-liner, `--file`, artifact id, `--note`, `--no-llm`.
- Full suite: 2237 passed, 4 skipped (baseline 2185 passed, 4 skipped).

## Not done

- No live model run yet; latency on the light tier is unmeasured.
- Whether bracketed paste in the ttyd image keeps a bare paste together is
  untested; `alert` does not depend on it.
- Pillar bucket provisioning, a prep interview, memory across alerts,
  metadata-only prompt logging (pasted alerts go into the full LLM log today).

## 2026-12-15: live provider test and validator fixes

- Added `examples/iis2bleed_alert.txt`, a thin "Severity: High" WAF alert, with
  the expected answer and live results in `examples/README.md`.
- Ran all four examples live on the light tier of gcp_gemini, anthropic and
  openai. Every call returned a usable card on the first attempt.
- `validate_card`: isolate and take-down actions on a host the alert does not
  name now go to `escalate_to_incident_lead`; a CONTAIN NOW raised by a pack
  rule now always carries the rule's action; a check with no tool and no query
  is marked. `render_card` no longer labels a tool-less check as sign-in logs.

## 2026-12-17: status of the "Not done" items

- Bare paste: ttyd does **not** keep a multi-line paste together; each line
  ran as a command in the first web TTY test. The fix (paste detection in
  `precmd`, paste straight in within the pillar) is verified live. See
  `2026-12-17-first-moves-paste-at-prompt.md`.
- Pillar bucket: `<prefix>-incident-response` is created by
  `cloud_install/version/provision-version.sh`. See
  `2026-12-17-versioned-deployments.md`.
- Still open: a prep interview, memory across alerts, and metadata-only prompt
  logging.
