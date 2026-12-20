# First Moves v0.2: assessment, capability gates, branches

**Date:** 2026-12-19
**Branch:** `first-moves-prototype`
**Status:** built and tested locally with scripted model replies; not yet run
against a live model or in the web TTY

## What changed and why

First Moves v0.1 let a keyword hit decide containment. With no model, a WAF
alert carrying `whoami` in a URL matched rule R1 and would have isolated the
host; the only way to contain was a pack rule, and there was no way back in
after the analyst checked something. v0.2 makes it an analyst decision tree
built on the fly:

1. **Code parses** the alert source (EDR, WAF, identity, firewall, IDS, web log,
   email; inferred from field shapes when unlabelled), hosts (including
   mid-sentence), accounts, processes, addresses, and which targets the pack
   protects (`card.parse_alert`).
2. **The model assesses**: intrusion, attack attempt, not hostile or unclear, at
   high or lower confidence, with observations and uncertainty. It picks the one
   check most likely to change that, with positive and negative meanings.
3. **Code gates every action** (`card.validate_card`), using a response
   capability catalog in `tools.json`. Each action now says which verdicts
   (`accepted_verdicts`) and evidence origins (`accepted_evidence`) justify it,
   its `criteria`, what it `stops`, its `scope` and `disruption`. The model's
   claimed origin is capped by the parsed source unless a check result was
   pasted. Targets must be named in the evidence and not protected.
   `unknown_target` policy decides about hosts the pack does not know.
   Approvals, permitted actions, the peer-group rule and the budget still apply.
4. **Lower confidence leaves containment unchanged**: nothing added, nothing
   released (release wording is dropped). `--contained` targets are shown as
   "keep contained".
5. **Branches**: `result` in the shell sends the analyst's check output with the
   last card. The tool counts steps, labels the result "analyst-reported, not
   run by First Moves", and gives it to the model in its own untrusted block.

Decisions taken with the operator on 2026-12-19:

- Contain-on-sight floors stay as an option (`policy.json`
  `contain_on_sight_floor`: `off` by default, `host_telemetry`, `any_match`).
  Floor rows are the candidates for automated response.
- Host-only evidence was too binary. The capability catalog lets a 24 h source
  block stand on a known attack signature at alert volume ("friction reduces our
  appeal"), while isolation still needs host evidence.
- Unknown targets: `contain_unless_protected` is the default. `hold_for_lead`
  and `allowlist_only` are settings for adoption and for predefined-allow sites.

## Files

- `plugins/incident_response/first_moves/card.py`: `parse_alert`, policy
  loading, the capability gates, floors, state and branch, new rendering
  (banners: CONTAIN, THEN INVESTIGATE / CHECK NEXT + EDGE BLOCK / CHECK NEXT,
  CONTAINMENT UNCHANGED).
- `prompt.py`: an assessment-first system prompt; PARSED FACTS, POLICY,
  ALREADY CONTAINED, PREVIOUS CARD and CHECK RESULT blocks.
- `tool.py`: inputs `check_result`, `prior_card`, `contained`; version 0.2.0;
  `pack_template` copies `policy.json`.
- `manifest.json`, `schemas/`: version and new fields.
- `pack/tools.json` (catalog fields), `pack/systems.json` (`do_not_disrupt` on
  billing_ledger, `protected`: svc-backup, `dc-*`), new `pack/policy.json`.
- `examples/`: four new alerts, two check results, `policies/` with README,
  `WORKFLOW.md`; additive rows in `README.md`.
- `framework/cli/shell.py`: `result` command, `--contained` on `alert` and
  `result`; `do_run` keeps the last First Moves card; pillar hint.
- Tests: `test_contract.py` rewritten (77 tests, with acceptance classes for
  the six cases, branches and floors); `tests/framework/test_cli_alert.py`
  gains `result` and `--contained` tests (30 tests).

## Tested

- `pytest plugins/incident_response/first_moves tests/framework/test_cli_alert.py`:
  all pass. Full suite: 2292 passed, 4 skipped.
- `validate_schemas.py`: all valid; real results validate against the output
  schema. `validate_manifests.py`: first_moves passes (the 15 known `stability`
  errors are unchanged).
- `ruff --select F,I,N,W,UP` clean; `black` applied to the plugin.

## Not verified

- No live model calls in this iteration. The prompt is new, so the three
  providers need re-running before the live results table in
  `examples/README.md` means anything for v0.2.
- `result` has not been tried in the web TTY.
