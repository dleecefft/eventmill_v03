# First Moves 0.3.0: phase 1, accuracy

Plan: `docs/plans/2026-12-22-first-moves-response-policy.md`. Phases 2 and 3 are not built.

## What changed

- **Targets.** A system ID, hostname or full domain name in any case is one target. Before, `LEDGER-01` got past the protection on `ledger-01`. One host of a multi-host system no longer stands for all of them.
- **Alert source.** Read from top-level fields or the first 12 lines, whole words only. No label, or labels that conflict, means unknown, never EDR. Host monitors (Falco, Wazuh file checks) and Linux login logs with an accepted login count as host evidence. Sites map their own under `alert_sources`.
- **Check results.** `result --from host|identity|network` says where the evidence came from. Without it, or when the check did not run, nothing is unlocked.
- **Revoke.** One key, role, session or account, found in the evidence or listed as `credential` in `systems.json`. Otherwise finding it becomes the next check.
- **Sign-ins.** New evidence type `identity_confirmed`, for a completed sign-in or admin change in a structured result field. It supports revoking that account only, never isolating.
- **Block.** One external address the evidence identifies as the source. Addresses we called, private addresses and `own_addresses` are refused.
- **Replies.** Wrong types are dropped, and a reply without a verdict is sent back once, then rejected. "Restore" in a reason no longer cancels an isolation.
- **No model.** The banner is NO ASSESSMENT, ESCALATE, with who to call. Checks meant to clear an alert no longer read as if meeting the threshold confirmed it.

## Behaviour to expect

- An alert with no source label (`unknown_host_alert.txt`) no longer justifies isolating.
- An LLM gateway log is not host evidence (alert 17). Change it in `alert_sources` if yours is.
- `--from host` counts for one card only.

## Own packs

An older pack still loads. Until it is updated, sign-ins cannot justify a revoke and linked credentials cannot be named. Run `check_pack` for the list: `identity_confirmed` on the revoke action, `credential` on each link with `credentials_on_host`, and optionally `alert_sources` and `own_addresses`.

## Verified

Each fix started as a failing test in `tests/test_accuracy.py` (79 failed before the change). The 20 Gemini Helium replies recorded that day are replayed from `tests/recorded_helium_cards.json`.

## Not run

No model was called. The prompt changed too, so live replies may differ from the recorded ones.
