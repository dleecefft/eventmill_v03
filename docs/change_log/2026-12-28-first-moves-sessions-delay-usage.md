# First Moves 0.3.4: end sessions, delay on the card, model usage

## Added

- **`end_sessions`.** Ends an account's open sessions and leaves the password alone. Same
  gates, protections and SME rule as a reset. Shown before a reset, after a block. Both
  on one account count once towards the limit per card. An administrator's sessions carry
  a LOCKOUT RISK line. It is never an automation candidate on a system that keeps its own
  local accounts. The demo pack adds an Entra ID sign-out control and protects the backup
  and break-glass accounts from it.
- **Delay on each check.** TOO EARLY with a time to run it again, how far behind the path
  runs, logging off, or not recorded. If a result is pasted before its evidence was due,
  the next card says so. Added after every decision is made (ADR 0004, decision 8).
- **Model usage.** Model, calls, seconds, tokens and estimated cost under the card, and
  `model_usage` in the result. `llm_calls` now carries the provider and seconds per call.

## Changed

- `check_pack` reports a protected account that some account actions still reach.
- The limit on standing DO NOT warnings counts targets, not target and action pairs.
- The prompt explains `end_sessions`. It gained no observation data.

## Compatibility

A pack without `end_sessions` works as before. One without observation profiles gets
"not recorded" under each check. No model was called while building this.
