# First Moves: what changed and what we learned, 0.3.0 to 0.4.0

Work from 2026-12-22 to 2026-12-28. Details are in the entries named; this one ties them
together. Decisions: ADR 0002 to 0006.

## How we work

- **General over fitted.** The first live tests of 0.3 used one alert. Changes were kept to rules that
  hold for other alerts. Most fixes went into code or the pack, not the prompt.
- **"Reasonable direction" is the test**, given what the analyst knew then.
- **A person is in every turn.** A plain note worked better than expected as a way to link
  alerts: KNOWN, ASSUMED, DONE, NOT DONE. See the walkthrough in
  `examples/sequences/README.md`.
- **More alerts are not more risk.** Many cases end harmless after several checks. Two
  sequences now test that; see `2026-12-28-first-moves-harmless-sequences.md`.
- **Look it up before warning about it.** Published field names became data with a review
  date, instead of a "verify" note on the card.
- **Old facts are stale, not invalid.** 90 days, flagged for review, still used.

## Bad input and bad advice we caught

| Found | Fix | Entry |
|---|---|---|
| A command pasted with its alert was read as evidence, or started a new case | The command is recognised | `2026-12-28-shell-paste-with-command.md` |
| A bad paste undid a justified reset | Account advice carries over | `2026-12-28-first-moves-account-advice-carries-over.md` |
| Advice to end a cloud application's sessions, which does nothing | Marked not possible, with what works | `2026-12-28-first-moves-pack-cloud-applications.md` |
| A database check read an attacker on the application server as "clear" | Rule R3 rewritten | `2026-12-28-first-moves-sequence-test-fixes.md` |
| Advice to disable an administrator could lock the team out | Change the password, confirm an alternate admin with the SME | ADR 0003 |
| Sample events used columns that do not exist | Corrected, with a test | `2026-12-28-first-moves-product-records.md` |
| Two product records overstated their source or review | Labels corrected | same entry |
| The model called a new alert "a check that went against the user" to justify a reset | Code no longer accepts an alert as a check result | `2026-12-28-first-moves-last-resort-block.md` |
| A finance copy got its bastion isolated on the second alert, on the model's confidence alone | Disruptive actions wait for proof or an answer | `2026-12-29-first-moves-proof-before-disruption.md` |
| Three misleading lines on correct cards | Fixed in code | `2026-12-28-first-moves-card-wording.md` |

A paste of the wrong text is still sent as evidence. Code limits the harm, it does not
detect it.

## Stack changes

| Area | Change | Entry |
|---|---|---|
| Search tools | 14 product records, tools listed per system, refresh script | `2026-12-28-first-moves-product-records.md` |
| Models | Gemini Carbon (heavy) and Helium (light); `openai_cyber` provider | `2026-12-22-gemini-carbon-and-helium.md`, `2026-12-22-openai-cyber-provider.md` |
| Refusals | Recorded with their reason, never read as "safe" | `2026-12-22-model-refusals.md` |
| Deployment | Keys are checked only for the providers you list | `2026-12-22-openai-cyber-provider.md` |
| Cost | Tokens, seconds and estimated cost on each card | `2026-12-28-first-moves-sessions-delay-usage.md` |
| Export | One folder per session, test log included | `2026-12-28-export-all-session-folder.md`, `2026-12-28-export-all-includes-test-log.md` |
| Testing | Example sequences moved to the present, delays recorded | `2026-12-28-alert-sequences-current-times.md`, `2026-12-28-first-moves-observation-delays.md` |

## Not proven yet

- 0.4.0 has not been run with a model, and its queries have not run on a live product.
- Live runs on 0.3: the firewall alert, `web_app_to_database` once and
  `cloud_app_to_tenant` twice. The 20 single alerts ran on 2026-12-22, before 0.3. One run
  per version cannot show that a change caused a difference.
