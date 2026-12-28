# First Moves 0.3.3: observation delays

From the review brief of 2026-12-28. An event happening does not mean it can be
seen yet, and nothing in the pack or the samples recorded the difference.

## Fixed: records released before their evidence ended

`scripts/refresh_alert_times.py` took the latest fully dated time as the release
time and ignored window ends written without a date ("to 19:32:23"). The review
found one case. The same fault affected five of the 26 bundled records:

| Record | Early by |
|---|---|
| firewall 02, internal scan | 152 s |
| notebook 04, SSH sessions (the reviewed case) | 91 s |
| notebook 03, secrets read | 22 s |
| web app 04, scripts on peers | 2 s |
| notebook 01, terminal | 1 s |

## Added

- **Availability per record.** `sequence.meta.json` states when a record's evidence
  ends and when it becomes available, with a basis and a reason. The schedule
  follows arrival order. A time before the evidence ends is refused. The file is
  never treated as an alert. Bundled values add no delay.
- **Observation profiles.** Optional pack file `observation_constraints.json`, one
  profile per observation path. `observations.py` reads it; `check_pack` returns the
  normalised profiles and reports wrong values as `invalid` and missing facts as
  `optional`. `pack_template` includes marked examples and the guide. Fields and the contract for
  a future check designer: `docs/specs/first_moves_observation_profiles.md`.

- **Response gap.** The pack file also takes collection options with a relative cost,
  and how long attackers left before the next harm. `check_pack` counts the responses
  each option leaves time for. The samples show a 15-minute interval against 5 minutes
  and streaming: 4, 11 and 17 of 20 responses in time. Delays and costs are invented; 11
  of the 20 attack timings are published and 9 assumed, and both totals are shown.
  `pack/observation_constraints.README.md` explains how to build a roadmap from it.

Decisions: `docs/adr/0004-record-when-evidence-can-be-seen.md`.

## Choices

- A separate file, because the pack had nothing equivalent and every other pack
  file goes into the prompt.
- A broken profile file is reported, not fatal. Other broken pack files stop the
  tool; this one feeds no decision, so it must not cost an analyst a card.

## Compatibility

Packs and sequences without the new files work as before. The prompt and the card
are unchanged by profiles, and a test holds that.

## Not consumed yet

The card, prompt, verdicts and containment ignore the profiles. No checks are
scheduled. No model was called.
