# ADR 0002: The model assesses, code authorises, a person acts

- **Status:** Accepted. Built in First Moves 0.2.0 to 0.3.2, except where marked planned
- **Date:** 2026-12-26 (records decisions made from 2026-12-19)
- **Applies to:** `plugins/incident_response/first_moves`
- **Related:** `docs/plans/2026-12-22-first-moves-response-policy.md`,
  change log `2026-12-22-first-moves-accuracy.md`, ADR 0003, ADR 0006

## Context

First Moves gives an analyst the first response to an alert within seconds. It
exists to help detection engineering teams develop AI-assisted responses. A
person is in the middle today. If confidence can be raised and safety proven,
some responses could become autonomous.

Two things make a model unsafe as the decision maker. The alert is partly
written by the attacker, so the model reads hostile text. And testing showed
plausible, wrong proposals: revoking a whole cloud account, blocking an address
our own server had called, claiming host evidence from a network log.

Keyword rules alone are not enough either. A request containing `whoami` proves
that someone sent it, not that it ran.

## Decision

1. **The model judges and proposes.** It gives a verdict, high or lower
   confidence, the evidence, one check, and actions. It gives no percentages.
2. **Code decides what may be recommended.** Evidence type is capped by what
   code read from the alert. The target must be named in the evidence. The
   action must accept that verdict and evidence, and must not be protected.
3. **The organisation sets policy, within limits code keeps.** Defaults are
   sensible and can be changed. Accuracy checks and the lockout hard stop
   (ADR 0003) cannot be switched off.
4. **A person acts.** First Moves executes nothing.
5. **Autonomy is earned, not configured (planned).** One system type, action
   and alert type at a time: recommend, then shadow, then act and notify. The
   owner signs. The model never promotes itself.
6. **No usable model answer means escalate.** The card says NO ASSESSMENT and
   who to call. A refusal is recorded with its reason and never read as "safe".

## Consequences

- A manipulated or mistaken model can waste a check, but cannot by itself get an
  unsupported action recommended.
- Good proposals are sometimes held back because the evidence type or name could
  not be read. The card says why, so the pack can be corrected.
- The pack needs preparation and upkeep. `check_pack` lists the gaps.
- Verdicts still depend on the model. Few live runs exist so far, so accuracy is
  not yet measured.

## Alternatives considered

- **Let the model decide and act.** Rejected: attacker text reaches it.
- **Keyword rules decide.** Kept only as an optional floor, off by default, for
  organisations that want prescriptive rules.
- **Numeric confidence.** Rejected: the numbers are not calibrated, and invite
  thresholds they cannot support.

## Revisit when

- The scorecard has enough reviewed cases to judge an action for autonomy.
- A second plugin needs the same authorising checks.
