# First Moves README: superseded descriptions

Date: 2026-12-29. Documentation only; no behaviour changed.

**Why.** The plugin README had grown by version, so old rules sat beside the current ones. "High
confidence: contain, then investigate" (0.2) was still there, although since 0.5.0 isolation,
takedown and resets also need proof. The root README still described the 0.1 card, "CONTAIN NOW
or CHECK FIRST". Both now describe 0.6.0 only.

`examples/WORKFLOW.md` was brought up to 0.6.0 the same day, by running its eight alerts through
the current code with scripted replies. `help alert` no longer says "contain now or check first".

The other example guides followed: the table in `examples/README.md`, the default policy and floors
in `examples/policies/`, and the known limits in `examples/ai_attacks/README.md`, measured again (2
of 20 alert sources are not recognised now; it was 11 on 2026-12-22). Dated live results are unchanged.

The old text is below, word for word. **Do not follow it as instructions.**

| Old statement | Now |
|---|---|
| Only a pack rule on `host_internal` evidence may say contain now (0.1) | The gates decide. A rule acts alone only through the contain-on-sight floor, off by default |
| The model may raise caution, never lower it (0.1) | The model assesses; code decides which actions may be recommended |
| High confidence: contain, then investigate (0.2) | High confidence is one gate of several. Without proof the action shows as READY |
| Administrators, service, stored and application accounts are reset without waiting (0.4.1) | An administrator who is a person ends sessions first; the others skip that wait but still need proof (0.5.0) |
| No memory between alerts: paste the next result as a new `alert` (0.1) | Use `result`, which keeps the case. A new `alert` starts a new one |

## The 0.1 rules

| Rule enforced in code | Why |
|---|---|
| Only a pack rule on `host_internal` evidence may say contain now | Otherwise containment becomes the attacker's off switch |
| The model may raise caution, never lower it | A poisoned log can at worst add a check |
| Tools, fields, actions, systems outside the pack are marked "not in prep" | Nothing invented reaches the analyst unmarked |
| Never isolate a whole peer group; at most 3 actions a card | The excess is held for the incident lead |
| Every query is `rendered_not_executed`; thresholds are tagged and `untested` | The analyst runs everything |


## Version 0.2: a decision tree built on the fly (2026-12-19)

Read this first; it replaces the first two rows of the v0.1 table below.

- The card leads with an **assessment**: intrusion, attack attempt, not hostile
  or unclear, at **high or lower confidence**, with what supports it and what
  could make it wrong. There are no numeric probabilities.
- It gives the **one check most likely to change that**, with what a positive
  and a negative result would mean. The analyst runs it and pastes the output
  with `result`; the next card builds on the last. The tool never claims to have
  run a check.
- **High confidence: contain, then investigate.** An action is recommended only
  when its entry in the pack's **response capability catalog** (`tools.json`:
  `accepted_verdicts`, `accepted_evidence`, `criteria`, `stops`) fits the
  evidence, the target is identified, and the pack does not mark it protected.
  A WAF alert with a known signature at alert volume can justify a 24 h edge
  block before anything worked; isolating a host needs evidence from the host.
- **Lower confidence: containment unchanged.** Nothing new is contained,
  nothing contained is released.
- Code parses the alert source, and an outside source caps the evidence: a
  `whoami` in a URL routes to a process check and never isolates a host.
- **Keyword rules route; they are not proof.** Contain-on-sight rules act alone
  only through the optional floor in `policy.json`.
- New pack pieces: `do_not_disrupt` and `protected` in `systems.json`, and an
  optional `policy.json` (floor, unknown-target handling, block duration).
  Examples are in `examples/policies/`.

Walkthrough with every case and its card: `examples/WORKFLOW.md`.

## Version 0.3, phase 1: accuracy (2026-12-22)

- A **revoke** names one key, role, session or account, never a whole system or
  cloud account. If the name is not known, finding it is the next check.
- A **block** needs one external address the evidence identifies as the source.
- **Say where a check result came from**: `result --from host`, `identity`,
  `network` or `org`. Without it the result cannot justify isolating.
- A **completed sign-in** or admin change can support revoking that account.
- The alert source is read from its label or leading fields only. An unknown
  source is named on the card; map it under `alert_sources` in `tools.json`.
- With no usable model reply the card says **NO ASSESSMENT, ESCALATE**.
- New pack fields: `alert_sources` (`tools.json`); `credential` on a
  `talks_to` link and `own_addresses` (`systems.json`). Own packs should also add
  `identity_confirmed` to the revoke action; `check_pack` lists what is missing.
- **No self-inflicted lockout (0.3.1).** A "revoke" keeps the account: change its
  password or key and end its sessions. Disable only an account the attacker
  created. **Embedded accounts** (local to an appliance, or stored in a system)
  say CONFIRM WITH DEVICE SME, or SYSTEM SME when it is not an appliance, using the system's `owner` contact. For a stored account the card also names the people who run the system it logs in to, because only they can reset it. Set
  `local_accounts` on a system to override the default for its type. Administrators and stored credentials carry a LOCKOUT RISK line. If
  your own pack's steps still say "lock the account", `check_pack` flags them.
- **Disruption options (0.3.2).** Each system in `systems.json` says, for every
  action, which `controls` entry carries it out, or `"none"`. The card lists the
  options before it recommends one, and code drops an action the system has no
  control for. If the pack does not say, the action shows what it DEPENDS ON: a
  block needs a network protection device the SOC can update.
- **Observation profiles (0.3.3).** An optional pack file records how late, and
  how completely, evidence can be seen. See below.
- **End open sessions (0.3.4).** `end_sessions` cuts an account's open sessions and
  leaves its password alone. It is quick and easy to undo, but a stolen password still
  works, so reset that as well. Both actions on one account count once towards the
  limit per card. An own pack needs the action in `tools.json`, a control for it on each
  system, and a look at the `protected` accounts; `check_pack` lists what is missing.
  Give `--contained <account>` only once its password or key has changed: the card then
  stops suggesting a reset.
  It is for people, not cloud applications: Entra ID signs out users only. List each
  application you rely on under `protected` with `"kind": "application"`, blocking
  `end_sessions`, and say in the reason what stops if it is disabled.
- **Delay on the card (0.3.4).** Under each check the card says how late its evidence
  arrives. If the alert's own events are not due yet it says TOO EARLY and when to run
  the check again. It changes no assessment and holds back no action.
- **After the first full sequence test (0.3.5).** The database check counts activity from
  the application server too. When code holds back part of what the model proposed, the
  decision line says what to do now and what not yet.
- **Account advice carries over (0.3.6).** After `result`, an account action the last card
  justified stays, marked "Carried over", if the model still proposes it with high
  confidence. A bad paste no longer withdraws it. `alert` starts fresh and carries nothing.
- **Model usage on the card (0.3.4).** The last lines show the model, calls, seconds,
  tokens and estimated cost. The same totals are in `model_usage` in the JSON result.
- **Two-step reset for a person's account (0.4.1).** End the sessions first, run a few
  checks, and reset the password only when evidence calls for it. The card shows the
  reset as SECOND STEP with what releases it. If the user denies the activity, paste that:
  `result --from org the user said by phone: that was not me`. Administrators, service, stored and
  application accounts are reset without waiting. An own pack needs
  `"first_step": "end_sessions"` on `revoke_account`. ADR 0003, decision 6.
- **Conditional Access blocks come last (0.4.2).** For accounts: end sessions, reset,
  then a policy change. Mark any control like it with `last_resort` and a reason in
  `systems.json`. The block opens when you give `--contained <account>` after the reset
  and the address still shows up. If you paste another alert instead of the check's
  answer, the card says the question is still unanswered. ADR 0003, decision 7.
- **Confidence alone never disrupts (0.5.0).** Isolation, takedown and resets show as READY
  until a quoted line shows an attacker, or the employee or owner answers. The card says
  whom to ask, for how long, and how to undo earlier advice if the verdict drops. This
  holds with no labels at all. ADR 0003, decision 8.
- **Alerts in any order (0.5.0).** Questions stay open for the case until answered, and one
  act seen by two systems counts once. ADR 0006, decision 8.
- **Answers from people and records (0.6.0).** `result --from org` takes a change record, a
  travel booking or what the owner said. It adds no log evidence. A missing record releases
  nothing, a denial can. Each example sequence has a `WALKTHROUGH.md` with answers to swap.
- **Postures (0.5.0).** Each organisation sets how careful to be on normal days and in
  `high_alert` or `sensitive_period`: `alert --posture high_alert`. See step 3 of the prep.
- Limit: `--from host` counts for that one card. Say it again on the next result.
