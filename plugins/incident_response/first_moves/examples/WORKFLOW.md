# First Moves 0.6.0: the first ten minutes as a decision tree

First Moves builds the analyst's decision tree one branch at a time, on the fly.
It does not try to hold every attack-chain branch as a pack rule.

```
alert ──► card 1: assessment (intrusion? high / lower confidence)
              + the one check most likely to change it
              + what a positive and a negative result would mean
              + what to do now, and what is READY but not proven
                     │
          analyst runs the check (First Moves never does)
                     │
result ──► card 2: reassessed, open questions carried along ──► ...
```

## Who decides what

| Step | Done by | Notes |
|---|---|---|
| Alert source, hosts, accounts, processes, addresses, protected targets | Code (`parse_alert`) | Passed to the model as PARSED FACTS; shown on the card as `Source:` |
| Which attack path this looks like | Model, helped by keyword routing | Pack rules are routing examples, not a complete list |
| Intrusion, attack attempt, not hostile, unclear; high or lower confidence | Model | No numbers: a confidence other than `high` or `lower` becomes `lower`, percentages are removed |
| The next check, with positive and negative meanings | Model, or the routed rule with no model | Always `rendered_not_executed` |
| The line that shows an attacker | Model quotes it, code checks it | Code can tell the line is in the evidence, not that it was understood |
| Whether an action may be recommended | Code (`validate_card`) | See the gates below |
| Running the check, asking people, acting | Analyst | The tool recommends; it never executes |

## The gates an action must pass

An action is recommended now, under **3. CONTAIN NOW**, only if all of these hold:

1. **Confidence and verdict.** The assessment is `high`, and the verdict is in
   the action's `accepted_verdicts`. Isolating needs `intrusion`; blocking a
   source also accepts `attack_attempt`.
2. **Evidence origin.** The evidence origin is in the action's
   `accepted_evidence`. Code caps the model's claim at what the alert source can
   show, reading the source from its label or leading fields only. A WAF or
   web-log alert is externally influenced; an unrecognised source is at most
   network-observed, and the card names it so you can map it under
   `alert_sources` in `tools.json`. A completed sign-in or admin change recorded
   by the identity provider is `identity_confirmed`: it can support revoking that
   account, never isolating a host. A pasted check result lifts the cap only when
   you say where it came from: `result --from host`, `identity` or `network`.
   `--from org`, a person or a company record, adds no log evidence.
3. **Target.** Host-level actions only touch a host named in the alert or the
   check result, however it is written. A block needs one external address the
   evidence identifies as the source. A revoke needs one key, role, session or
   account that is in the evidence or listed as a `credential` in `systems.json`;
   with only a system known, finding it becomes the next check. A target the
   pack does not know follows `unknown_target` in `policy.json`.
4. **Protection.** Nothing in `do_not_disrupt` or the `protected` list. The
   card says **DO NOT** with the reason and who to call. An action the system has
   no control for is dropped, and the card names another option.
5. **Proof.** Isolation, takedown and resets also need a quoted line that shows an
   attacker: their code running, a connection to them, spread, a stored key used
   from outside, access they added, or a check that went against the harmless
   explanation. A denial from the employee or owner counts too. Address blocks and
   ending sessions do not need it, except the sessions of an employee seen working
   on a server: those wait for an answer.
6. **Order.** A person's password reset waits behind ending their sessions, and a
   control marked `last_resort` waits until the account is dealt with.
7. **Limits.** Never a whole peer group, and at most 3 actions a card. The rest go
   to the incident lead.

An action that fails gate 1 or 2 is listed with what it still needs. One that lacks
only proof is **READY, not yet**, with whom to ask and for how long. A lower-confidence card never adds containment and
never releases any. Targets given with `--contained` are listed as "keep
contained".

With no model, the card always has lower confidence: keyword routing is a clue,
not proof.

The organisation can loosen the gates in `policy.json` (`examples/policies/`):
`disruptive_action_proof: model_confidence` drops gate 5, a posture changes
settings for a period or one case, and `pre_approved` on a system names actions
that need no proof there. An optional floor lets chosen contain-on-sight rules
act without the model or proof. Those rules are the ones worth automating.

## The cases, with the demo pack and the default policy

Run through the 0.6.0 code on 2026-12-29 with scripted replies: hand-written
stand-ins that show what the validator does with a plausible answer. They are not
recorded model output, and a real model may judge an alert differently. Tests in
`tests/test_contract.py` cover the gates behind them.

**With no model, every alert below gives NO ASSESSMENT, ESCALATE.** The card still has
a check from the pack rules where one matches, intake questions for an unknown
host, and any DO NOT line.

| Alert | Card when the model quotes no usable proof | Card with proof | Why |
|---|---|---|---|
| `isp_portal_alert.json` (EDR: php-fpm ran recon and read `db.php`) | CHECK NEXT, ACTIONS READY: isolate portal-web-01, reset portal_app | CONTAIN, THEN INVESTIGATE: both | Host evidence and a high-confidence intrusion pass every other gate. The recon command line is the proof |
| `edr_web_shell_alert.txt` (EDR: php-fpm → sh -c whoami) | CHECK NEXT, ACTIONS READY: isolate portal-web-01 | CONTAIN, THEN INVESTIGATE: isolate portal-web-01 | Same |
| `protected_target_alert.txt` (EDR: postgres → curl \| sh on ledger-01) | CHECK NEXT, ACTIONS READY: reset postgres. DO NOT isolate | CONTAIN, THEN INVESTIGATE: reset postgres. DO NOT isolate (payment batch), call the owner | `do_not_disrupt` on billing_ledger blocks isolation whatever the evidence |
| `unknown_host_alert.txt` (file in web root on hr-intranet-03) | CHECK NEXT, CONTAINMENT UNCHANGED | The same: proof does not help | The alert does not say which product raised it, so it is not host evidence. With an EDR `Source:` line, isolation is READY, and with proof it is recommended, marked "not in prep, verify" |

These four never contain a host, with or without proof:

| Alert | Card | Why |
|---|---|---|
| `waf_command_strings_alert.txt` (F5: `;whoami\|id` in a URL) | CHECK NEXT + EDGE BLOCK: block 198.51.100.23 for 24 h; isolation waits for host evidence | A payload proves someone sent it, not that it ran. A block is easily undone, so it needs no proof |
| `ambiguous_alert.txt` ("PowerShell on multiple devices") | CHECK NEXT, CONTAINMENT UNCHANGED: find the devices and command lines | No target, unknown source: nothing to act on |
| `spray_alert.txt` (Entra spray, no addresses listed) | CHECK NEXT, CONTAINMENT UNCHANGED; a block on an address not in the alert is dropped | Attack attempt, but the alert names no source to block |
| `iis2bleed_alert.txt` (thin WAF alert) | CHECK NEXT, CONTAINMENT UNCHANGED: compare the 206 size with the file size | Outside signal, lower confidence |

### Branches after the WAF card

| Pasted with `result` | Next card |
|---|---|
| `check_result_positive.txt` with `--from host`: php-fpm ran `sh -c whoami` at 02:19 | Step 2, CONTAIN, THEN INVESTIGATE: isolate portal-web-01, keep the edge block. The pasted command line is both host evidence and proof |
| The same, but the model quotes no usable proof | Step 2, CHECK NEXT + EDGE BLOCK: keep the block, isolation is READY |
| The same without `--from host` | Step 2, isolation still waits for host evidence |
| `check_result_negative.txt` with `--from host`: no child processes, every request got a 403 | Step 2, CHECK NEXT + EDGE BLOCK: keep the block, leave the host, look for persistence |
| The positive result, no model | Step 2, NO ASSESSMENT, ESCALATE: the no-model path never reaches high confidence |

Every branch card shows the pasted result as "analyst-reported, not run by
First Moves". The model sees it inside its own untrusted `CHECK RESULT` block.

For cases that unfold over several alerts, and answers from people and records,
see `sequences/README.md`.

## In the shell

```
pillar incident_response
<paste the alert>                       # card 1
result --from host                      # then paste what the check found: card 2
result no child processes in 60 minutes # one line
result --from org the change owner said by phone: that was not us
alert --posture high_alert ...          # settings your policy defines
alert --contained portal-web-01 ...     # say what is already contained
result --contained portal-web-01 ...
```

`result` uses the last card in this shell session (it is held in memory only)
and resends its alert. A bare paste at the prompt is always a new
alert, and a new alert starts a new case: earlier proof is not carried over.
