# First Moves v0.2: the first ten minutes as a decision tree

First Moves builds the analyst's decision tree one branch at a time, on the fly.
It does not try to hold every attack-chain branch as a pack rule.

```
alert ──► card 1: assessment (intrusion? high / lower confidence)
              + the one check most likely to change it
              + what a positive and a negative result would mean
              + containment only where the evidence fits the action
                     │
          analyst runs the check (First Moves never does)
                     │
result ──► card 2: reassessed with the analyst-reported result ──► ...
```

## Who decides what

| Step | Done by | Notes |
|---|---|---|
| Alert source, hosts, accounts, processes, addresses, protected targets | Code (`parse_alert`) | Passed to the model as PARSED FACTS; shown on the card as `Source:` |
| Which attack path this looks like | Model, helped by keyword routing | Pack rules are routing examples, not a complete list |
| Intrusion, attack attempt, not hostile, unclear; high or lower confidence | Model | No numbers: a confidence other than `high` or `lower` becomes `lower`, percentages are removed |
| The next check, with positive and negative meanings | Model, or the routed rule with no model | Always `rendered_not_executed` |
| Whether an action may be recommended | Code (`validate_card`) | See the gates below |
| Running the check, acting | Analyst | The tool recommends; it never executes |

## The gates an action must pass

An action reaches **CONTAIN NOW** only if all of these hold:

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
3. **Target.** Host-level actions only touch a host named in the alert or the
   check result, however it is written. A block needs one external address the
   evidence identifies as the source. A revoke needs one key, role, session or
   account that is in the evidence or listed as a `credential` in `systems.json`;
   with only a system known, finding it becomes the next check. A target the
   pack does not know follows `unknown_target` in `policy.json`.
4. **Protection.** Nothing in `do_not_disrupt` or the `protected` list. The
   card says **DO NOT** with the reason and who to call.
5. **The v0.1 limits** still apply: approvals, permitted actions, never a whole
   peer group, at most 3 actions a card.

Anything that fails gate 1 or 2 is shown under **If the check is positive**,
with what it still needs. A lower-confidence card never adds containment and
never releases any. Targets given with `--contained` are listed as "keep
contained".

With no model, the card always has lower confidence: keyword routing is a clue,
not proof. The one exception is an optional floor in `policy.json`
(`examples/policies/`), which lets chosen contain-on-sight rules act
deterministically. Those rules are the ones worth automating.

## The cases, with the demo pack and the default policy

These are reproduced by the tests in `tests/test_contract.py`. The "model"
column uses scripted replies: hand-written stand-ins that show what the
validator does with a plausible answer. They are not recorded model output.

In the "No model" column the banner reads NO ASSESSMENT, ESCALATE since v0.3.

| Alert | No model | With a model reply | Why |
|---|---|---|---|
| `isp_portal_alert.json` (EDR: php-fpm ran recon) | CHECK NEXT; isolate waits for the check | CONTAIN, THEN INVESTIGATE: isolate portal-web-01, revoke portal_app (subscriber_db) | Host evidence plus high-confidence intrusion meets the isolate and revoke criteria |
| `edr_web_shell_alert.txt` (EDR: php-fpm → sh -c whoami) | CHECK NEXT | CONTAIN, THEN INVESTIGATE: isolate portal-web-01 | Same |
| `waf_command_strings_alert.txt` (F5: `;whoami\|id` in a URL) | CHECK NEXT; R1 keyword hit routes to the process check, contains nothing | CHECK NEXT + EDGE BLOCK: block 198.51.100.23 for 24 h; isolation waits for the check | A payload proves someone sent it, not that it ran. Blocking the source on a known signature at alert volume is friction the catalog allows |
| `protected_target_alert.txt` (EDR: postgres → curl \| sh on ledger-01) | CHECK NEXT; DO NOT isolate ledger-01 | CONTAIN, THEN INVESTIGATE: revoke postgres; DO NOT isolate (payment batch), call DBA on call | `do_not_disrupt` on billing_ledger blocks isolation whatever the evidence |
| `unknown_host_alert.txt` (file in web root on hr-intranet-03) | CHECK NEXT, intake questions | CHECK NEXT: isolation waits, because the alert does not say which product raised it. With a host product as its `Source:`, isolate hr-intranet-03, marked "not in prep, verify" | Default policy: contain unless protected. `hold_for_lead` sends it to the lead; `allowlist_only` makes it a check |
| `ambiguous_alert.txt` ("PowerShell on multiple devices") | CHECK NEXT | CHECK NEXT: find the devices and command lines | No target, unknown source: nothing to act on |
| `spray_alert.txt` (Entra spray, no addresses listed) | CHECK NEXT | CHECK NEXT; a block on an address not in the alert is dropped | Attack attempt, but the alert names no source to block |
| `iis2bleed_alert.txt` (thin WAF alert) | CHECK NEXT | CHECK NEXT: compare the 206 size with the file size | Outside signal, lower confidence |

### Branches after the WAF card

| Pasted with `result` | Next card |
|---|---|
| `check_result_positive.txt` with `--from host`: php-fpm ran `sh -c whoami` at 02:19 | Step 2, CONTAIN, THEN INVESTIGATE: isolate portal-web-01, keep the edge block. The evidence is now host-internal, "with your check result" |
| `check_result_negative.txt`: no child processes, every request got a 403 | Step 2, CHECK NEXT + EDGE BLOCK: keep the block, leave the host, look for persistence |
| The same positive result, no model | Step 2, still CHECK NEXT: the no-model path never reaches high confidence |

Every branch card shows the pasted result as "analyst-reported, not run by
First Moves". The model sees it inside its own untrusted `CHECK RESULT` block.

## In the shell

```
pillar incident_response
<paste the alert>                       # card 1
result --from host                      # then paste what the check found: card 2
result no child processes in 60 minutes # one line
alert --contained portal-web-01 ...     # say what is already contained
result --contained portal-web-01 ...
```

`result` uses the last card in this shell session (it is held in memory only)
and resends its alert. A bare paste at the prompt is always a new alert.
