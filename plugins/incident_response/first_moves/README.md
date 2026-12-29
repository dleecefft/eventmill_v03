# First Moves

Paste an alert; get the organisation's first moves in seconds: contain now or
check first, the fastest check that could change that, how to contain here,
what is likely next and how fast, and whether the tempo looks automated.

It is the opening ten minutes only. The card ends with a hand-off to the
orchestration decision tree or the SOC case assistant.

## Why it is built this way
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


An analyst cannot tell in the first minutes whether an alert comes from a person
or an AI attack harness (Cairn, ARTEX, CyberStrikeAI and their relatives), and
the answer does not change the first move, only how fast the next one comes. So
the card assumes machine tempo, places the alert on the chain (knock, foothold,
reach, spread), and only contains on evidence an outsider cannot cheaply fake.

An LLM turn alone can invent checks or actions that do not exist here. So the
turn is grounded by a **pack** the organisation prepares in advance, and **code
checks the card** before it prints:

(v0.1 rules, kept for the record. In v0.2 the first two rows are replaced by
the capability gates above; the others still hold.)

| Rule enforced in code | Why |
|---|---|
| Only a pack rule on `host_internal` evidence may say contain now | Otherwise containment becomes the attacker's off switch |
| The model may raise caution, never lower it | A poisoned log can at worst add a check |
| Tools, fields, actions, systems outside the pack are marked "not in prep" | Nothing invented reaches the analyst unmarked |
| Never isolate a whole peer group; at most 3 actions a card | The excess is held for the incident lead |
| Every query is `rendered_not_executed`; thresholds are tagged and `untested` | The analyst runs everything |

With no model, a refusal, a truncated or unparseable reply (after one repair
attempt), the card is built from the pack rules alone and says so.

## Using it in the shell (web TTY)

```
pillar incident_response
<paste the alert>          # straight at the prompt: read as one alert
alert                      # or: then paste; ends when the paste ends (or ".")
alert --file alert.json    # a file on disk, or a loaded artifact id/name
alert php-fpm spawned /bin/sh on portal-web-01      # one line
alert --no-llm ...         # pack rules only
alert --note "portal-web-01 already isolated" ...   # trusted context
alert --contained portal-web-01 ...                 # already contained (v0.2)
result                     # paste what the card's check found: next branch (v0.2)
result no child processes in 60 minutes             # one line
result --from host ...     # the evidence came from the host itself (v0.3)
```

The shell reads one line per command, and ttyd does not keep a paste together,
so without help every pasted line would run as a command. The shell catches a
paste before any of it runs: when a line arrives with more input already
waiting, it reads the rest of the paste first. In this pillar the paste becomes
one alert. In other pillars nothing in it runs and one message says how to
analyse an alert. `alert` capture mode ends when the paste ends (or at a `.`
line or Ctrl-D, the only way where paste detection is unavailable, such as
Windows or piped input). It caps input at 64 KB and prints "Captured N
line(s), M chars" before the model call, so a cut-off paste is visible. Use
`alert --file` for large exports. Verified live in the v03 web TTY on
2026-12-17.

`run first_moves` with no alert, and the `first_moves` command, open the same
paste prompt.

The same actions are available through `run first_moves`:

```
run first_moves --action respond --alert_text "..."
run first_moves --action check_pack
run first_moves --action pack_template --output_dir ./mypack
```

## The pack (prep)

Four JSON files in `pack/`, shipped with the ISP demo from the incident assist
design so the tool works before any prep:

| File | Holds |
|---|---|
| `tools.json` | What you can query (v0.4: name a product and its tables come from `products/`) and what you may do (actions with approver, preserve-first note, procedure) |
| `systems.json` | Important systems: hostnames, exposure, stack, data, what they talk to (and whether credentials sit on the host), peer group, crown jewel, permitted actions, owner |
| `contacts.json` | Incident lead, owners, where authorised tests are registered, and `lookups` (v0.6): where to ask whether work was approved or expected |
| `rules.json` | Contain-on-sight rows: stage, signal origin, default decision, keywords, fastest check, action, source; and the containment budget |
| `observation_constraints.json` (optional, v0.3.3) | How late and how completely evidence can be seen on each observation path. Not sent to the model |
| `policy.json` (optional, v0.2) | Contain-on-sight floor (`off`, `host_telemetry`, `any_match`), what to do with targets the pack does not know (`contain_unless_protected`, `hold_for_lead`, `allowlist_only`), what releases a disruptive action, how long to wait for an answer, named postures, default block duration |

v0.2 also adds to `tools.json` actions (`scope`, `accepted_evidence`,
`accepted_verdicts`, `criteria`, `stops`, `disruption`, `default_duration`) and
to `systems.json` (`do_not_disrupt` on a system, and a `protected` list of
hosts, accounts or processes with `*` wildcards). `check_pack` reports what is
missing.

Prep in about 30 minutes:

1. `run first_moves --action pack_template --output_dir ./mypack`
2. Edit the four files: your query tools and fields, your 5 most important
   internet-facing apps and crown jewels, who approves what.
3. `run first_moves --action check_pack --pack_dir ./mypack` until the gaps
   that matter are closed. **Then calibrate:** agree the "Response settings" it prints with
   your incident lead, for normal days and for each posture. The questions to ask are in
   `examples/policies/README.md`.
4. Point the shell at it: set `EVENTMILL_FIRST_MOVES_PACK=/path/to/mypack`
   before starting it, or pass `--pack_dir`.

Keep the pack small (it goes into every prompt) and free of secrets.

### Say which products you have (v0.4)

The tables, fields and example queries for common products are already in `products/`,
taken from what each vendor publishes. You only choose:

1. In `tools.json`, keep a `query_tools` line for each product you have:
   `{"tool_id": "splunk", "product": "splunk_web_db", "tested_here": null}`
2. In `systems.json`, list on each system where its events are searched, best first:
   `"query_tools": ["crowdstrike_falcon", "splunk"]`
3. Run one example query in each product. If it works, set `tested_here` to that date.

| Product record | Covers |
|---|---|
| `defender_xdr` | Defender for Endpoint and Defender for Identity, KQL |
| `sentinel_m365` | Entra ID sign-ins and changes, Graph calls, Office 365, KQL |
| `sentinel_infra` | Windows security events, firewalls (CEF), syslog, KQL |
| `sentinel_aws`, `splunk_aws` | CloudTrail in Sentinel (KQL) or Splunk (SPL) |
| `aws_cloudtrail_cli` | CloudTrail from the AWS command line; needs no setup |
| `aws_athena_cloudtrail`, `aws_logs_insights` | CloudTrail in AWS's own search tools. Not in the demo pack |
| `crowdstrike_falcon` | Falcon Event Search, CQL |
| `splunk_web_db` | Web access, Linux login and Oracle audit logs, SPL |
| `oracle_unified_audit`, `postgresql_log`, `nginx_access_log`, `syslog_server` | Searched at the source |

What this changes on a card:

- The check is written for the product that covers the system. If the alert came from
  another endpoint product, that product is used instead.
- Code fills in the start and end times.
- A `Fields:` line says where the names come from, and `not tested here yet` or
  `tested here on <date>`. A field warning now means the vendor does not publish it.
- Only the products for the systems in the alert go to the model, not all of them.

**Names are documented, not proven on your system.** Splunk index names, log file paths
and extracted fields are often local. CrowdStrike's full reference needs a login, so that
record comes from public examples: test it first. To change a record for your site, copy
it to `products/` inside your pack folder; your copy wins.

**Keeping records current.** On your own machine, once a month or on a schedule:

    python scripts/refresh_product_schemas.py
    python scripts/refresh_product_schemas.py defender_xdr --approve

The first line only reports what vendors changed. The second records your approval.
After 90 days without a review a record is marked stale, on the card and in
`check_pack`, and is still used.

### Record how late evidence arrives (optional)

An event happening does not mean you can query it yet. A check that runs too
early finds nothing and looks like good news. Record what your team knows in
`observation_constraints.json`, with the people who run the logging:

1. Pick two or three paths that matter, for example firewall to SIEM, endpoint
   sensor to its console, and cloud audit log to SIEM.
2. For each, ask the owner: is logging on, what is missing, how long after an
   event can we query it, and what makes that worse? The owner can be a team or
   an on-call route from `contacts.json`.
3. Write down what you were told and its basis: `measured`, `documented`,
   `estimated` or `unknown`. Leave unknown delays as `null`. Zero means measured
   as zero.
4. Replace the invented samples. `check_pack` lists wrong values as
   `invalid` and missing facts as `optional`; neither stops a card.

`check_pack` then shows how many responses each collection interval leaves time for.
How to read that, and build a list of what to fix first:
`pack/observation_constraints.README.md`.

The card uses this only to say how late a check's evidence arrives. The samples are
used, and labelled SAMPLE DATA, until the pack has a profile of its own. It runs no
checks, does not prove that data is complete, and changes no verdict or action. Fields, and the rules for a tool that
reads them: `docs/specs/first_moves_observation_profiles.md`.

## Limits

- Thresholds and time ranges come from single public incident reports and
  harness source code; none is validated against a real intrusion.
- Keyword matching in the no-model card is crude on purpose; it is a floor.
- No memory between alerts: paste the next result as a new `alert`, with
  `--note` for what was already done.
- v0.2: `result` carries the last card in the shell session only, in memory.
  There is still no board or history across sessions.
- Full prompts, including the pasted alert, go to the provider the operator
  chose with `use` and into Event Mill's LLM interaction log.
