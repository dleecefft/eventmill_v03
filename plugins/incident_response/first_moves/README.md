# First Moves

Paste an alert and get the organisation's first moves in seconds: what this looks like, the
one check most likely to change that, what to do now, what should wait and why, and what is
likely next. Paste the check's result and the next card builds on it.

It covers the opening ten minutes only. **The tool recommends; a person runs every check and
takes every action.** The card ends with a hand-off to the orchestration decision tree or the
SOC case assistant.

This page describes version 0.6.0 (beta). What each version changed, and the wording this page
used before, is in `docs/change_log/`. Start with
[the README history](../../../docs/change_log/2026-12-29-first-moves-readme-history.md).

## How it decides

An analyst cannot tell in the first minutes whether an alert comes from a person or an AI
attack harness, and the answer does not change the first move, only how fast the next one
comes. So the card assumes machine tempo, and disrupts something only on evidence.

A model alone can invent checks or actions that do not exist here. So the work is split:

1. **Code reads the alert:** its source, hosts, accounts, addresses and protected targets. The
   source limits what the evidence can prove: a `whoami` in a URL never isolates a host.
2. **The model assesses:** intrusion, attack attempt, not hostile or unclear, at high or lower
   confidence, with what supports it and what could make it wrong. It gives no percentages.
3. **Code decides which actions the card may recommend,** using the organisation's **pack**
   and its policy.

### High confidence is not enough to contain

An action is recommended now only if it passes every gate:

| Gate | What must be true |
|---|---|
| Confidence and verdict | The assessment is high confidence, and the verdict is one the action accepts. Isolating needs an intrusion; blocking an address also accepts an attack attempt |
| Evidence | It comes from a source the action accepts. Isolating a host needs evidence from the host itself |
| Target | One named host, account, key or external address found in the evidence, or a credential the pack lists for that system. "The whole system" is not a target |
| Protection | The pack does not protect the target, and the system has a control that can do it |
| **Proof** | Isolation, takedown and resets also need a quoted line that shows an attacker, or a denial from the employee or owner |
| Unknown targets | A system the pack does not know follows `unknown_target` in the policy |
| Limits | Never a whole peer group, and at most 3 actions a card. The rest go to the incident lead |

**An action that lacks only proof is shown as READY, not yet,** with whom to ask, for how long
and what would release it. Address blocks and ending sessions are easily undone, so they do not
need proof, with one exception: ending the sessions of an employee seen working on a server
waits for an answer.

The organisation can loosen this on purpose: `disruptive_action_proof: model_confidence`, a
posture, `pre_approved` actions on a system, or a contain-on-sight floor. The floor lets a pack
rule act without high confidence or proof, and is off by default. Without it, keyword rules
only point to a check.

**At lower confidence, containment is unchanged:** nothing new is contained and nothing
contained is released.

### What the banner means

| Banner | Meaning |
|---|---|
| CONTAIN, THEN INVESTIGATE | At least one action passed every gate |
| CHECK NEXT, ACTIONS READY | Actions are prepared but not proven |
| ASK FIRST, ACTIONS READY | As above, and an employee may be behind the activity: ask them, their manager or the owner |
| CHECK NEXT + EDGE BLOCK | Block the address now and run the check. The host waits; its isolation may be listed as READY |
| CHECK NEXT, CONTAINMENT UNCHANGED | Nothing to contain on this evidence |
| NO ASSESSMENT, ESCALATE | No usable model reply after one retry, or `--no-llm`: a card from the pack rules only |

### Smallest action first

- **Accounts:** end the sessions, then reset the password, then change a Conditional Access
  policy. A person's reset waits until evidence calls for it. Service, stored and application
  accounts skip that wait, but still need proof.
- **Never lock yourself out.** A reset keeps the account and changes its password or key.
  Disable only an account the attacker created. Accounts embedded in a device or system say
  CONFIRM WITH DEVICE SME or SYSTEM SME; administrators and stored credentials carry a LOCKOUT
  RISK line.
- **Blocks come early** where a network control the SOC can change exists. A control marked
  `last_resort` comes last instead.
- **If the verdict drops,** the card lists what earlier cards advised and how to undo it.

## Using it in the shell (web TTY)

```
pillar incident_response
<paste the alert>          # straight at the prompt: read as one alert
alert                      # or: then paste; ends when the paste ends (or ".")
alert --file alert.json    # a file on disk, or a loaded artifact id/name
alert php-fpm spawned /bin/sh on portal-web-01      # one line
alert --no-llm ...         # pack rules only
alert --note "portal-web-01 already isolated" ...   # trusted context
alert --contained portal-web-01 ...                 # already contained
result                     # paste what the card's check found: next branch
result no child processes in 60 minutes             # one line
result --from host ...     # say where the evidence came from (see below)
alert --posture high_alert ...                      # settings your policy defines
```

A multi-line paste is read as one alert, never as commands. In other pillars a paste is caught
and nothing in it runs. Capture ends when the paste ends; on Windows or piped input, end it
with a `.` line or Ctrl-D. Input is capped at 64 KB, and the shell prints how much it captured,
so a cut-off paste is visible. Use `--file` for large exports.

### Sending a result back

`result` continues the same case: open questions stay open until answered, and one act seen by
two systems counts once. `alert` starts a new case and carries nothing over, so earlier proof is
lost. Say where a result came from, on every result:

| Option | Use it for | What it can support |
|---|---|---|
| `--from host` | The host's own logs or EDR | Isolating that host |
| `--from identity` | Sign-in and directory logs | Action on the account it shows signing in |
| `--from network` | Firewall, proxy or flow logs | Blocks and account actions, not isolation |
| `--from org` | A person or company record: change register, travel booking, the owner | A denial can release a held action. A missing record releases nothing |

Without `--from`, the result cannot justify isolating. Give `--contained <account>` only once
its password or key has changed, because the card then stops suggesting a reset.

`run first_moves` with no alert, and the `first_moves` command, open the same
paste prompt.

The same actions are available through `run first_moves`:

```
run first_moves --action respond --alert_text "..."
run first_moves --action check_pack
run first_moves --action pack_template --output_dir ./mypack
```

The card also shows, under each check, how late its evidence arrives (TOO EARLY when the alert's
own events are not due yet), and at the end the model, tokens, time and estimated cost.

## The pack (prep)

Four JSON files in `pack/`, plus two optional ones. The ISP demo pack ships with the tool, so
it works before any prep:

| File | Holds |
|---|---|
| `tools.json` | What you can query (name a product and its tables come from `products/`) and what you may do (actions with approver, preserve-first note, procedure) |
| `systems.json` | Important systems: hostnames, exposure, stack, data, what they talk to (and whether credentials sit on the host), peer group, crown jewel, permitted actions, owner |
| `contacts.json` | Incident lead, owners, where authorised tests are registered, and `lookups`: where to ask whether work was approved or expected |
| `rules.json` | Routing rules: keywords that point to a stage, a check and an action, with their source; and the containment budget. They act alone only under a contain-on-sight floor |
| `observation_constraints.json` (optional) | How late and how completely evidence can be seen on each observation path. Not sent to the model |
| `policy.json` (optional) | Contain-on-sight floor (`off`, `host_telemetry`, `any_match`), what to do with targets the pack does not know (`contain_unless_protected`, `hold_for_lead`, `allowlist_only`), what releases a disruptive action, how long to wait for an answer, named postures, default block duration |

`check_pack` lists what is missing from an older pack. These fields drive the gates above:

| File | Fields |
|---|---|
| `tools.json`, each action | `accepted_verdicts`, `accepted_evidence` (include `identity_confirmed` for account actions), `criteria`, `stops`, `scope`, `disruption`, `undo`, `default_duration`; `"first_step": "end_sessions"` on `revoke_account` |
| `tools.json` | `alert_sources`: maps an alert source the card calls unknown |
| `systems.json`, each system | `disruption`: which `controls` entry carries out each action, or `"none"`; `do_not_disrupt`, `pre_approved`, `local_accounts`; `credential` on a `talks_to` link |
| `systems.json` | `controls` (add `last_resort` and a reason to any that should come last), `own_addresses`, and `protected`: hosts, accounts, processes or applications, with `*` wildcards |

Ending sessions is for people: Entra ID cannot sign out a cloud application. List each one you
rely on under `protected` with `"kind": "application"`, blocking `end_sessions`, and say what
stops if it is disabled.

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

### Say which products you have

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

- **Beta.** Tested on seven example sequences and a few models, not on a real intrusion.
  Thresholds and time ranges come from public incident reports and harness source code.
- **Proof depends on the model quoting a real line.** If it does not, a real attack waits at
  READY until someone checks or decides. Code can tell that the line exists, not that it was
  understood.
- Denials, unanswered calls and written replies are recognised by English phrases.
- Keyword matching in the no-model card is crude on purpose.
- The case lives in the shell session, in memory. There is no board or history across sessions.
- Full prompts, including the pasted alert, go to the provider the operator chose with `use`
  and into Event Mill's LLM interaction log.

## More

| Read | For |
|---|---|
| `examples/sequences/README.md` | Seven alert sequences with walkthroughs and answers to swap in. Start here |
| `examples/policies/README.md` | Choosing policy settings and postures |
| `examples/WORKFLOW.md` | Eight single alerts and the card each one gives, with and without proof |
| [ADR 0002](../../../docs/adr/0002-the-model-assesses-code-authorises.md), [0003](../../../docs/adr/0003-disruption-options-before-recommendations.md), [0006](../../../docs/adr/0006-a-person-in-every-turn.md) | Why it is built this way |
