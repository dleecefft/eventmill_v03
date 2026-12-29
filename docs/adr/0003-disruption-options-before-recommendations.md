# ADR 0003: State the disruption options first, name them with D3FEND, and never lock ourselves out

- **Status:** Accepted. Partly built; see "What is built"
- **Date:** 2026-12-26
- **Applies to:** `plugins/incident_response/first_moves` and its pack
- **Related:** ADR 0002, `docs/plans/2026-12-22-first-moves-response-policy.md`,
  change log `2026-12-22-first-moves-accuracy.md`

## Context

Two live runs of one alert, a stolen firewall admin login, reached the right
verdict and still gave unsafe or impractical advice.

- The steps said to lock the firewall's admin account. That can shut the
  organisation out of its own firewall during an intrusion.
- The analyst was told to reset accounts the SOC often cannot touch. Local
  accounts on appliances are kept by subject matter experts.
- The next version put the address block after the reset, so the quickest and
  most reversible step waited for the slowest.
- Nothing asked whether a block was possible. Blocking an address does nothing
  for a SaaS service that exposes no address filter.

The tool also knew only four actions, named in its own words. Attackers using
AI change route quickly, so more than one kind of disruption is needed.

## Decision

### 1. Every system states its disruption options before anything is recommended

For each action the pack names the control that carries it out, whether the SOC
can change it, and whether it has an API, or says `none`. The model receives
these options and the card prints them first. Code drops an action that has no
control and names the alternative. If nothing is recorded, the action is shown
with what it depends on, for example a network protection device the SOC can
update.

### 2. The least disruptive, most easily reversed step goes first

An address block at layer 4 or above is the first candidate for automation,
where the traffic passes through a control the SOC can change by API. It does
not wait for a credential reset.

### 3. Actions use MITRE D3FEND names

Each action records the D3FEND techniques it carries out. Isolate, Evict and
Deceive describe what is done, and Restore describes how it is undone. An action
with no direct match says so; no match is forced.

| Action | D3FEND technique | Who decides |
|---|---|---|
| Block source address | Inbound Traffic Filtering | Can earn automation |
| Reset credential | Credential Revocation, Reissue Credential | Account owner or SME |
| Isolate host | Network Isolation | Analyst |
| Take down application | No direct match | Incident lead |
| End sessions | Session Termination, Authentication Cache Invalidation | Can earn automation |
| Block outbound traffic | Outbound Traffic Filtering | Can earn automation |
| Suspend process | Process Suspension | Analyst |
| Disable a feature or service | No direct match | Service owner |
| Rotate reachable secrets | Credential Revocation, Reissue Credential | System SME |
| Controlled burn of a segment | Network Isolation | Incident lead, never automatic |

D3FEND also lists Account Locking and Host Shutdown. Neither is offered as
routine. The first risks lockout and the second loses the evidence in memory.

D3FEND names what an action does, not when to take it. For that, each action
answers the criteria in NIST SP 800-61 Rev. 2, section 3.3.1: damage, evidence,
service availability, time and resources, effectiveness, and duration.

### 4. Response must not lock the organisation out

- A stolen account is kept: its password or key changes and its sessions end.
  Only an account the attacker created is disabled.
- An embedded account goes to its device SME or system SME. When another system stores
  it, the card names both: who runs the account's own system, and who keeps the copy.
- No policy can switch off the hard stop: an action that could lock us out goes
  to a person unless proof, gathered during preparation, shows it is safe.
- Proof older than 90 days is marked stale, not invalid, so a maintenance program
  can flag it for review.

### 5. A touched decoy is a trigger

A planted credential, file, host or session has no honest use, so a touch is
strong evidence. Code matches it, not the model. Known visitors such as
scanners, backups and our own coding agents are listed. A decoy only detects or
delays. It never acts on the attacker's machine.

### 6. For a person's account, sessions end first and the reset waits for evidence

Ending sessions costs the user one sign-in. A reset costs far more, and many of these
cases turn out harmless. So the first card ends the sessions, which buys time, and shows
the reset as a second step. Code releases the reset when the model names one of four
reasons and copies the line that shows it, and that line is in the evidence:

- the password was seen exposed;
- after the sessions ended, a new one came from a device that is not the user's;
- the user or their manager says it was not them;
- a check that could have cleared the user went against them.

One more alert is not the answer to a check, so an alert can only show that the password
was exposed. When an alert arrives instead of the answer, the card and the prompt keep the
question open. The number of alerts never releases the reset (ADR 0006, decision 7). The user signing in again
is expected and does not count. Code checks that the quoted line exists, not that the
model read it correctly.

This covers only accounts that are clearly a person's: `user@domain` or `DOMAIN\user`,
not an administrator, service, stored or application account. Those are reset without
waiting, because the damage is greater or ending sessions does not stop them. The risk
accepted: an attacker who holds the password and can pass MFA may return until the reset.
A pack switches this off by removing `first_step` from `revoke_account`.

### 7. A Conditional Access block is the third level, not the first

For accounts and applications the order is: end sessions, reset the credential, and only
then block an address through Conditional Access. Decision 2 is about a control made to be
updated, such as a firewall. A Conditional Access policy is nested JSON that also governs
other people's access: a change can break something else and is harder to undo.

The pack marks such a control with `last_resort` and the reason. Code then lists it last,
never calls it a candidate for automation, and holds the block until the analyst says the
account is dealt with (`--contained <account>`, given once its credential has changed) and
the address appears in what was seen since. Firewall blocks are unchanged.

### 8. Confidence alone never disrupts, and no label is needed for that

Isolation, takedown and resets stay READY, not advised, until one of these holds:

- The model quotes a line that shows an attacker, for a reason on a fixed list. Code
  checks that the line is in the evidence.
- When the host's own log shows an employee signing in, a line that could be their work
  is not enough. They, their manager or the owner must answer.
- The organisation chose otherwise: a system its owner pre-approved, a contain-on-sight
  floor, or a posture.

If nobody answers in time, the incident lead decides. Waiting never becomes containment.
Ending a person's server sessions also waits for that call, because it stops what is
running in them. Ending cloud sign-ins and firewall blocks do not wait. When the verdict
drops, the card lists what earlier cards advised and how to undo it.

Labels only loosen this. A tool that is safe only after everything is labelled is not
safe on the day it is installed.

### 9. The organisation decides how careful to be, for normal days and for others

There is no right setting for everyone. `policy.json` holds the settings and named
postures, such as `high_alert` or `sensitive_period`, each changing only what it lists.
A posture is chosen in the file with an end date, or for one case with `--posture`.
`check_pack` prints every setting for each posture in plain words, and says when
`unknown_target` was never decided. This is a calibration step, not a default to inherit.

## What is built

| Part | State on 2026-12-26 |
|---|---|
| Options per system, shown first, `none` enforced | Built, 0.3.2 |
| Block first, automation candidate shown | Built, 0.3.2 |
| Keep the account, SME contact, lockout warnings | Built, 0.3.1 and 0.3.2 |
| D3FEND names and NIST criteria on each action | Planned, Phase 2 |
| Six further actions, decoy trigger | Planned, Phase 2 |
| Lockout hard stop in code, stale records | Planned, Phase 2 |

## Consequences

**Gained**

- Advice an analyst can carry out, or knows whom to call for.
- A shared vocabulary. Coverage and gaps per system can be reported against a
  public framework instead of our own list.

**Costs and limits**

- More to prepare and keep current for every system.
- The demo pack's control values are examples, not claims about products.
- Options follow the system the card is about. Activity in a second system, such
  as a tenant reached through a SaaS app, is not yet considered.
- Two actions have no direct D3FEND match, and D3FEND changes between versions,
  so the pack must record the version it used.
- Evidence that decoys stop AI attackers comes mostly from a vendor's tests in
  one AWS setup, which expects better models to be harder to deceive. We rely on
  the touch as a signal, not on the decoy to stop anyone.

## Alternatives considered

- **Let the model work out what is possible.** Rejected: it cannot know which
  controls the SOC may change.
- **Disable stolen accounts by default.** Rejected: lockout.
- **Test the second admin login at the moment of action.** Rejected: too late,
  and the analyst may not have the access.
- **Treat old proof as invalid.** Rejected: it would block useful advice, and
  hide which records need review.
- **Keep our own action names only.** Rejected: harder to compare, audit or
  spot gaps.
- **Turn decoys against the attacker's machine.** Rejected: legal risk, and the
  machine may belong to another victim.

## Sources

Read 2026-12-26: D3FEND tactic pages for
[Isolate](https://d3fend.mitre.org/tactic/d3f:Isolate),
[Evict](https://d3fend.mitre.org/tactic/d3f:Evict),
[Deceive](https://d3fend.mitre.org/tactic/d3f:Deceive) and
[Restore](https://d3fend.mitre.org/tactic/d3f:Restore);
[NIST SP 800-61 Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf);
[Tracebit's agent study](https://agentic.tracebit.com/). The mapping in decision
3 was made from technique names. Check each definition when Phase 2 is built.

## Revisit when

- An action earns automation, or causes a lockout, in shadow mode.
- A real pack shows the options cannot be described per system.
- D3FEND adds a technique for disabling a service or application.
