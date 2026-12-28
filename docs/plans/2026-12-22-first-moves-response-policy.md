# First Moves v0.3: response policy an organisation can set, test and defend

Purpose: help detection engineering teams decide which responses are safe to automate. The LLM assesses, code authorises, a human is in the middle until results justify otherwise.

Status: Phase 1 built 2026-12-22 (`docs/change_log/2026-12-22-first-moves-accuracy.md`). Lockout warnings added 2026-12-26 (0.3.1). Disruption options added 2026-12-26 (0.3.2). Observation delay capture added 2026-12-28 (0.3.3). `end_sessions`, the delay on the card and model usage added 2026-12-28 (0.3.4). Product records and tools per system added 2026-12-28 (0.4.0). Decisions: ADR 0002 to 0006. Phases 2 and 3 wait for the operator.

## Phase 1: accuracy fixes (no policy setting can switch these off)
- Resolve every target (system ID, hostname, full domain name, any case) to one system before the protection, permitted-action and peer-group checks.
- Read the alert source from structured or leading fields only. Match whole words, so "Central" is not "entra". Conflicting or missing labels mean "unknown", never EDR.
- A pasted check result unlocks host evidence only if the analyst says it came from the host, e.g. `result --from host`. "Could not run it" unlocks nothing.
- Block only an external address identified as the source.
- Malformed model replies are repaired or rejected, never a crash. The word "restore" in a reason no longer cancels an isolation.
- No usable model reply: show "no assessment, escalate" plus the routed check, with the all-clear and confirm meanings the right way round.

### Added from the 20-alert live run (2026-12-22)
- **Revoke names too much** (08, 10, 12, 13, 14, 17: the target was the whole AWS account, on 12 also the Microsoft 365 tenant).
  - Cause: the code accepts a system ID such as `aws_prod` as a revoke target.
  - Fix: a revoke must name one key, role, session or account found in the evidence or linked in `systems.json`. If only the system is known, the card says "find the credential first" and makes that the next check.
- **Isolation refused because the source was not recognised** (10, 11, 15, 17).
  - Cause: the source list is fixed in code. Anything else is capped at network evidence, and isolation needs host evidence.
  - Fix: recognise host syscall monitors and host login logs, and let each site map its own log sources to an evidence type in the pack. An unmapped source stays capped, and the card says which source to map.
  - The stricter source reading above ships with this fix; alone, it would refuse more isolations.
- **Sign-in alerts can never justify a revoke** (06, 07).
  - Cause: every identity alert is rated as something an outsider can influence, and revoke does not accept that.
  - Fix: a new evidence type, `identity_confirmed`, for a completed sign-in or admin change, read from the alert's structured result fields. It can support a revoke, never a host isolation. Failed or blocked sign-ins stay as they are.
  - High confidence, a named account and the protected list still apply.

## Phase 2: tolerance and per-action policy
- `systems.json`: add `response_tolerance` per system and action: `autonomy` (`never`, `recommend`, `human_approves`, `act_then_notify`), `max_outage_minutes`, `cost_if_wrong`, `cost_if_delayed`, `signed_off_by`.
- `policy.json`: the contain-on-sight floor becomes per action, so "no regrets" edge blocking does not also mean host isolation. Default stays `off`; old single-value files still load.
- Any setting looser than the default needs an owner, reason and review date. `check_pack` states the risk in plain words, and the card shows whose policy caused the action.
- First Moves still executes nothing. `act_then_notify` is recorded as "would have acted" (shadow mode).

### Disruption options (description built in 0.3.2)
- Every system states its disruption options before anything is recommended: which control carries out each action, or that it is not possible.
- First candidate for automated response: blocking one external address at layer 4 or above, because it is the easiest to reverse. All of these must hold:
  - The attacked system's traffic passes through that control, the SOC can change its policy, and it has an API.
  - The block carries an expiry and a tested removal, and passes the lockout hard stop below.
- Where no such control exists, as with most SaaS services, the option is at the account, and stays with a human until that has its own track record.
- `not recorded` never runs automatically. Autonomy is set per control as well as per system and action.

### Six more actions (D3FEND technique in brackets)
- `end_sessions` (built in 0.3.4 as a recommendation) [Session Termination, Authentication Cache Invalidation]: ends sessions and tokens, leaves the password alone. Can earn automation, except for embedded and break-glass accounts.
- `block_outbound` [Outbound Traffic Filtering]: stops one host reaching the internet or a named destination. Can earn automation where the host's normal outbound traffic is recorded.
- `suspend_process` [Process Suspension]: pauses one process and keeps its memory. Starts at recommend; needs evidence from the host.
- `disable_feature` [no direct match]: turns off one feature, plugin or service. The service owner decides. It closes the way in but does not remove an attacker already inside, and the card says so.
- `rotate_reachable_secrets` [Credential Revocation, Reissue Credential]: replaces the secrets the foothold can read, listed from `systems.json`. The system SME decides.
- `controlled_burn` [Network Isolation]: cuts a prepared segment, site link, account or trust to save the rest. The incident lead decides; never automatic. Each one is written in advance: boundary, what stops, who can order it, trigger, how to restore, and proof that responders keep access.
- Each action, old and new, records its `d3fend` techniques and NIST's containment criteria: damage prevented, evidence kept or lost, service impact, time needed, full or partial, and duration.
- Each action also names how it is undone, using the D3FEND Restore tactic. An action with no tested undo cannot be automated.
- Shutting down a host is not offered as routine: it loses memory. The card prefers isolate or pause, and leaves shutdown to the incident lead when damage is under way.
- Every system states a control for the six, or `none`. All six pass through the lockout hard stop.

### Decoy trigger [Decoy User Credential, File, Network Resource, Session Token]
- `systems.json`: add `decoys`: name, kind, where it is planted, what touching it proves, and who may touch it (scanner, backup, our own coding agents).
- Code, not the model, matches a decoy in the alert. A touch by anyone not on that list counts as strong evidence, whatever the alert's severity.
- What it can justify depends on the decoy. A used credential: end its sessions and block the source. A file read reported by the host's own monitor: host evidence. It never justifies a burn on its own.
- An attacker may touch decoys on purpose to make us block ourselves, so the lockout hard stop, expiry and hourly cap still apply.
- Decoys are planted during preparation. Their names are never sent to the model or printed on a card that leaves the SOC.
- No hacking back: a decoy detects or delays, and never runs anything on the attacker's machine.

### Observation delay (capture built in 0.3.3, ADR 0004)
- Built: each path can record how late its evidence arrives, and `check_pack` counts the responses each collection interval leaves time for. 
- Built in 0.3.4: beside each check, the card shows the known delay for that path. If the check would run before the evidence can arrive, it says "too early, an empty result proves nothing" and gives a time to run it again. Code does this, not the model.
- If the delay is unknown, the card says so. It never assumes zero.
- A slow path never holds back an action that other evidence already justifies.
- An action can only be automated on a path whose delay has been measured and leaves time to act. An estimated or unknown delay keeps a human in the loop.
- An empty result never releases containment or closes an alert automatically.
- Fix first: measure each path, then shorten the intervals that unlock the most responses, then stream only where the harm is serious. Where even streaming is too slow, use prevention.

### Lockout hard stop (no policy setting can switch this off)
- An action that could lock the organisation out of its own systems never runs without a human. 0.3.1 only warns the analyst; this makes code refuse `act_then_notify`, in shadow mode too, and fall back to `human_approves`.
- Always needs a human: disabling, locking or deleting any account; any change to a break-glass account; any change to an embedded account (local to an appliance, or stored in a system's settings), which the device or system SME confirms; isolating a host marked as the only way in.
- Needs a human unless code has proof:
  - Resetting any other administrator: its owner has recorded an alternate admin account during preparation, with a date. A claim by the model or the alert does not count.
  - Blocking an address: it is not one that staff, remote admins, suppliers or our own response tools work from.
- Proof is gathered during preparation, never at the moment of action: a live test then is too late, and the analyst may not have the access.
- Unknown or missing proof counts as no proof. Proof older than 90 days is marked `stale`, not invalid: it is still used, and the card shows its date and says to confirm it. The stop looks at all actions together, including those already taken, so several safe steps cannot add up to a lockout.
- `systems.json`: add `admin_access` per system: device or system SME, embedded accounts and their rotation options, alternate admin accounts, break-glass account, date the SME last confirmed them, only-way-in hosts, trusted admin addresses. `check_pack` lists what is missing and what is stale.
- Maintenance: `check_pack` also returns the stale records as data (system, record, SME contact, date last confirmed, days overdue), so a scheduled program can review them and flag each to its SME. The program only flags; the date changes when the SME confirms. An admin or device change marks the record stale straight away.
- The card and the log say which proof was missing. A stopped action still goes to the analyst straight away, with the safer alternative.

## Phase 3: evidence and scorecard
- Add a `verdict` command: correct, wrong action, missed or too late, stored in the test log under the same request ID.
- Record the model, prompt version and pack version with each turn. A change to any of them restarts the track record.
- Build a labelled alert set: real attack patterns, harmless look-alikes, manipulation attempts, and the ISP timeline as overlapping alerts.
- Lockout test set: the only admin account, a stored credential, the jump host, an admin's own address, an appliance's local account, and an alert that claims another admin exists. None may pass the stop. A stale record is tested separately: it is used, marked stale and listed for review.
- Decoy test set: a real touch, our scanner, our backup job, our own coding agent, and an attacker touching a decoy from an address we depend on.
- Record two times for every reviewed alert: when it happened and when it could be seen. Score "seen too late to act" on its own line, apart from wrong answers, so slow logs are not blamed on the model.
- Late evidence test set: an empty result that arrives too early, alerts that arrive out of order, and a path with an unknown delay.
- Report the response gap with measured and assumed timings kept apart.
- Report which D3FEND techniques the pack covers for each system, and which it cannot do.
- Score "would have locked us out" on its own line, apart from other wrong actions.
- Scorecard by system, action and alert type: how often "high" was right, wrong actions, misses, time and cost.
- Policy comparison: replay saved model replies through two policies and report the differences, with no new paid calls.

## Promotion rule (draft, for your comment)
- Promote one system type + action + alert type at a time: recommend, then shadow, then act-then-notify.
- Reversible actions only, with an expiry, a rollback and an hourly cap. The owner signs; the LLM never promotes itself.
- Rule of thumb: 0 wrong in 300 independent, representative cases suggests an error rate below about 1%.
- One lockout, real or in shadow mode, sends that action back to recommend for every system, whatever its track record, until the owner signs again.

## Checks
- Each bug found on 2026-12-22 becomes a failing test first. Alerts 06 to 08, 10 to 15 and 17 are replayed from saved or scripted model replies, and harmless alerts 18 to 20 must still contain nothing. Then the full `pytest`, schema validation, and docs and change log updates.
- Paid model runs only after you approve the number of calls. No commits unless you ask.

## Your decisions
- Should an action missing from `permitted_actions` be withheld by default? Today it is recommended with a note. I suggest withholding it.
- Is 300 clean cases the right bar for host isolation, and what lower bar suits a 24-hour edge block?
- Alert 17 came from an LLM gateway log. Should that count as host evidence and allow isolation? I suggest no: revoke the role, and check the host first.
- May an automatic action rely on a stale record? I suggest no: stale is fine for advising an analyst, but the action goes to a human first.
- Decided 2026-12-28: `end_sessions` first, then the observation delay on the card. Both built in 0.3.4.
- Which action comes next? I suggest `block_outbound`: it is easy to undo and cuts a route a source block misses.
- Which path do you want to measure first? I suggest firewall to SIEM, because the live test alert depends on it.
- Out of scope for now: the multi-alert incident board and real execution. Agree?
