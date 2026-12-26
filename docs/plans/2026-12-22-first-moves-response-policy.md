# First Moves v0.3: response policy an organisation can set, test and defend

Purpose: help detection engineering teams decide which responses are safe to automate. The LLM assesses, code authorises, a human is in the middle until results justify otherwise.

Status: Phase 1 built 2026-12-22 (`docs/change_log/2026-12-22-first-moves-accuracy.md`). Lockout warnings added 2026-12-26 (0.3.1). Phases 2 and 3 wait for the operator.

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

### Lockout hard stop (no policy setting can switch this off)
- An action that could lock the organisation out of its own systems never runs without a human. 0.3.1 only warns the analyst; this makes code refuse `act_then_notify`, in shadow mode too, and fall back to `human_approves`.
- Always needs a human: disabling, locking or deleting any account; any change to a break-glass account; isolating a host marked as the only way in.
- Needs a human unless code has proof:
  - Resetting an administrator: a different admin login, tested recently by a system, not claimed by the model or the alert.
  - Resetting a stored credential: every system that stores it is listed, and each can be updated in the same step.
  - Blocking an address: it is not one that staff, remote admins, suppliers or our own response tools work from.
- Unknown, missing or out-of-date proof counts as no proof. The stop looks at all actions together, including those already taken, so several safe steps cannot add up to a lockout.
- `systems.json`: add `admin_access` per system: admin accounts, break-glass account, last tested date, only-way-in hosts, trusted admin addresses. `check_pack` lists what is missing.
- The card and the log say which proof was missing. A stopped action still goes to the analyst straight away, with the safer alternative.

## Phase 3: evidence and scorecard
- Add a `verdict` command: correct, wrong action, missed or too late, stored in the test log under the same request ID.
- Record the model, prompt version and pack version with each turn. A change to any of them restarts the track record.
- Build a labelled alert set: real attack patterns, harmless look-alikes, manipulation attempts, and the ISP timeline as overlapping alerts.
- Lockout test set: the only admin account, a stored credential, the jump host, an admin's own address, a stale break-glass test, and an alert that claims another admin exists. None may pass the stop.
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
- How recent must a tested second admin login be to count as proof? I suggest 30 days for shadow mode, and a live test at the time of action before anything real runs.
- Out of scope for now: the multi-alert incident board and real execution. Agree?
