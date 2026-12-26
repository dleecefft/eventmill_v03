# First Moves 0.3.0: phase 1, accuracy

Plan: `docs/plans/2026-12-22-first-moves-response-policy.md`. Phases 2 and 3 are not built.

## What changed

- **Targets.** A system ID, hostname or full domain name in any case is one target. Before, `LEDGER-01` got past the protection on `ledger-01`. One host of a multi-host system no longer stands for all of them.
- **Alert source.** Read from top-level fields or the first 12 lines, whole words only. No label, or labels that conflict, means unknown, never EDR. Host monitors (Falco, Wazuh file checks) and Linux login logs with an accepted login count as host evidence. Sites map their own under `alert_sources`.
- **Check results.** `result --from host|identity|network` says where the evidence came from. Without it, or when the check did not run, nothing is unlocked.
- **Revoke.** One key, role, session or account, found in the evidence or listed as `credential` in `systems.json`. Otherwise finding it becomes the next check.
- **Sign-ins.** New evidence type `identity_confirmed`, for a completed sign-in or admin change in a structured result field. It supports revoking that account only, never isolating.
- **Block.** One external address the evidence identifies as the source. Addresses we called, private addresses and `own_addresses` are refused.
- **Replies.** Wrong types are dropped, and a reply without a verdict is sent back once, then rejected. "Restore" in a reason no longer cancels an isolation.
- **No model.** The banner is NO ASSESSMENT, ESCALATE, with who to call. Checks meant to clear an alert no longer read as if meeting the threshold confirmed it.

## 0.3.1, 2026-12-26: advice that cannot lock you out

A live Helium run of alert 01 on v03 gave the right decision, but the steps for `netadmin` began "Lock the account". Following them on a firewall admin during an intrusion can lock the organisation out of its own firewall.

- `revoke_account` keeps its ID but now means: confirm an alternate admin account with its owner, change the password or key, end the sessions, keep the account. Disabling is only for an account the attacker created.
- Embedded accounts, meaning local to an appliance or stored in a system's settings, say CONFIRM WITH DEVICE SME (SYSTEM SME when it is not an appliance) about rotation options and alternate admin accounts. SOC analysts often cannot reset them, and SMEs maintain them. The contact is the system's `owner`. Firewalls, hypervisors, controllers and backup servers count as appliances; `local_accounts` on a system overrides that.
- A LOCKOUT RISK line marks administrators, and credentials another system stores. Model wording that says to disable, lock or delete an account is flagged on the card.
- Isolating and blocking steps now begin with "is this your own way in?".
- `check_pack` flags an own pack whose account steps start with lock, disable, delete, suspend or remove.

Found in the same review:

- A credential named in `systems.json` was called "not in prep", and the two stricter `unknown_target` policies would have held it back.
- DO NOT lines now appear for a protected target in the alert, even if nobody proposed the action.
- A query that looks back from now and misses the alert is flagged. An empty result from it proves nothing. Times without a zone are read as UTC. The warning says to disregard it for test alerts, which carry old dates.
- The block criteria now cover an intruder's own address, not only attack signatures.

The prompt changed for lockout, stolen configurations, ordering and time windows. No model has been called with it.

## 0.3.2, 2026-12-26: disruption options come before the recommendation

The second live run of alert 01 put the block after the password reset. The reset may wait for an SME, and the block is the most easily reversed step. The tool also never asked whether a block was possible: an IP block does nothing for a SaaS service that exposes no IP filter.

- `systems.json` has `controls` (where a disruption is made, its layer, whether the SOC can change it, whether it has an API) and a `disruption` entry per system naming the control for every action, or `"none"`.
- The model receives the options of the systems the alert names, and the card prints them before recommending. Code drops an action with no control and names the alternative, usually the account.
- Not recorded, or a system outside the pack: the action stays, with what it DEPENDS ON.
- The block goes first and never waits for a reset. On a network device it adds: check the block is still there after the reset.
- A block through a control the SOC can change and automate is shown as a candidate for automation. Nothing is executed.
- Fixed search times are flagged when the alert's own times carry no zone. Repeated steps print once.

Alert 07 changes: its block is now NOT POSSIBLE, because the demo backup provider is SaaS. Demo control values are examples, not claims about those products. No model has been called with the new prompt.

Decisions behind this are recorded in `docs/adr/0002-the-model-assesses-code-authorises.md` and `docs/adr/0003-disruption-options-before-recommendations.md`.

## Behaviour to expect

- An alert with no source label (`unknown_host_alert.txt`) no longer justifies isolating.
- An LLM gateway log is not host evidence (alert 17). Change it in `alert_sources` if yours is.
- `--from host` counts for one card only.

## Own packs

An older pack still loads. Until it is updated, sign-ins cannot justify a revoke and linked credentials cannot be named. Run `check_pack` for the list: `identity_confirmed` on the revoke action, `credential` on each link with `credentials_on_host`, and optionally `alert_sources` and `own_addresses`.

## Verified

Each fix started as a failing test in `tests/test_accuracy.py` (79 failed before the change). The 20 Gemini Helium replies recorded that day are replayed from `tests/recorded_helium_cards.json`.

## Not run

No model was called. The prompt changed too, so live replies may differ from the recorded ones.
