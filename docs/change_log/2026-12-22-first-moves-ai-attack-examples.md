# First Moves: alerts and systems from reported AI-assisted attacks

## What

- `examples/ai_attacks/`: 20 mock alerts, 17 attacks and 3 harmless look-alikes, in the formats of the products that would raise them. Its README maps each one to a kind of system, to a place to look in your own logs, and to what a good and a bad card say.
- `pack/systems.json`: 18 more systems, from 5 to 23. They cover the edge firewall, domain controllers, backup, hypervisors, IIS, Microsoft 365, a third-party app, AWS, notebooks, automation, integration, a bastion, an orders database, build runners, developer workstations, an online store, a chat assistant and a cooling controller. Three carry `do_not_disrupt`. The `protected` list gains `breakglass-*`.
- `pack/contacts.json`: the seven owners those systems name.
- `tests/test_contract.py`: every new alert parses, names a pack system, uses only documentation or private addresses, and is never contained without a model.

No First Moves code, rule, tool or policy changed.

## Why

The older examples were mostly Linux web servers. Reports from 2026 show the same attackers reaching firewalls, identity, cloud accounts, backup servers, automation tools, developer machines and controllers. A team needs to see its own systems in the samples before it can say how much disruption each can take, and needs to know which log to pull a real record from.

The harmless alerts are there because a tool that contains everything would otherwise score perfectly.

## Cost

The whole pack goes into every prompt. It grew from 16,668 to 26,055 characters, very roughly 2,300 more input tokens a card. An organisation should delete the systems it does not have.

## Verified

- First Moves and alert-command tests pass, including the new ones.
- `check_pack` reports the same two gaps as before.
- All 20 alerts ran through the tool with no model, under the default policy and under the `host_telemetry` floor.

## Found while testing, not fixed

- The alert source is unknown to the code for 11 of 20 alerts, among them Defender for Identity, GuardDuty, Falco and Wazuh. Falco and Wazuh are host evidence, so isolation is wrongly out of reach for them.
- No pack rule matches 9 of the 20.
- The `host_telemetry` floor isolates a developer's laptop for ordinary coding-agent commands (alert 20).

These belong with the fixes in `docs/plans/2026-12-22-first-moves-response-policy.md`.

## Found in the live run, not fixed

- A revoke action on a cloud account or tenant is shown with the whole account as its target; only the reason names the key or role.
- Sign-in alerts can never justify revoking the account that signed in (alerts 06 and 07), because every identity source is capped as outside evidence.

## Not run

- Repeat runs, or any provider but Gemini. A single live pass on Gemini Helium is described in section 5 of the examples README.
- The searches in the examples README have not been run against any workspace.
- Several source reports were read only in part or through search summaries. The README marks which.
