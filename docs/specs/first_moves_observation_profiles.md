# First Moves observation profiles

Status: capture built in First Moves 0.3.3 (2026-12-28). Nothing consumes the
profiles yet.

An event happening does not mean an analyst or a check can see it. Records are
generated, collected, indexed, evaluated and delivered, each with its own delay.
The optional pack file `observation_constraints.json` records what is known about
that, one profile per **observation path**: a source and the place where a check
can query its evidence. A product name alone is not a path.

## Fields

Only `schema_version` (1) and each `profile_id` are required.

| Field | Meaning |
|---|---|
| `profile_id` | Stable, unique name |
| `example` | `true` marks a shipped example with invented values |
| `source` | What produces the records |
| `query_destination` | `tool_id` (from `query_tools`) and `dataset` |
| `system_ids`, `scope` | What it covers, and what it does not |
| `logging_status` | `enabled`, `disabled` or `unknown` |
| `coverage_notes` | Missing event types, partial coverage |
| `timing` | Delays, below |
| `operating_conditions` | List: schedules, buffering, outages, access, retention |
| `owner_contact` | Key under `owners` in `contacts.json`; a team or route is fine |
| `evidence_reference`, `reviewed_at` | Where the facts came from, and when checked |

| `current_setting` | Free-form object: today's interval, who chose it, when and why |
| `options` | List, today's first: `option_id`, `label`, `event_to_queryable_seconds` (a total), `relative_cost` (today is 1.0), `basis` |

| `timing` key | From | To |
|---|---|---|
| `event_generation` | Activity | The source writes a record |
| `collection` | Record written | The collector has it |
| `query_visibility` | Collector has it | A query at `query_destination` returns it |
| `detection_evaluation` | Evidence available | An alert is created, scheduled windows included |
| `delivery` | Alert created | It reaches the analyst or automation |
| `event_to_queryable` | Activity | Queryable: a total |
| `event_to_alert_delivered` | Activity | Alert delivered: a total |

Each holds `planning_seconds` (a number, or `null` for unknown), `basis`
(`measured`, `documented`, `estimated`, `unknown`), and optional `qualifier`
("95th percentile", "service target") and `notes`. A planning figure is not a
maximum.

Beside `profiles`, two optional top-level fields say what the delay costs:

| Field | Meaning |
|---|---|
| `check_and_act_seconds` | Time to run the check and act once evidence is visible |
| `response_needs` | List: `need_id`, `profile_id`, `signal`, `harm`, `seconds_available` between them, `basis` (`reported`, `measured`, `assumed`), `sequence` |

`observations.response_gap(pack)` counts the needs each option leaves time for:
`event_to_queryable_seconds` plus `check_and_act_seconds` must be less than
`seconds_available`. It reports each path, the total, and the total without assumed
timing. An unknown delay is never counted as in time. Samples are left out once the
pack has a profile of its own. Worked example:
`plugins/incident_response/first_moves/pack/observation_constraints.README.md`.

**Do not add stages together.** They are not one serial pipeline: an endpoint can
raise an alert before its raw evidence reaches the SIEM. Totals already contain
the stages, and percentiles do not add.

## Reading them

```python
from plugins.incident_response.first_moves import observations
observations.profiles(pack)   # pack from card.load_pack(folder)
```

Or run `check_pack` and read `observation_profiles` in the result. Every field is
present, unknown is `None`, and the owner is resolved. An invalid value reads as
unknown and is reported. A file that cannot be read never blocks a card.

## On the card (0.3.4)

`observations.annotate` runs after the card is final and adds `observation` to
`fastest_check`:

| `state` | Meaning |
|---|---|
| `too_early` | The latest event in the evidence is not due yet; `not_before` says when |
| `behind` | It is due, but the newest activity is still on its way |
| `logging_off` | The path's logging is disabled |
| `unknown` | No profile for this path, or nobody has timed it |

It also carries `delay_seconds`, `basis`, `example` and the `text` shown. The path is
matched on the check's tool and system; where several fit, the slowest is used. If a
result comes back before `not_before`, the next card says it proves nothing. None of
this reaches the model.

## Contract for a future check designer (not built)

A tool that designs automated checks must:

- Find the path each check depends on and read its profile. Two tools watching
  the same activity can have different delays.
- Keep apart when a query can **run** and when its evidence is expected to be
  **there**. A fast API does not mean fresh data.
- Use known timing to propose first checks, rechecks, lookback and escalation, and
  state its assumptions. Never invent a polling interval or a missing fact.
- Treat an empty result as **inconclusive** while evidence may be pending, logging
  is incomplete or coverage is unknown. Even after the expected delay, no matches
  does not prove the data complete or the attack absent.
- Prefer a faster path where one exists and is allowed. Never hold back an
  authorised, independently justified response to wait for slower evidence.
- Say when evidence would arrive after the harm. Faster assessment cannot recover
  that time; look for earlier signals or prevention.
- Produce a draft for people to review, with prerequisites and how to verify it.
  Profiles grant no right to act and do not prove automation safe.

Example: a two-minute check on data that takes about five minutes to become
queryable cannot say recent activity is absent. The designer could propose an
earlier direct check, a later recheck, or state the limit.
