# ADR 0004: Record when evidence can be seen, and count the responses that delay costs

- **Status:** Accepted. Capture built in First Moves 0.3.3, shown on the card in 0.3.4.
  Use by automation is planned
- **Date:** 2026-12-28
- **Applies to:** `plugins/incident_response/first_moves`, its pack, and
  `scripts/refresh_alert_times.py`
- **Related:** ADR 0002, ADR 0003,
  `docs/specs/first_moves_observation_profiles.md`,
  `docs/plans/2026-12-22-first-moves-response-policy.md`,
  change log `2026-12-28-first-moves-observation-delays.md`

## Context

An event happening does not mean anyone can see it. Records are written, collected,
indexed, evaluated and delivered, each with a delay. First Moves had no place to
record that, so a check run too early would find nothing and look like good news.

Collection intervals are often old habits. Fifteen minutes was good enough for daily
review about ten years ago and has stayed. The debate then stalls between leaving it
alone and paying for real time, while a setting in between may cost little more and
make many automated checks useful. This is a common problem in detection engineering
and is rarely written down.

A review also found our own samples making the mistake. The time script released a
summary 91 seconds before its evidence window closed. Five of 26 records were early.

## Decision

1. **Event time and visible time are two facts.** Sample records keep their event
   times, and separate metadata says when each becomes available. A record is never
   released before its evidence ends.
2. **Record delay per observation path.** A path is a source and the place a check
   queries it. Two tools watching the same activity can have different delays.
3. **Unknown is never zero.** Every figure says whether it is measured, documented,
   estimated or unknown. A planning figure is not a maximum. Stages are not added
   together.
4. **Missing facts never block advice.** Gaps are advisory. A broken profile file is
   reported and the card still works, because nothing on the card depends on it.
5. **Profiles stay out of the prompt for now.** They must not lengthen every call, or
   suggest that the model enforces them.
6. **Code counts what the delay costs.** For each collection option it counts the
   responses that leave time to check and act. Totals with and without assumed attack
   timings are both shown. Invented samples are labelled, and drop out once a pack
   has a complete profile of its own.
7. **An empty result is inconclusive** while evidence may still be on its way, logging
   is incomplete or coverage is unknown. This binds any future check designer.
8. **The card warns, and decides nothing with it.** Code adds the delay to the check
   after every decision on the card is made. If the alert's events are not due yet it
   says so and when to run the check again. A slow path never holds back an action.

## Consequences

**Gained**

- A list of what to fix first, by path, that an owner can read.
- An argument for changing an interval that rests on lost responses, not technology.
- It shows where faster logs do not help and prevention is needed.

**Costs and limits**

- Someone has to ask the log owners and measure. Until then the numbers are samples.
- In the sample, 5-minute collection unlocks 7 of 16 stalled responses. With published
  timings only it is 2 of 8. The delays and costs are invented.
- Seen in time is not stopped in time. The count assumes a detection exists, works and
  has an approved action.
- The warning uses the delay recorded for the path. If that is wrong, so is the time.
- An alert whose times carry no time zone gets the delay but no "too early" warning.

## Alternatives considered

- **One delay per product.** Rejected: the same product can be queried by a fast and a
  slow route.
- **Add the stages up.** Rejected: they overlap, and percentiles do not add.
- **Guess vendor delays as defaults.** Rejected: a guess would be read as a fact.
- **Require complete profiles.** Rejected: it would delay help until paperwork is done.
- **Send profiles to the model now.** Deferred until code uses them.
- **Quote one headline percentage.** Rejected: more than half of the gain in the sample
  rests on assumed timings.

## Revisit when

- A team has measured at least one real path.
- An action is proposed for automation (ADR 0002, decision 5).
- Analysts read an early empty result as good news despite the warning. The prompt
  decision (5) is then reopened. It was kept in 0.3.4: code can do this alone.
