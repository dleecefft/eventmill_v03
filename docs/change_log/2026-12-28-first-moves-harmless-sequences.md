# First Moves: two sequences that end harmless

**Why.** All five example sequences were attacks, so a tool that raised risk with every
extra alert would have looked right on all of them. In practice many investigations check
several sources and end with "nothing to do now".

**Added**, in `plugins/incident_response/first_moves/examples/sequences/`:

- `traveller_new_phone`: new country, changed sign-in method, 146 files downloaded. Ends
  with a question for the user or their manager.
- `quarterly_finance_copy`: new bastion login, stored password, whole tables copied. Ends
  with watching the second copy the next day. Its first three alerts resemble the end of
  `notebook_to_database`.
- How to judge them, in the README there. ADR 0006 has a new decision 7.
- `tests/test_harmless_sequences.py`, with scripted replies: code adds no containment
  because of the number of steps, an early alarm does not stick once the judgement drops,
  and no record states its own conclusion.

**Not changed:** the prompt, the code and the pack. Neither sequence has been run with a
model when this was written.

**Known gap.** A harmless end has no wording of its own. The banner still says CHECK NEXT,
CONTAINMENT UNCHANGED, and nothing in the card's structure holds "confirm with" or
"monitor until". Decide after the first live runs.

## Order changed on 2026-12-28 (0.4.2)

In `traveller_new_phone` the device check is now event 2, because card 1 asks for it. File
names below are the original ones. `quarterly_finance_copy` keeps its alerts first.

## After the first live run of `traveller_new_phone` (2026-12-28, 0.4.0, Gemini Helium)

It ended "not hostile, HIGH", nothing contained, one question left for the user or their
manager. In between, cards 2 and 3 said intrusion, HIGH, and advised ending sessions and a
password reset. Event 4 brought the verdict down, but no card had asked for what it holds:
whether the device was the user's own.

**Changed in the `sentinel_m365` product record**, so the model can ask:

- `DeviceDetail` and `AuthenticationDetails` on `SigninLogs`, and `Parameters` on
  `OfficeActivity`, are now sent to the model. `MfaDetail` is not: Microsoft marks it
  deprecated.
- Two example searches: is this a device the user normally uses (30 days back), and were
  inbox rules added or changed.
- A note that inbox rules are in `OfficeActivity`, not `AuditLogs`.

**Not changed, waiting for `quarterly_finance_copy`:** the harmless explanation dropped out
after card 1 (partly addressed the same day, see
`2026-12-28-first-moves-two-step-reset.md`); rule R9 still asks for mailbox rules in a
question that is answered from `AuditLogs`.
