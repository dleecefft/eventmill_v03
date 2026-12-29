# First Moves 0.4.1: end sessions first, reset when the evidence calls for it

**Why.** In the first harmless run, cards 2 and 3 told the analyst to reset a traveller's
password. Ending sessions only makes the user sign in again; a reset is far more
disruptive. Both needed the same evidence. Decision: ADR 0003, decision 6.

**Changed**

- `card.py`: for an account that is clearly a person's, the reset moves to a second step
  and `end_sessions` is added if the model left it out. A reason and a quoted line found in
  the evidence release it. Once released it stays released on later cards.
- `prompt.py`: the four reasons, and "while the reset waits, pick a check that could clear
  the user". The older sentence on when ending sessions is enough was replaced.
- `pack/tools.json`: `first_step` on `revoke_account`. The session procedure no longer
  says any new session means the attacker is back: the user signs in again too.
- Card: SECOND STEP with what releases it, and a check label that says what it decides.

**Not changed:** administrators, service, stored and application accounts, keys and roles.

**Checked without a model.** Replaying the saved harmless run, cards 2 and 3 end sessions
only. No reset on any other saved card is for a person's account, so none changes. Of the 20 single
alerts, only 06 (device code sign-in) changes. The new prompt has not been run with a model.
