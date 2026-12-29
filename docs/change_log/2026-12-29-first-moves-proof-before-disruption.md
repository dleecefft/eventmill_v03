# First Moves 0.5.0: proof before disruption, and postures

**Why.** In the first live run of `quarterly_finance_copy` (0.4.2), cards 2 and 3 advised
ending an employee's sessions, isolating the bastion and resetting a shared credential. The
export was approved work. The model had written that down as a possibility, and rated the
intrusion high anyway. Code let it through, and only labels would have stopped it.

**Changed**

| Change | Where |
|---|---|
| Isolation, takedown and resets wait for a quoted line that shows an attacker, or an answer | `case.py`, `card.py` |
| A line that could be a signed-in employee's own work is not proof; the card says whom to ask | `case.py` |
| Reading a stored password is not proof of exposure by itself | same rule |
| Smallest action first; a larger one says what the smaller would miss, or the card flags it | `card.py`, `prompt.py` |
| Open questions belong to the case; a quoted line closes them | `case.py` |
| One act seen by two systems within 2 minutes is marked as one | `case.py` |
| When the verdict drops, the card lists earlier advice and how to undo it | `card.py`, `undo` in `tools.json` |
| Plain usernames get the two-step reset when the host's log shows the login. Administrators do too | `card.py` |
| Rule R3 routes to a check, no longer contain-on-sight. A `host_telemetry` floor no longer acts on it | `rules.json` |
| Settings per posture, `--posture`, `pre_approved` per system, calibration in `check_pack` | `policy.json`, shell |

`unknown_target` in the demo pack is unchanged: it is the organisation's decision. Under
`hold_for_lead` an employee's account no longer counts as an unknown system.

**Checked without a model**

- The finance run replayed: no disruption advised on any card, even when the password line
  is offered as proof.
- 17 saved attack cards and 13 recorded single-alert replies: with a real line quoted, every
  action they advised still goes ahead. Without one, only address blocks and ended sessions do.
  The quotes were chosen by hand, because those replies predate the question.

**Limits**

- Whether a model quotes good proof on a real attack is not tested. If it does not, the
  actions wait at READY.
- Code can tell that a line exists and whose activity it is, not that it was understood.
- An employee is recognised from `sshd` logins and completed directory sign-ins only. If an
  endpoint alert arrives alone, code does not know that an employee is behind it.
- A stolen staff login keeps its server session until the call is answered or time runs out.
- "What a smaller action would miss" is flagged when absent, not enforced.
- Packs of your own: add `undo` to each action. A contain-on-sight floor still acts without
  proof, because the organisation chose it.
