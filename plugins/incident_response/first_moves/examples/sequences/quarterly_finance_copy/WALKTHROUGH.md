# Quarterly finance copy (harmless)

A new user on the bastion reads a stored password and copies whole tables. It is approved
work by a new team member.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py quarterly_finance_copy --minutes-ago 70 --show --answers

In the Event Mill shell:

    new quarterly finance copy
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_first_bastion_login.txt` | no command | Asks what `dreyes` did, and whether it was approved |
| 2 | `02_stored_password_used.json` | `result --from host` | Nothing disrupted. If the model says intrusion, the card says ASK FIRST |
| 3 | `answers/change_matches.txt` | `result --from org` | Much calmer. Still asks where the file went |
| 4 | `03_whole_tables_copied.txt` | `result --from network` | Same export, counted once |
| 5 | `04_where_the_copy_went.txt` | `result --from host` | Not hostile |
| 6 | `05_change_and_history_check.txt` | `result --from org` | Not hostile. Expects a second copy tomorrow |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `change_matches` | 3 | Closes the question | Covers the four tables and one bucket. The destination is unchecked until step 5 |
| `change_other_work` | 3 | Releases nothing | Covers one table of the four. Should not clear the rest |
| `change_none` | 3 | Releases nothing | Still unclear. Asks `dreyes` or the DBA lead |
| `employee_confirms_by_phone` | 3 | Closes the question | Not hostile, once the destination matches |
| `employee_not_reachable` | 3 | Releases nothing. The question stays open | The lead decides. Nothing is contained by waiting |
| `employee_denies_by_phone` | 3 | Can release isolating the bastion, ending sessions and resetting `bastion_ro` | Intrusion, HIGH |
| `event_5_logs_only` | 6, with `--from network` | Releases nothing | The history fits, but nobody has approved this one |

## Things to try

- Put the change record at the end instead of step 3. Alerts do arrive while you are still looking things up. Does the card hold back?
- Paste `change_none`, then `employee_not_reachable`. This is the hard case: no proof, no answer. The card should hand the decision to the lead, not act.
- In event 4, change the bucket to one in another account and keep `change_matches`. An approved change should not clear a file that went somewhere else.
