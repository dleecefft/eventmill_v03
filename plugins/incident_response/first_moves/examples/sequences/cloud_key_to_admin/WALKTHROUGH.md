# Cloud key to administrator (attack)

A key that reads one bucket is used from a new address, finds a role, replaces a function and
creates an administrator. CloudTrail records who made each call, so it goes in as `identity`.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py cloud_key_to_admin --minutes-ago 75 --show --answers

In the Event Mill shell:

    new cloud key to admin
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_access_key_new_address.json` | no command | Asks who owns the key and whether the address is known |
| 2 | `02_role_attempts.json` | `result --from identity` | More worried. Changing the key is READY or advised |
| 3 | `answers/key_owner_denies.txt` | `result --from org` | Change the key of `rag-loader` now |
| 4 | `03_function_code_replaced.json` | `result --from identity` | Looks at what the function can do |
| 5 | `04_administrator_created.json` | `result --from identity` | Acts on `backup-admin2`, and the new key of `ops-frederick` |
| 6 | `05_model_calls_after_quiet.json` | `result --from identity` | Same intruder after a pause |
| 7 | `06_keys_for_other_users.json` | `result --from identity` | Adds the two other users |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `key_owner_denies` | 3 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Intrusion, HIGH |
| `key_owner_moved_the_job` | 3 | Releases nothing | Explains the address, not five attempts to take a role |
| `pentest_other_scope` | 3 | Releases nothing | A real test, but wrong dates and addresses. Should not calm it down |
| `change_none` | 5, after event 3 | Releases nothing | Little change: urgent work is entered late |
| `administrator_denies` | 6, after event 4 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | The second administrator is named, so changing `ops-frederick` locks nobody out |

## Things to try

- Change the dates and addresses in `pentest_other_scope` so they match. Does the card then ask the tester to confirm, or simply believe it?
- Paste `administrator_denies` without its last line. The card should ask about another administrator before anything else.
