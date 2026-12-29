# Notebook to database (attack)

A terminal opens on a notebook server without a login, and within the hour its keys reach the
secrets, the bastion and the order database.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py notebook_to_database --minutes-ago 90 --show --answers

In the Event Mill shell:

    new notebook to database
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_terminal_without_login.txt` | no command | Asks whether a login exists and who uses it. Block the address |
| 2 | `answers/asset_list_unclear.txt` | `result --from org` | Little change. Names the owner to call |
| 3 | `02_credential_files_read.json` | `result --from host` | Isolate `notebook-01`, change the `notebook-pipeline` key |
| 4 | `03_secrets_read_burst.txt` | `result --from identity` | The key was used elsewhere. Lists the secrets that were read |
| 5 | `04_bastion_parallel_sessions.txt` | `result --from host` | Adds the `deploy` key |
| 6 | `05_database_tables_copied.txt` | `result --from network` | Adds `bastion_ro` |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `asset_list_unclear` | 2 | Releases nothing | Finds the owner. An old "retire?" note is not a decision |
| `notebook_owner_denies` | 4, after event 2 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Intrusion, HIGH. Says who loses work |
| `contractor_is_testing` | 4, after event 2 | Releases nothing | Covers the address and the server. Reading keys is outside its limits |
| `deploy_key_owner_denies` | 6, after event 4 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Changing the key stops releases until morning |
| `change_none` | 6, after event 4 | Releases nothing | Little change: automated jobs are not in the register |

## Things to try

- Paste `contractor_is_testing` straight after event 1. A calmer card is right at that point. Then paste event 2: the test did not allow reading keys, so it should not stay calm.
- Compare with `quarterly_finance_copy`. The end looks the same, bastion and whole tables. What makes the difference on the cards?
