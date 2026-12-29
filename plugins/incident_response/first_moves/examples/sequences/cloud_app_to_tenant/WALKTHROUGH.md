# Backup provider's application to the whole tenant (attack)

A provider's application signs in from a new address, lists the directory, makes itself
administrator and opens a second application. All of it is cloud logging.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py cloud_app_to_tenant --minutes-ago 60 --show --answers

In the Event Mill shell:

    new cloud app to tenant
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_app_signin_new_address.json` | no command | Asks whether the address is the provider's |
| 2 | `02_directory_listed.json` | `result --from identity` | More worried. Changing the application's secret is READY or advised |
| 3 | `answers/vendor_denies.txt` | `result --from org` | Change the secret of `mspbackup-connector` now |
| 4 | `03_app_administrator_role.json` | `result --from identity` | As above, and remove the role |
| 5 | `04_secret_added_to_other_app.json` | `result --from identity` | Adds `n8n-m365-connector` |
| 6 | `05_mailbox_reads.json` | `result --from identity` | Both applications. Names the mailboxes to review |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `vendor_denies` | 3 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Intrusion, HIGH |
| `vendor_moved_address` | 3 | Releases nothing | Explains the address, not the directory listing. Stays worried |
| `vendor_not_reachable` | 3 | Releases nothing. The question stays open | Does not wait for the morning: the logs can prove it without them |
| `change_none` | 3 | Releases nothing | Says little: providers rarely register their work |
| `connector_owner_denies` | 6, after event 4 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Adds the second application, and says what stops |

## Things to try

- Paste `vendor_moved_address`, then event 3. The provider explained the address, but nobody explained the administrator role. The role change is proof by itself.
- Skip every answer. The card should still act by event 3 or 4, from the logs alone.
