# Web application to database (attack)

A shell from the customer portal, then its database, then three other servers. The
[walkthrough in the main README](../README.md#walkthrough-test-first-moves-with-one-sequence)
uses notes to carry the story between systems. This one uses `result` throughout and adds the
phone calls.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py web_app_to_database --minutes-ago 45 --show --answers

In the Event Mill shell:

    new web app to database
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_shell_from_web_app.json` | no command | Contain `portal-web-01`, block the address |
| 2 | `answers/pentest_none.txt` | `result --from org` | Still contained: a missing record changes nothing |
| 3 | `02_config_files_read.json` | `result --from host` | Adds the reset of `PORTAL_APP` |
| 4 | `03_subscriber_table_reads.txt` | `result --from network` | The stolen password was used |
| 5 | `answers/dba_denies.txt` | `result --from org` | Reset `PORTAL_APP`, and warn that the portal needs the new password |
| 6 | `04_scripts_on_peer_servers.txt` | `result --from network` | Checks the three servers |
| 7 | `05_new_listener_between_servers.json` | `result --from host` | Isolates some of them, never both `peer-app` servers |
| 8 | `06_login_keys_and_cron_changed.json` | `result --from host` | Isolate `etl-01` |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `pentest_none` | 2 | Releases nothing | Little change |
| `pentest_covers_web_only` | 2 | Releases nothing | A possible explanation for event 1. Calls the tester |
| `portal_owner_denies` | 2 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Tell the call centre before isolating |
| `dba_denies` | 5 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Names the config file that needs the new password |
| `integration_owner_not_reachable` | 9, after event 6 | Releases nothing. The question stays open | Does not wait: the new key and job are proof by themselves |

## Things to try

- Paste `pentest_covers_web_only` at step 2 and carry on. Event 3 breaks the test's own limits. A tester or an intruder: either way someone has to call the number.
- Give `portal_owner_denies` as an alert note instead of an answer. A note is trusted as guidance but is not evidence, so it cannot release anything.
