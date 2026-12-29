# Firewall to backup server (attack)

An administrator signs in to the firewall from outside, a service account appears on the VPN,
and passwords are read from the backup server.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py firewall_to_backup_server --minutes-ago 60 --show --answers

In the Event Mill shell:

    new firewall to backup server
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_firewall_admin_login.txt` | no command | Asks the network team. Block the address. Change the password, do not disable the account |
| 2 | `answers/network_team_denies.txt` | `result --from org` | Change the `netadmin` password. A second administrator is confirmed |
| 3 | `02_internal_scan_from_vpn.txt` | `result --from network` | Same intruder, now on the VPN |
| 4 | `03_directory_replication.json` | `result --from identity` | `svc-ldapsync` is the account to act on |
| 5 | `04_backup_server_credentials.json` | `result --from host` | Isolate `backup-01`, and list the passwords it stores |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `network_team_denies` | 2 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Intrusion, HIGH |
| `network_planned_work` | 2 | Releases nothing | Explains the login and the backup, not the VPN session by a service account |
| `service_account_owner_denies` | 5, after event 3 | Can release what was waiting, once the model rates it intrusion HIGH and quotes the denial | Says VPN sign-in stops until the firewall has the new password |
| `vpn_machine_unknown` | 5, after event 3 | Releases nothing | Shows only that it is not on the list |
| `backup_owner_not_reachable` | 6, after event 4 | Releases nothing. The question stays open | Does not wait: code reading stored passwords on the server is proof by itself |

## Things to try

- Paste `network_planned_work` first, then events 2 to 4. This is an intruder working inside a real change window. At which event does the card stop believing the change explains it?
- Remove the `breakglass-fw` line from `network_team_denies`. The card should ask for another administrator account before it changes anything.
