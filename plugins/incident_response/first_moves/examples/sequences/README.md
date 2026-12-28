# Attack sequences with current timestamps

Five mock attacks, each a series of alerts in the order a SOC would get them.
First Moves is for recent events, so refresh the times before you paste.

    python scripts/refresh_alert_times.py --list
    python scripts/refresh_alert_times.py web_app_to_database

The first event lands five minutes before you run it, and every gap stays the
same. The originals never change. Copies go to `workspace/artifacts/fresh_alerts/`,
and the script prints when each alert becomes available. **Paste each one then**,
as if it had just arrived. Add `--show` to print the alerts for copying into the
web terminal.

Run it on your own machine; `scripts/` is not in the deployed container.

- **Long sequences:** later alerts become available in the future. To have them all now,
  start further back, for example `--minutes-ago 75`.
- **Your own records:** give the files in order:
  `python scripts/refresh_alert_times.py first.json second.txt`. Refresh one
  sequence at a time.
- **Older context** in a record, such as a change closed two days before, moves
  by the same amount. The first event is the earliest time within a day of the
  latest one in the first file. If that picks the wrong one, name it with
  `--start 2026-12-18T01:42:07Z`.
- **Formats moved:** ISO 8601, `date=... time=...`, web access logs, syslog, epoch
  seconds and milliseconds, and a clock time or date on its own. Not moved: dates
  like 12/18/2026, which it warns about, and AM/PM times.
- **No time zone in the record:** it is read and written as UTC.

## When an event happens, and when you can see it

These are two different times. The script never releases a record before the
evidence in it has happened, but in real life it arrives later still.

`sequence.meta.json` in each folder holds that second time. It is not an alert and
is never listed, copied or shown. Edit it to practise with a delay, for example a
firewall log that reaches the SIEM ten minutes late:

```json
{
  "file": "02_internal_scan_from_vpn.txt",
  "evidence_window_end_offset_seconds": 545,
  "available_offset_seconds": 1145,
  "availability_basis": "assumed",
  "notes": "Exercise: firewall logs reach the SIEM ten minutes late"
}
```

- Offsets are seconds from `sequence_start`, or from the first event without it.
- `availability_basis` is `reported`, `measured`, `assumed` or `unknown`.
- The event times in the alert do not change; only the paste time does. The
  schedule follows arrival order, which can differ from the file numbers.
- Leave a record out and its time is inferred from its last evidence, and labelled so.
- **The bundled values add no delay.** The sources do not say how late each alert
  arrived. Delays in your pack's `observation_constraints.json` are not applied here.
- For loose files, pass the metadata with `--meta`.

First Moves has no memory between alerts. To carry the story forward, add what
you know with `alert --note "..."`.

## Where the timing comes from

**Reported** means the source gives the time or the gap. **Assumed** means the
source gives the step but not its timing, or that the step is added; the gap is
then chosen to fit what the frameworks do.

Hosts, people and counts not listed as reported are invented. Addresses are
documentation ranges. None of these records is from a real intrusion, and nothing
here has been checked against a model's answers.

### web_app_to_database (24 minutes)

Based on the ISP intrusion linked to CyberStrikeAI [1].

| Record | From start | Timing |
|---|---|---|
| 01 Shell from the web app | 0:00 | Reported as the first recovered command |
| 02 Config files read | 2:31 | Reported as inside the first 7 minutes; exact time assumed |
| 03 Subscriber tables read | 5:31 failed logins, 7:02 first read | About 7 minutes to the data, reported. Other accounts were tried, reported; when and in what order, assumed |
| 04 Scripts on three servers | 11:36 to 12:58 | Within 13 minutes, reported |
| 05 Relay between servers | 16:10 to 18:49 | "Within minutes" of the failed connections, reported; exact time assumed |
| 06 SSH key and cron job | 22:40 to 24:31 | Steps reported, time assumed |

The report says these phases overlapped, and that several first alerts arrived
after the attack had started.

### notebook_to_database (1 hour 9 minutes)

Based on Sysdig's notebook case [2]. The times are the reported ones.

| Record | From start | Timing |
|---|---|---|
| 01 Terminal without a login | 0:00 | Reported |
| 02 Credential files read | 0:30 | Reported |
| 03 Secrets read | 1:02:47 | Reported. The source counts 12 reads, our record 9 |
| 04 Parallel SSH sessions | 1:06:46 | Reported: 8 sessions, 6 addresses, 113 seconds |
| 05 Tables copied | 1:08:09 to 1:08:39 | Reported |

The hour of silence after record 02 is real: a quiet spell does not mean it is over.

### cloud_key_to_admin (1 hour)

Based on Sysdig's eight-minute cloud case [3].

| Record | From start | Timing |
|---|---|---|
| 01 Key used from a new address | 0:00 | Start reported; these first calls assumed |
| 02 Role attempts | 6:00 | Reported |
| 03 Function code replaced three times | 8:00 | Reported |
| 04 Administrator created | 11:00 | Reported |
| 05 AI model calls | 58:00 | Reported, after 47 minutes with nothing described |
| 06 Keys for two other users | 1:00:00 | Reported |

The reported attack went on to 1:51.

### firewall_to_backup_server (40 minutes)

Based on the FortiGate campaign reported by Amazon [4]. The order is reported. **The
source gives no time between steps, so every gap here is assumed.**

| Record | From start |
|---|---|
| 01 Admin login, configuration backup, VPN session | 0:00 to 2:45 |
| 02 Internal scan from the VPN address | 6:33 to 9:05 |
| 03 Directory replication | 16:26 |
| 04 Backup server credentials | 39:33 |

### cloud_app_to_tenant (36 minutes)

Based on Microsoft's report on ARTEX and stolen cloud app identities [5].

| Record | From start | Timing |
|---|---|---|
| 01 App sign-in from a new address | 0:00 | Step reported, time assumed |
| 02 Directory listed | 0:22 to 1:33 | Step reported, time assumed |
| 03 App becomes administrator | 13:54 failed, 14:43 worked | Reported only as under 3 hours in several cases |
| 04 Secret added to another app | 21:18 | Step reported, time assumed |
| 05 Mailbox reads | 28:07 to 36:22 | Added step, assumed |

## Framework behaviour used for the assumed gaps

From reading the ARTEX code and CyberStrikeAI's settings and prompts
(`docs/specs/incident_assist_design.md` in the parent project, section 2.1):

- One command at a time per worker, with a pause while the model thinks, so
  commands are seconds apart.
- ARTEX gives one goal at most 20 minutes and tries a technique about three times,
  then changes route. Most assumed gaps are under 20 minutes. The step from
  directory replication to the backup server takes 23, about two goals.
- CyberStrikeAI runs several sub-tasks side by side, so stages overlap.

## Sources

Read 2026-12-28 for timing:

1. [Microsoft, CyberStrikeAI on Linux systems](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)
2. [Sysdig, AI agent at the wheel](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
3. [Sysdig, admin access in 8 minutes](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes)
4. [The Hacker News, citing Amazon](https://thehackernews.com/2026/02/ai-assisted-threat-actor-compromises.html)
5. [Microsoft, ARTEX and stolen app identities](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)
