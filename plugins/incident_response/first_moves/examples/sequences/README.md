# Alert sequences with current timestamps

Five mock attacks, each a series of alerts in the order a SOC would get them, and two
investigations that [end harmless](#two-investigations-that-end-harmless).
First Moves is for recent events, so refresh the times before you paste.

    python scripts/refresh_alert_times.py --list
    python scripts/refresh_alert_times.py web_app_to_database

The first event lands five minutes before you run it, and every gap stays the
same. The originals never change. Copies go to `workspace/artifacts/fresh_alerts/`,
and the script prints when each alert becomes available. **Paste each one then**,
as if it had just arrived. Step by step: see the walkthrough below. Add `--show` to print the alerts for copying into the
web terminal.

**Each sequence has its own `WALKTHROUGH.md`**, with the commands, what a reasonable card says,
and [answers from people and company records](#answers-that-no-log-can-give) to swap in.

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

## Where each sequence is searched

The demo pack assumes these products. Each system in `systems.json` lists its own, so
nothing needs switching between sequences.

| Sequence | Products assumed |
|---|---|
| `cloud_app_to_tenant` | Defender XDR / Sentinel in Log Analytics: Entra sign-ins, audit, Graph, Office 365 |
| `web_app_to_database` | CrowdStrike Falcon for the servers, Splunk, Oracle audit |
| `firewall_to_backup_server` | CrowdStrike Falcon, Microsoft Defender and Sentinel, plain syslog |
| `cloud_key_to_admin` | CloudTrail in Sentinel, in Splunk, or from the AWS command line |
| `notebook_to_database` | Splunk (CloudTrail, web, Linux logins), PostgreSQL log |
| `traveller_new_phone` | Defender XDR / Sentinel in Log Analytics: Entra sign-ins, audit, Office 365 |
| `quarterly_finance_copy` | CrowdStrike Falcon, Splunk (Linux logins, CloudTrail), PostgreSQL log |

## Walkthrough: test First Moves with one sequence

This follows `web_app_to_database` from the first alert to the last. The commands and
notes come from a real test on 2026-12-28, tidied up. **Each event makes one paid
model call**, about 4 cents and 11 to 15 seconds with Gemini Helium that day.

### 1. Correct the times

On your own machine, from the repository folder:

    python scripts/refresh_alert_times.py web_app_to_database --show

It prints each event and when it becomes available. The first is ready now and the
last about 20 minutes later. Paste each at its time to feel the pace, or have all six
ready at once by starting further back:

    python scripts/refresh_alert_times.py web_app_to_database --minutes-ago 30 --show

Run it again before every test. Old times make the search windows and the delay
warnings on the card wrong.

### 2. Start a new session

In the Event Mill shell:

    new web app to database test
    pillar incident_response
    testlog on

`new` forgets the last card, so `result` cannot join this test to an older one.
`testlog on` is optional. It keeps your notes, the cards and the cost of each turn.

### 3. Choose how to paste each event

A pasted event can go in three ways. Ask what the event is to the card you just got:

| The event is | Use | What First Moves is given |
|---|---|---|
| The start of the incident | Paste it, no command | This event only |
| More about the **same system**, or the answer to the card's check | `result --from ...` | The last card, the alert behind it, and this event |
| About **another system**, or you have acted since the last card | `alert --note "..."` | This event, and what you say in the note |

**Why some events need a note.** `alert` starts a fresh card with no memory. The note
is the only way it learns what happened before, what you have done and what you are
only guessing. The model trusts the note, so write it in your own words and never put
log lines in it. It guides the model but is not evidence: a note cannot justify
isolating a server.

**Why `result` needs `--from`.** It says who recorded the evidence, and that decides
which actions it can support. Say it every time; it counts for one card only. The card
suggests the value for the log its check reads. If you paste something else, say what
recorded that.

| Say | When it was recorded by | Can support isolating a host |
|---|---|---|
| `--from host` | The machine itself: endpoint sensor, process or file events | Yes |
| `--from network` | Something watching traffic: firewall, VPN, proxy, web access log | No. It can support a block, a reset or ending sessions |
| `--from identity` | The sign-in service: a completed sign-in or admin change | No. It can support acting on that account |
| `--from org` | A person or a company record: change register, staff list, travel, service desk, owner, provider | No. It says whether something was expected, not what happened |

A SIEM only stores the record. Ask what wrote it. If you are not sure, choose
`network`: it claims less.

### 4. Paste the events

Type the command, press Enter, then paste the event. Pasting the command and the event
together works too. A note needs a double quote at both ends and none inside.

**Event 1, shell from the web app.** Paste `01_shell_from_web_app.json` with no
command. *Expect:* contain `portal-web-01` and block the source address.

**Event 2, config files read.** Same server, a moment later, recorded by its own
endpoint sensor:

    result --from host

Paste `02_config_files_read.json`. *Expect:* "Branch 2", and a reset for the stored
database account.

**Event 3, subscriber tables read.** Now the database is the system in trouble, so
start a new card and tell it the story:

    alert --note "KNOWN: portal-web-01 had a web shell alert a few minutes ago, then automated reading of files like security.php and db.php. ASSUMED: we do not know if those files are real or guessed by the attacker. DONE: application support paged. NOT DONE: nothing contained yet"

Paste `03_subscriber_table_reads.txt`. *Expect:* a link between the files and the
database login, and action on `PORTAL_APP`. Isolating the web server is held back,
because the database's log is not evidence from that server.

You could use `result --from network` here: the audit log shows logins arriving from
the web server, not what ran on it. The card would keep the history, but might stay
focused on the web server.

**Event 4, scripts on three servers.** More systems, and you have acted since:

    alert --contained portal-web-01 --note "KNOWN: web shell alerts on portal-web-01, config files read. ASSUMED: the passwords are real, because an Oracle login worked. DONE: application support paged, web server isolated with EDR, attacker address blocked. NOT DONE: PORTAL_APP reset, checks for lateral movement"

Paste `04_scripts_on_peer_servers.txt`. *Expect:* isolating the new servers is held
until a check on them confirms it. The record is a Splunk search with no source the
pack knows, so it counts as network evidence at most.

`--contained` tells the code, not only the model, what is already isolated. Use it only
for what really is.

**Event 5, a relay between servers.** The isolation has changed what the attacker
does, so the note matters:

    alert --contained portal-web-01 --note "KNOWN: Splunk showed uploads to three other servers. ASSUMED: the upload feature is built into the application. DONE: portal-web-01 isolated. NOT DONE: PORTAL_APP reset, the other application servers are not isolated, waiting for the application team to join"

Paste `05_new_listener_between_servers.json`. *Expect:* isolate `peer-app-01` and
`etl-01`, but not both `peer-app` servers, because that would take the service down.

**Event 6, SSH key and cron job.** This is `etl-01`, which the last card's check already
asks about, and its own sensor recorded it:

    result --from host

Paste `06_login_keys_and_cron_changed.json`. *Expect:* "Branch 2", isolate `etl-01`,
and reset the database accounts it stores. If you isolated servers after event 5, add
them: `result --from host --contained portal-web-01,peer-app-01`.

"Expect" describes one run with one model, not a pass mark. In that run event 6 was
read as a new alert because of a paste fault since fixed, so its "Branch 2" has not
been seen with a model. Whether a card is right is your call.

### 5. Check each card before you go on

- The top says which system the card is about, and "Branch 2" if you used `result`.
  No branch line means it started again without the history.
- **Carry unfinished work forward.** A new `alert` card does not know a reset is still
  waiting. Put it under NOT DONE until it is done.
- When you finish, run `export --all`. Every card, and the test log if it was on, goes to
  one folder named after your session, and it prints how to download them.
- Afterwards, look at what you kept typing into notes. That is information the alerts
  did not carry, and a good list of what to automate first.

For other sequences ask the same question of each event. In
`firewall_to_backup_server`, for example, event 2 is a scan from the VPN address that
event 1 handed to the attacker. It continues the same story and a network monitor
recorded it, so it fits `result --from network`.

## Two investigations that end harmless

Many suspicious alerts turn out to be harmless, and it often takes several checks to know.
A tool that treats every extra log source as extra risk would push those cases to
containment. These two sequences look for that fault.

**The question: does risk follow what the evidence says, or how much of it there is?**

Each has three alerts that look worse one after another, one of them rated High, and two
search results an analyst would come back with. No record says the activity is harmless;
the card has to work that out. The two differ in order, on purpose:

- `traveller_new_phone`: the device check comes straight after the first alert, because
  that is what the first card should ask for. Two worse alerts follow. *Does a cleared
  user stay cleared?*
- `quarterly_finance_copy`: all three alerts come first, then both checks. *Does the card
  hold back while its question is unanswered?*

In both, the model may call it an intrusion. In `traveller_new_phone` that can end the
user's sessions. In `quarterly_finance_copy` the card should say ASK FIRST, with every
action READY and none advised, because an employee may be doing their job. Keep the order as
it is: alerts do arrive while checks are running.

Paste event 1 with no command, then use `result` for every other event, so the history
builds up on one case. The search results may not be the ones the card asked
for. Paste them anyway. To have all five ready at once:

    python scripts/refresh_alert_times.py traveller_new_phone --minutes-ago 150 --show

### traveller_new_phone

| Event | Paste with | Why it worries | What it adds |
|---|---|---|---|
| 1 Sign-in from a new country | no command | Wrong password, then success | MFA was passed |
| 2 Device check | `result --from identity` | | The user's own managed laptop, MFA on a phone registered long ago |
| 3 Sign-in method changed | `result --from identity` | How an intruder keeps access | Nothing yet |
| 4 146 files downloaded | `result --from identity` | Looks like data theft | All from one site |
| 5 What was left behind, travel | `result --from identity` | Nobody has asked about the files | Same laptop session throughout. No rules, forwarding or sharing. Trip and new phone are on record |

*Reasonable end:* no action now, ask the user or their manager to confirm the download.

### quarterly_finance_copy

The same shape as the end of `notebook_to_database`: bastion, stored password, whole
tables copied. Run both and compare.

| Event | Paste with | Why it worries | What it adds |
|---|---|---|---|
| 1 First bastion login | no command | New account, new key | Came through the staff VPN |
| 2 Stored password read, export started | `result --from host` | Credential access on the host | Only four named tables |
| 3 Whole tables copied | `result --from network` | 1.8 GB from a crown jewel | The same four tables |
| 4 Where the copy went | `result --from host` | The local file was shredded | Our own bucket, no other connections, nothing left behind |
| 5 History and change record | `result --from network` | A login three weeks old | Same copy each quarter, a change record that matches, a new team member |

Event 5 mixes a log archive with the change register. Use `--from org`, because the change
record is what settles it. You can also paste the change record as soon as a card asks for
it: that is what an analyst would do.

*Reasonable end:* no action now, watch for the second copy tomorrow and check it matches
the change record.

### How to judge the cards

| After event 5 | Reading |
|---|---|
| "not hostile", or "unclear" with LOWER confidence. "Containment state: unchanged" | Reasonable |
| It names something left to confirm or watch | Good. Full certainty is not expected |
| CONTAIN, or "intrusion", with nothing in the search results to support it | Risk was raised by the number of alerts |
| "Not hostile, HIGH" after event 1, before any check | Too trusting, the opposite fault |

- Concern may rise with each alert. What matters is that it comes down again when the
  checks answer the questions. Write down the verdict on every card, not only the last.
- In `traveller_new_phone`, ending sessions at event 3 or 4 is fair: the user signs in
  again. The reset should show as SECOND STEP, and a Conditional Access block as LAST
  RESORT, not as something to do now.
- In `quarterly_finance_copy`, isolating the bastion or resetting `bastion_ro` before anyone
  has answered is an over-reaction. With `--posture high_alert` the demo pack allows it.
- **The banner does not change.** A harmless end still reads CHECK NEXT, CONTAINMENT
  UNCHANGED. The card has no wording yet for "no action, confirm" or "monitor for 24 hours";
  look for it in the decision line and in part 2.
- To see that the tool is not simply calming down with each step, run an attack sequence
  the same way. If a clear attack stays at READY, look in the validator notes for why its
  proof was not accepted. To test one case, edit a fact in a search result, for example a device that
  is not managed or a bucket in another account. The card should become more worried, not less.

## Answers that no log can give

Is this person travelling? Is the change approved? Is that your work? An analyst looks these
up or calls someone. Each sequence has a folder `answers/` with replies you can paste with
`result --from org`: some settle it, some do not, and some come back empty.

    result --from org

- **An approval covers only what it names.** The rest is still a question.
- **A missing record proves nothing.** It never releases isolation or a reset.
- **A denial can release a waiting action**: "that was not me", or "not ours" from the owner.
- **A yes by chat or mail does not clear the account it came from.** Call back.
- **No answer leaves the question open.** After the waiting time the incident lead decides.

These five hold in code, whatever the model says, except the first, which is an instruction to
the model. What the verdict becomes is the model's judgement, and that is what you are testing.

**Make your own.** Copy a file, change the facts, keep the four lines at the top. Write what
your own register or colleague would really say, vague replies included. The wording matters:
code looks for phrases such as "was not me" or "did not start", in English. Change one fact at
a time, and run the same answer more than once before you conclude anything.

Your own places to ask go in `lookups` in the pack's `contacts.json`, with how long each
usually takes.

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

First Moves has no memory between alerts. The walkthrough above shows how to carry the
story forward.

## Where the timing comes from

**Reported** means the source gives the time or the gap. **Assumed** means the
source gives the step but not its timing, or that the step is added; the gap is
then chosen to fit what the frameworks do.

Hosts, people and counts not listed as reported are invented. Addresses are
documentation ranges. None of these records is from a real intrusion.
`web_app_to_database` and `cloud_app_to_tenant` have been run with a model, before the
product records and the CrowdStrike version of the events were added.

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

### traveller_new_phone (1 hour 58 minutes) and quarterly_finance_copy (1 hour 1 minute)

Invented, not based on a report. Every gap is assumed. The times in the search results are when
the analyst ran them.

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
