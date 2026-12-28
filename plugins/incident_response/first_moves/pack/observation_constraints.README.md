# Can we see it in time to respond?

This explains `observation_constraints.json`, and how to turn it into a list of
what to fix first.

> **The delays, costs and settings are invented samples.** The attack timings come
> from published reports where marked `reported`, and are our own estimates where
> marked `assumed`. Replace the samples before you show a number to anyone who
> controls a budget.

## The problem

Many logs are collected every 15 minutes. Ask why and the usual answer is that it
was picked about ten years ago, was good enough for daily review, and nobody has
looked at it since.

It is like a smoke alarm that checks for smoke every 15 minutes. That was fine when
a person read the logs the next morning. It is no use to an automatic sprinkler.

The debate then gets stuck between two choices: leave it alone, or pay a fortune for
real time. The useful answer is often in between.

## What the sample shows

A response is **in time** when the wait for the evidence, plus 60 seconds to check
and act, is less than the time the attacker left before the next harm.

| Collection | Longest normal wait | Relative cost | Responses in time | Stalled ones unlocked |
|---|---|---|---|---|
| Every 15 minutes (today) | 16 min | 1.0 | 4 of 20 | - |
| Every 5 minutes | 6 min | 1.15 | 11 of 20 | 7 of 16 (44%) |
| Streaming | 1 min | 6.0 | 17 of 20 | 13 of 16 (81%) |

In words: **today's setting makes 16 of 20 responses impossible, however good the
analyst or the AI is.** In this sample, 15% more spending recovers 7 of them.
Streaming recovers 6 more, for about five times the cost of today's setting on top.

**Be open about how solid that is.** Nine of the 20 timings are assumed. Using only the
published ones, 5 minutes unlocks 2 of 8 (25%) and streaming 5 of 8 (63%):

| Which timings | 15 min | 5 min | Streaming |
|---|---|---|---|
| All 20 | 4 of 20 | 11 of 20 | 17 of 20 |
| Reported timing only | 3 of 11 | 5 of 11 | 8 of 11 |

The direction holds either way. The size of the gain depends on your own numbers.

## What to fix first

Responses in time, by path:

| Path | Responses | 15 min | 5 min | Streaming |
|---|---|---|---|---|
| `demo_firewall_to_siem` | 3 | 0 | 2 | 3 |
| `demo_identity_to_siem` | 4 | 1 | 3 | 4 |
| `demo_web_servers_to_siem` | 4 | 0 | 2 | 4 |
| `demo_cloud_audit_to_siem` | 6 | 2 | 3 | 5 |
| `demo_linux_login_to_siem` | 3 | 1 | 1 | 1 |

That gives this sample roadmap:

1. **Measure before spending.** Time a harmless test event on each path. Start with
   `demo_endpoint_direct_query`: its delay is unknown, and asking the endpoint
   console directly may already be faster than waiting for the SIEM copy.
2. **Move firewall, identity and web server logs to 5 minutes.** Each gains two
   responses for a small cost. The firewall and web server paths have none today.
3. **Stream only where 5 minutes is not enough and the harm is serious.** Here that is
   the web servers: subscriber records are read about 7 minutes after the first
   command. Cloud audit also gains two.
4. **Do not buy speed for the Linux path.** Neither option adds a response. The gaps
   are 30 and 113 seconds, or already long enough. Spend on prevention: require a
   login on the notebook server, and keep long-lived keys off it.
5. **Write down the reason and a review date** for whatever interval you choose, so
   it does not last another ten years by accident.

Three of the 20 cannot be caught in time even by streaming. Faster logs do not fix
those. Prevention, or a control that acts on the spot, does.

## The 20 responses

Seconds between something we could see and the next harm, from
`examples/sequences/`. The sources are in that folder's README.

| Path | We could see | Next harm | Seconds | Timing |
|---|---|---|---|---|
| Firewall | Firewall administrator login from outside | VPN session with a stolen account | 165 | assumed |
| Firewall | VPN session by a service account | Directory passwords copied | 821 | assumed |
| Firewall | Internal scan from a VPN address | Directory passwords copied | 441 | assumed |
| Identity | Directory passwords copied | Backup server credentials read | 1387 | assumed |
| Identity | Application signs in from a new address | Application becomes administrator | 883 | assumed |
| Identity | Application becomes administrator | Secret added to another application | 395 | assumed |
| Identity | Secret added to another application | Mailboxes read | 904 | assumed |
| Web servers | Web application starts a shell | Subscriber records read | 420 | reported |
| Web servers | Web application starts a shell | Web shells on three more servers | 780 | reported |
| Web servers | Web process reads password files | Subscriber records read | 255 | assumed |
| Web servers | New scripts in upload folders | SSH key added for later access | 667 | assumed |
| Cloud | Secrets read with a stolen key | Login to the SSH bastion | 239 | reported |
| Cloud | Access key used from a new address | New administrator created | 660 | reported |
| Cloud | Repeated failed role attempts | Function code replaced | 120 | reported |
| Cloud | Function code replaced | New administrator created | 180 | reported |
| Cloud | New administrator created | AI models run on our account | 2820 | reported |
| Cloud | New administrator created | Keys created for other users | 2940 | reported |
| Linux | Terminal opened without a login | Cloud credentials read | 30 | reported |
| Linux | Cloud credentials read | Stolen key used in the cloud account | 3737 | reported |
| Linux | One SSH key used from several addresses | Database tables copied | 113 | reported |

## Fill it in for your organisation

1. **Pick one path**, for example firewall to SIEM. Copy a sample profile, remove
   `"example": true` and give it your own `profile_id`.
2. **Ask the owner** how often it is collected, who chose that, when, and why. Put the
   answer in `current_setting`. "Nobody knows" is a useful finding.
3. **Measure the delay.** Make a harmless event, note the time, and search until it
   appears. Repeat at different times of day. Record it as `measured`.
4. **List the options**, today's first, in `options`. For each, give the longest normal
   wait and a cost. `relative_cost` compares with today, where today is 1.0. Get the
   figure from the person who pays the bill.
5. **List your responses** in `response_needs`. For each, ask: once we could see this,
   how long until real damage? Use your own incidents and exercises first.
6. **Run it:** `run first_moves --action check_pack --pack_dir ./mypack`. The numbers
   appear under "Can we respond in time?". Once one profile of your own is present,
   the samples are left out of the numbers.

`null` means unknown, never zero. An option with an unknown delay shows as `?`.
All fields: `docs/specs/first_moves_observation_profiles.md`.

## Making the case

Lead with the response you cannot make, not with the technology:

> "An attacker can go from the first command on our web server to subscriber
> records in about 7 minutes. We collect those logs every 15. No tool or analyst
> can respond to something we cannot see yet. Collecting every 5 minutes makes [N]
> of [M] stalled responses possible for [cost]. I am asking to try it on one path for
> 30 days."

Then show the numbers with your own measurements, and say which are estimates. A
trial on one path is easier to approve than a new platform.

Note that 5 minutes does not save the subscriber records in that example. It gives
time to stop the spread to the other servers. Say so before someone else does.

## What the numbers do not say

- **Seen in time is not stopped in time.** They assume a detection exists, fires
  correctly and has an approved action. Check those too.
- **They use the longest normal wait.** With 15-minute collection an event may
  happen just before a pull and be seen at once. That is luck, not a design.
- **Sixty seconds to check and act** suits an automated check. With a person in the
  loop use a larger `check_and_act_seconds`, and expect fewer responses in time.
- **The source can be late too.** Some cloud services publish records in batches. A
  shorter interval on your side does not help with that. Measure from event to
  search result.
- **The 20 are examples from five attacks**, not a survey. The percentage says
  nothing about how often each attack happens.
- **One close call:** the web server case is reported as "about" 7 minutes, exactly
  what 5-minute collection plus checking takes. It is counted as too late.

The card uses the delay only to say when a check would run too early. None of this is
sent to the model, and it changes no assessment or action.
