# First Moves

Paste an alert; get the organisation's first moves in seconds: contain now or
check first, the fastest check that could change that, how to contain here,
what is likely next and how fast, and whether the tempo looks automated.

It is the opening ten minutes only. The card ends with a hand-off to the
orchestration decision tree or the SOC case assistant.

## Why it is built this way

An analyst cannot tell in the first minutes whether an alert comes from a person
or an AI attack harness (Cairn, ARTEX, CyberStrikeAI and their relatives), and
the answer does not change the first move, only how fast the next one comes. So
the card assumes machine tempo, places the alert on the chain (knock, foothold,
reach, spread), and only contains on evidence an outsider cannot cheaply fake.

An LLM turn alone can invent checks or actions that do not exist here. So the
turn is grounded by a **pack** the organisation prepares in advance, and **code
checks the card** before it prints:

| Rule enforced in code | Why |
|---|---|
| Only a pack rule on `host_internal` evidence may say contain now | Otherwise containment becomes the attacker's off switch |
| The model may raise caution, never lower it | A poisoned log can at worst add a check |
| Tools, fields, actions, systems outside the pack are marked "not in prep" | Nothing invented reaches the analyst unmarked |
| Never isolate a whole peer group; at most 3 actions a card | The excess is held for the incident lead |
| Every query is `rendered_not_executed`; thresholds are tagged and `untested` | The analyst runs everything |

With no model, a refusal, a truncated or unparseable reply (after one repair
attempt), the card is built from the pack rules alone and says so.

## Using it in the shell (web TTY)

```
pillar incident_response
alert                      # then paste, finish with a line holding only "."
alert --file alert.json    # a file on disk, or a loaded artifact id/name
alert php-fpm spawned /bin/sh on portal-web-01      # one line
alert --no-llm ...         # pack rules only
alert --note "portal-web-01 already isolated" ...   # trusted context
```

A multi-line paste at the normal prompt runs every line as a command, because
the shell reads one line per command. `alert` capture mode reads pasted lines
as data until the `.` line or Ctrl-D, caps input at 64 KB, and prints
"Captured N line(s), M chars" before the model call so a cut-off paste is
visible. Use `alert --file` for large exports.

The same actions are available through `run first_moves`:

```
run first_moves --action respond --alert_text "..."
run first_moves --action check_pack
run first_moves --action pack_template --output_dir ./mypack
```

## The pack (prep)

Four JSON files in `pack/`, shipped with the ISP demo from the incident assist
design so the tool works before any prep:

| File | Holds |
|---|---|
| `tools.json` | What you can query (tool, language, tables, fields) and what you may do (actions with approver, preserve-first note, procedure) |
| `systems.json` | Important systems: hostnames, exposure, stack, data, what they talk to (and whether credentials sit on the host), peer group, crown jewel, permitted actions, owner |
| `contacts.json` | Incident lead, owners, where authorised tests are registered |
| `rules.json` | Contain-on-sight rows: stage, signal origin, default decision, keywords, fastest check, action, source; and the containment budget |

Prep in about 30 minutes:

1. `run first_moves --action pack_template --output_dir ./mypack`
2. Edit the four files: your query tools and fields, your 5 most important
   internet-facing apps and crown jewels, who approves what.
3. `run first_moves --action check_pack --pack_dir ./mypack` until the gaps
   that matter are closed.
4. Point the shell at it: set `EVENTMILL_FIRST_MOVES_PACK=/path/to/mypack`
   before starting it, or pass `--pack_dir`.

Keep the pack small (it goes into every prompt) and free of secrets.

## Limits

- Thresholds and time ranges come from single public incident reports and
  harness source code; none is validated against a real intrusion.
- Keyword matching in the no-model card is crude on purpose; it is a floor.
- No memory between alerts: paste the next result as a new `alert`, with
  `--note` for what was already done.
- Full prompts, including the pasted alert, go to the provider the operator
  chose with `use` and into Event Mill's LLM interaction log.
