# 2026-12-17: First Moves, paste an alert at the prompt

## What happened in the first web TTY test

The analyst did not know about `alert`. `tools` showed `run first_moves`,
which failed validation with no alert. A pasted alert then ran line by line,
and each line printed "Unknown command". So the web TTY does not keep a
multi-line paste together.

## Changes (framework/cli/shell.py)

- **Paste detection.** A new `precmd` sees a line that arrives with more input
  already waiting. On the POSIX tty behind ttyd, the rest of a paste sits in
  the kernel, where `select()` finds it. It then reads the rest of the burst
  before any of it is dispatched, so a pasted line that starts with a command
  word (`load: ...`) cannot run either. A paste that readline delivers as one
  line containing newlines is handled the same way.
  - In the `incident_response` pillar, a paste is analysed as one alert.
  - In any other pillar, nothing runs and one message says how to analyse an
    alert.
- **Entry points.** `run first_moves` with no alert opens the paste prompt.
  `run first_moves <text>` and a new `first_moves` command lead there too.
  `tools` shows "alert  (or just paste)", and switching to the pillar prints
  how to paste.
- **No terminator needed.** The paste prompt ends when the paste ends. `.` and
  Ctrl-D still work, and are the only way to end it where paste detection is
  unavailable (Windows, piped input).
- **One-line alerts.** In `incident_response`, an unknown line of four or more
  words is read as a one-line alert. Shorter unknown words get a hint and no
  model call.

## Tests

`tests/framework/test_cli_alert.py` gains 12 tests driven by a fake
burst-delivering stdin. They cover the exact transcript from the first test,
the `run first_moves 'Severity: High` paste, a first line starting with a
command word, a paste in another pillar, a readline-joined paste, a typed
command still running, every entry point, and the listing and pillar
messages. Full suite: 2253 passed, 4 skipped.

## Verified live (v03 web TTY, `d06d802`)

After the push and a v03 redeploy, the operator tested in the browser
terminal on Cloud Run:

- `alert`, then a paste: worked;
- two alerts pasted straight at the prompt in `incident_response`, with no
  command: each was read as one alert, never as commands. One card came back
  CONTAIN NOW (isolate) and one CHECK FIRST, as planned.

So under ttyd the rest of a paste is visible to `select()`, which is what the
detection relies on. Status: early alpha.

## Next: the same pattern for log samples

Pasting is how analysts will hand over log samples, config snippets and email
headers as well as alerts. The pieces are now generic in `shell.py`:
`_stdin_has_data`, `_read_rest_of_paste`, `precmd` and `_handle_paste`. Only
the incident_response branch of `_handle_paste` routes the paste to a tool;
every other pillar still discards it with a message. The obvious next step is
to save a paste in other pillars as a session artifact (for example
`paste-<time>.log`) that `load` and `run ... --path` can use. This is not built
yet.
