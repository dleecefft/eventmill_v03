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

## Not verified here

No Linux terminal was available. The `select()` behaviour under ttyd, with
and without readline's bracketed paste, needs one live paste in the web TTY.
