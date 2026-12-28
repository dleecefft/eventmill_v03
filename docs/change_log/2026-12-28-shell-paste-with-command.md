# Shell: a command pasted together with an alert

Pasting `alert --note "..."` and the alert in one go sent the note as part of the
untrusted alert. Pasting `result --from host` with the evidence started a new case with
no history. Found in a live test of `web_app_to_database`.

## Fixed

- A paste whose first line is `alert` with an option, or `result` alone or with an
  option, runs as that command. The rest is the alert or the result. Other pastes are
  read as one alert, as before.
- A note with no closing quote sends nothing and says why. Before, it could swallow the
  start of a JSON alert. A note may wrap over lines, and curly quotes work.
- `alert` options work in any order.
- `--from-host` and `--from=host` mean `--from host`.
- `new` and `load_session` clear the last First Moves card, so `result` cannot join two cases.
- The test log records the note and the pasted command.

## Added

- A walkthrough in `examples/sequences/README.md`: refresh the times, start a session,
  and choose between a bare paste, `result --from` and `alert --note` for each event.
