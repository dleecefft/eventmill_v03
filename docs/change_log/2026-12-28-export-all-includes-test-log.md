# Export: `export --all` includes the test log

`export --all` left the test log behind, and on Cloud Run it is lost with the container.

- Every test log line now has a `session_id`.
- `export --all` uploads the current session's lines as `testlog-costs.jsonl` and
  `testlog-turns.jsonl`, in the session's folder. This happens with the log on or off, and
  when the session has no other files. Other sessions' lines are never included.
- `testlog export` is unchanged: it copies the whole files, everyone's lines included.

**Older lines:** those written before this change have no `session_id`, so only
`testlog export` sends them.

**Not included:** `refusals.jsonl`. `testlog export` sends it.
