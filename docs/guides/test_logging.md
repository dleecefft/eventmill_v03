# Test logging: cost, timing, and what the analyst saw

For evaluating test cases. One switch records, for every analyst turn:

- what each model call cost: tokens in and out, an estimated price, and the time taken;
- what the analyst sent (the command, plus any pasted alert or check result) and everything the shell printed back.

You don't need to copy cards out of the terminal. The log records; it does not grade. Deciding whether an answer was accurate and correct is the tester's job.

## Turning it on

```
eventmill > testlog on
  Test log on. Writing to workspace/logs/testlog
```

Alternatively, set `EVENTMILL_TESTLOG=1` before you start the shell. `testlog off` stops logging and keeps the files. `testlog status` shows the running totals.

After each logged turn the shell prints one line, outside the recorded output:

```
[testlog t-20261220-143005-3f9a · 1 model call · 3,412 in / 812 out tokens · ~$0.0056 · model 6.9s · turn 7.4s]
```

Quote the request ID (`t-…`) in your test notes. The same ID appears in both files.

## The two files

Both files are written to `<workspace>/logs/testlog/`, or to `EVENTMILL_TESTLOG_DIR` if you set it. Each is JSON Lines, appended across sessions.

**`costs.jsonl`** has one `"kind": "call"` line per model call:

| field | meaning |
|---|---|
| `timestamp` | UTC, when the call finished |
| `request_id` | the turn it belongs to |
| `session_id` | the session it belongs to |
| `call_seq` | 1, 2, … within the turn (a repair attempt or a retry is a second call) |
| `pillar`, `tool` | where the call came from |
| `provider_id`, `vendor`, `model`, `model_version`, `tier` | what answered; `model_version` is what the provider reported serving |
| `input_tokens`, `output_tokens` | output includes thinking tokens, because they are billed as output |
| `thinking_tokens` | a breakdown of output, where the vendor reports it |
| `cost_usd` | estimate at standard rates; `null` when the model has no price |
| `elapsed_s` | wall time of the call |
| `ok`, `error_kind`, `finish_reason`, `truncated` | how the call ended |

It also has one `"kind": "turn"` line per turn, with the totals: models used, call count, failed calls, tokens, `cost_usd` (with `cost_complete: false` if any call was unpriced), `model_seconds`, and `elapsed_s` for the whole turn.

**`turns.jsonl`** has one line per analyst turn:
- `request_id`, `session_id`, `timestamp`, `pillar`;
- `command` (`<paste>` for an alert pasted at the prompt) and `tool`;
- `inputs`: each with a `label` (`alert` or `check_result`) and the full `text`;
- `output`: everything printed, capped at 200,000 characters, with `output_truncated` set if cut;
- `model_calls`, `elapsed_s`.

Turns are logged when they called a model, carried pasted input, or were analyst commands (`alert`, `result`, `run`, `ask`). Housekeeping such as `help` or `status` is not logged.

## Reading them

```bash
# cost and time per turn
jq -c 'select(.kind=="turn") | {request_id, tool, models, input_tokens, output_tokens, cost_usd, elapsed_s}' costs.jsonl

# one turn's input and output
jq -r 'select(.request_id=="t-20261220-143005-3f9a") | .inputs[].text, "----", .output' turns.jsonl
```

## On Cloud Run

The container's workspace disappears when the instance recycles. Before you close the tab, run `export --all`. It uploads your session's lines as `testlog-costs.jsonl` and `testlog-turns.jsonl`, in the same folder as the session's other files. Running it again replaces them with the longer version.

To copy the whole files instead, including the lines of anyone else using the instance:

```
eventmill > testlog export first-moves-round-1
  ✓ Uploaded: gs://<prefix>-common/testlogs/first-moves-round-1/20261220-150102-costs.jsonl
  ✓ Uploaded: gs://<prefix>-common/testlogs/first-moves-round-1/20261220-150102-turns.jsonl
```

## Prices

Prices live in each provider manifest's `pricing` block (`framework/llm/providers/<provider>.json`), keyed by model ID:
- An entry with `until` switches to its `then` rates after that date. Gemini 3.8 Flash's introductory rate ends on 2026-12-31.
- A model with no entry is logged with cost `null`, never with another model's rate.
- The rates are standard, not batch, and ignore cache discounts. They were last checked on the `as_of` date. OpenAI bills a whole request above 272,000 input tokens at 2x input and 1.5x output, which the estimate leaves out. Treat totals as estimates and check the vendor's billing for real spend.

## Caution

`turns.jsonl` holds pasted alerts in full, which is incident data. Nothing is written unless a tester turns the log on. Treat the files like the alerts themselves.
