# Test log: per-turn model cost and timing, plus the analyst's input and output

## What

There is a new shell command, `testlog on | off | status | export [subfolder]`, and an environment variable, `EVENTMILL_TESTLOG=1`. One switch turns on two JSON Lines files in `<workspace>/logs/testlog/`:

- **`costs.jsonl`** has one line per model call, plus one `turn` line with the turn's totals. Each call line holds the timestamp, request ID, provider, vendor, model (the requested model and the version the provider reported), tier, input and output tokens, thinking tokens, estimated cost, seconds taken and how the call ended.
- **`turns.jsonl`** has one line per analyst turn: request ID, pillar, command, tool, what was pasted (alert or check result), and everything the shell printed.

The request ID joins the two files, and the shell prints it after each logged turn along with that turn's tokens, cost and time. The guide is `docs/guides/test_logging.md`.

## Why

The operator is evaluating First Moves test cases for token use, timing and cost, and expects other modules to need the same. Until now that meant copying cards out of the terminal and reading provider consoles. The log records only: the tester judges accuracy.

## How

- **Dispatcher.** Every provider call in `LLMDispatcher` goes through a new `_invoke`. This covers:
  - the first attempt;
  - the same-provider tier fallback;
  - the retired-model substitute, on the text, multimodal and document paths.

  A turn that retries is costed for both calls. `_invoke` times the call and reports it to `framework/logging/turn_log.py:TURN_LOG`. With the log off, it adds one attribute check and nothing else.
- **Prices.** These go in a new `pricing` block in each provider manifest, keyed by model ID, because a fallback or an environment override can serve a model the tier doesn't name. That keeps vendor facts in the manifest, as `CLAUDE.md` requires.
  - `price_for` applies an `until` / `then` switch, so Gemini 3.8 Flash's introductory rate ends on its own on 2026-12-31.
  - A model with no price is logged with cost `null`, never with another model's rate.
  - `openai_daybreak_blue` has no prices. Its rename is planned in `docs/plans/2026-12-20-openai-cyber-provider-rename.md`.
- **Output tokens.** These are counted as total minus prompt, never less than completion. Gemini reports thinking apart from completion; Anthropic and OpenAI include it. The one formula bills all three correctly.
- **Shell.**
  - `precmd` opens a turn and copies stdout.
  - `postcmd` closes it. A turn left open by Ctrl-C is closed by the next one.
  - `_send_alert_text` and `result` record the pasted text as inputs, and `run` records the tool name.
  - A turn is written when it called a model, carried pasted input, or was an analyst command (`alert`, `result`, `run`, `ask`). Housekeeping such as `help` is not written.
- **Cloud Run.** The workspace is ephemeral there, so `testlog export` copies both files to the common bucket under `testlogs/`.

## Prices as of 2026-12-20 (USD per 1M tokens, standard rate)

| Model | In | Out | Confidence |
|---|---|---|---|
| gemini-3.8-flash | 0.75 (1.50 from 2027-01-01) | 3.75 (7.50) | third-party trackers; ai.google.dev did not render |
| gemini-3.1-pro-preview | 2.00 | 12.00 | third-party trackers; prompts up to 200K |
| claude-sonnet-5-5 | 2.00 | 10.00 | Anthropic pricing table |
| claude-opus-5-5 | 4.00 | 20.00 | Anthropic pricing table |
| gpt-5.6-terra | 2.00 | 12.00 | OpenAI announcement and trackers agree |
| gpt-5.6-sol | 5.00 | 30.00 | **uncertain.** OpenAI showed $4 / $20 promotional through at least 2026-11-21; list price kept, so this may overstate |

Cache discounts and batch rates are ignored, and nothing in Event Mill uses either today.

## Tested

- `tests/framework/test_turn_log.py`, 26 tests:
  - prices: every foundation tier model is priced, the introductory switch, thinking arithmetic for each vendor shape, unknown is null and not zero;
  - the recorder: one ID across both files, a partial total, housekeeping skipped, output cap;
  - the dispatcher: a call logged with cost, a tier fallback logs both calls, log off records nothing;
  - shell turns: an alert, a paste at the prompt, `result`, housekeeping, stdout restored, an interrupted turn, the environment switch, status totals.
- Full suite: 2318 passed, 4 skipped, 26 more than before. Schemas valid. Ruff is clean on the new files, and the shell's ruff count is unchanged at 27.
- A real shell session driven from stdin with `--no-llm` (`alert`, `result`, `help`, `testlog status`) wrote two turns, skipped `help`, and the request IDs matched across files.

**Not run:** a live model call. The cost path is tested with fake clients only, so the first paid run is where token fields from each real SDK get confirmed. `testlog export` against a real bucket is also untested.
