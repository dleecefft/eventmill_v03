# Model refusals are captured, with the reason

## Why

Carbon blocked 8 of 20 example alerts. The Gemini client returned each block as a successful empty reply, so First Moves told the analyst that no alert had been supplied. The operator's decision is to accept refusals, collect the reasons, and let the reason steer the harness.

## What

- **`LLMResponse.refusal`** (new `LLMRefusal`): stage, reason in the provider's words, message, flagged categories, whether it was explained, and the provider's request ID.
- **Gemini**: reads `prompt_feedback` and the stop reasons that mean a withheld reply, on the text, document and image paths. Blocks returned as an HTTP 400 are covered too.
- **OpenAI**: `cyber_policy`, `bio_policy` and similar codes were classed as malformed requests, and a refusal written by the model came back as an empty success. Both are now refusals.
- **Anthropic**: already detected; now keeps the category, explanation and request ID.
- **Dispatcher**: one place records every refusal to `workspace/logs/refusals.jsonl` and tells the analyst, for all tools. The record is always on, because it holds no prompt text. No other tier or provider is tried.
- **First Moves**: the card is headed MODEL REFUSED and falls back to pack rules. A refused or empty reply is no longer sent for repair.
- **`threat_report_analyzer` and `threat_intel_ingester`**: a refusal of the PDF, a page batch, a text section or the synthesis now ends the run with `LLM_QUERY_FAILED`. Both used to answer a refused PDF by sending the same report again as text. Ordinary failures, such as a timeout, still fall back.
- **Advice by reason**: each provider file has a `verified_access` block. A cyber reason points to that vendor's verified program and the matching Event Mill provider. An unexplained block does not.
- **Shell**: `testlog status` counts refusals, `testlog export` includes the file, and the turn line shows how many calls were refused.
- **Guide**: `docs/guides/model_refusals.md`.

## Behaviour to know about

A Gemini reply stopped part-way for safety used to return its partial text as a success. It is now a failure and the partial text is dropped, as the other two clients already did.

Stopping costs something in `threat_intel_ingester`: batches finished before the refusal are discarded, and the regex-only list is not returned either. It was chosen because a partial indicator list reads like a complete one.

## Not done

- The reason changes the advice shown, not what the tools do next. Every refusal stops that request.
- Other tools that fall back after a failed call (regex, rules or static output) still do, after the refusal has been shown and recorded.
- No prompt was changed.

## Verified

Unit tests use the response shape Carbon returned, and SDK-shaped fakes for OpenAI and Anthropic. No live call was made after the change.
