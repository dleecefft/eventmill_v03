# Anthropic and OpenAI models updated, version 0.1.3

Date: 2026-12-29

| Provider | light | heavy |
|---|---|---|
| `anthropic`, `anthropic_cyber` | `claude-sonnet-5-5` to `claude-sonnet-5-6` | `claude-opus-5-5` to `claude-opus-5-6` |
| `openai` | `gpt-5.6-terra` to `gpt-6.2-sol` | `gpt-5.6-sol` to `gpt-6.3-astra` |
| `openai_cyber` | `gpt-5.6-terra`, unchanged | `gpt-5.6-sol`, unchanged |

- The OpenAI pair is the one already pinned in `scripts/probe_foundation_models.py`.
- `openai_cyber` stays: OpenAI's Daybreak guide requires Red approval for
  GPT-6.1 and later. The current models accept Blue or Red. This ends the rule
  that it names the same models as `openai`, so a different answer from the two
  may now be down to the model as well as the access. The test changed with it.
- Claude Opus 5.6 requires 30-day data retention unless the organisation is
  eligible for zero retention. Without it, the API answers 400.
- Calls that set no thinking level now run at medium effort on Claude Sonnet
  5.6. Claude Sonnet 5.5 defaulted to high.
- Claude prices are unchanged. OpenAI light is $2 / $10 per million tokens
  (was $2 / $12), heavy is $8 / $40 (was $5 / $30). Above 272,000 input tokens
  OpenAI bills the whole request at 2x input and 1.5x output, which the test
  log's cost estimate does not model.
- Both tiers of `gcp_gemini`, `anthropic`, `anthropic_cyber` and `openai`
  answered a live ping on 2026-12-29. `openai_cyber` was not called. PDF page
  costs were measured on earlier models.

Also in this change: the version is 0.1.3 in the banners,
`framework/__init__.py` and `pyproject.toml`, and there are two robot banners.
