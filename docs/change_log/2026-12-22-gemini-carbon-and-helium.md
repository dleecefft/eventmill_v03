# Gemini tiers: Helium (light) and Carbon (heavy)

## What

| Tier | Was | Now | USD per 1M tokens, in / out |
|---|---|---|---|
| light | `gemini-3.8-flash` | `gemini-helium` | 1.50 / 7.50 (was 0.75 / 3.75 until 2026-12-31, then the same as Helium) |
| heavy | `gemini-3.1-pro-preview` | `gemini-4-carbon` | 4.00 / 20.00 (was 2.00 / 12.00) |

The operator chose the models. Limits, thinking levels and prices come from Google's model, pricing and developer-guide pages, read 2026-12-22. The old models keep their price entries, because an override or the fallback can still use them.

## Why more than two names changed

- **Default thinking.** Helium thinks at `high` when a call names no level; the framework budgets for `medium`. The client now sends the manifest's default level, so such calls do not cost more or lose a short reply to thinking.
- **Carbon's 32,768-token segments.** A non-streaming reply stops there with `finish_reason=CONTINUATION`. `google-genai` 2.30.1 and later fetches the rest and merges it, so `pyproject.toml` now requires that version. With an older SDK the client marks the reply `truncated`; before this change half a reply would have passed as whole.
- **Heavy fallback.** Now `gemini-3.1-pro-preview`, because Google limits access to Carbon.

`minimal` stays out of the light tier's levels, although Helium accepts it: the framework treats `low` as the shallowest everywhere.

## Before relying on it

- Remove `EVENTMILL_MODEL_HEAVY=gemini-3.1-pro-preview` from any `.env` or deploy configuration. It outranks the manifest, so the heavy tier stays on the old model while the shell still lists Carbon. `.env.example` no longer pins either tier.
- Run `pip install -e .` to get the newer SDK, and rebuild the Cloud Run image.

## Verified

- `models.get` finds both models with the local keys.
- `count_tokens` on a 1-page and an 11-page PDF gives 560 tokens a page on both, the figure the manifest already used.
- Helium: 20 live First Moves calls, all complete, served as `gemini-helium`.
- Full test suite on SDK 2.23.0; the dispatcher and provider tests also on 2.34.0.

## Open problem: Carbon blocks some security prompts

The 20 First Moves example alerts were sent to Carbon at `low` thinking. **Eight were blocked** (04, 05, 10, 12, 13, 15, 16, 17), with `prompt_feedback.block_reason=OTHER` and no message. Alert 05 was blocked on all three tries; the others were tried once. Helium answered all 20.

**Fixed the same day** in `2026-12-22-model-refusals.md`: the reason is now captured and shown. The blocks themselves remain.

Before that, the client did not read `prompt_feedback`, so a blocked prompt came back as `ok=True` with empty text and zero tokens. First Moves then sent its repair prompt, which does not carry the alert, and printed a card saying no alert was supplied.

`connect gemini-4-carbon` does not make First Moves use Carbon: the plugin's light tier still decides.

## Not run

- A Carbon reply longer than 32,768 tokens, so the merging has not been seen working here.
- The heavy-tier plugins on Carbon.
- PDF cost at `low` and `high` resolution, and a live PDF read, on either model.
- Nothing on Cloud Run.
