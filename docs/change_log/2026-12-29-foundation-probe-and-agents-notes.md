# Foundation model probe aligned; AGENTS.md current state refreshed

Date: 2026-12-29. A standalone script and documentation; no application code changed.

**Why.** `scripts/probe_foundation_models.py` still used `openai_daybreak`,
`OPENAI_DAYBREAK_API_KEY` and its own list of models, so it could test something Event Mill does
not use. `AGENTS.md` described 2026-09-14 as the present.

## `scripts/probe_foundation_models.py`

- Labelled as a separate experiment. The release check is `providers probe` in the shell, which
  runs the application's own clients.
- Event Mill's providers, models, key names and Daybreak request now come from the provider files.
  The pinned model list is gone, and so is the fallback to `OPENAI_DAYBREAK_KEY`.
- `--run` calls Gemini, Anthropic and OpenAI only. The cyber providers, DeepSeek and Kimi are
  called only when named with `--provider`.
- No longer probed: `claude-mythos-5-2` on the Anthropic cyber key and `gpt-6-sol` on the OpenAI
  one. The cyber providers are probed on the models Event Mill uses.
- Replies may use up to 1,024 tokens on Anthropic and OpenAI, because thinking counts against the cap.

Checked by listing the calls and building every request body offline. Nothing was sent.

## `AGENTS.md`

- "Where the work stands" describes 0.1.3. The Daybreak Red and Blue rows are gone; one line says
  the old ids are refused. History is in the entries of 2026-09-14, 2026-10-10 and 2026-12-22.
- All five providers are in the model table.
- Test, schema, lint and manifest-validator figures were measured again.
- `CLAUDE.md` and `README.md`: plugin, validator and provider counts corrected.
