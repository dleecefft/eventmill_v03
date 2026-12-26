# Build instructions: rename the OpenAI Daybreak provider to `openai_cyber`

Status: **built 2026-12-22**, with the changes listed in
`docs/change_log/2026-12-22-openai-cyber-provider.md`. Written 2026-12-20.
Priority: low. The operator does not need OpenAI right now. Nothing else depends
on this work; First Moves in particular uses the light tier of the first
configured provider (`gcp_gemini` by default) and needs no cyber model.

Read `CLAUDE.md` and `AGENTS.md` first. Work on a branch the operator names; do
not commit or push unless asked.

## Why

1. **Naming.** The Anthropic cyber provider is `anthropic_cyber` reading
   `ANTHROPIC_CYBER_API_KEY` from secret `eventmill-anthropic-cyber`. The OpenAI
   one is `openai_daybreak_blue` reading `OPENAI_DAYBREAK_API_KEY` from secret
   `eventmill-anthropic-daybreak` (an old mislabel: it holds an OpenAI key). The
   operator has already renamed the key in their local `.env` to
   **`OPENAI_CYBER_API_KEY`**, so until this lands the provider is unkeyed
   locally.
2. **OpenAI changed Daybreak.** It is no longer a separate model alias. Per
   OpenAI's help centre (articles 20001258 and 20001532, checked 2026-12-20):
   requests go to a mainline model with `access_programs: {"cyber": "daybreak_blue"}`
   in the Responses API body, from an API project where an org admin has
   enabled Daybreak (access is per project). Red adds cyber-specialised models,
   each needing its own approval. Event Mill still names
   `gpt-daybreak-blue-latest` and never sends `access_programs`.
   The operator's untracked `scripts/probe_foundation_models.py` already shows
   the new shape (lines 78-83, model `gpt-6-sol`). **Re-check both help
   articles before coding**; do not rely on this summary alone.

## Decisions (defaults chosen; confirm with the operator at session start)

| # | Decision | Default |
|---|---|---|
| 1 | Provider id | rename to `openai_cyber` |
| 2 | Old names | clean break, no aliases. The factory already refuses unknown ids with a clear error |
| 3 | GCP secret | default name becomes `eventmill-openai-cyber`; the operator creates it (Claude does not run gcloud against their project) |
| 4 | Scope | rename **and** the `access_programs` / model-id update together |
| 5 | Model ids | light `gpt-6-terra`, heavy `gpt-6-sol` — **unverified**; ask the operator, or keep one model on both tiers as the current file does |

## Name map

| Thing | Old | New |
|---|---|---|
| Key env var | `OPENAI_DAYBREAK_API_KEY` | `OPENAI_CYBER_API_KEY` |
| Provider id | `openai_daybreak_blue` | `openai_cyber` |
| Provider file | `framework/llm/providers/openai_daybreak_blue.json` | `framework/llm/providers/openai_cyber.json` (use `git mv`) |
| GCP secret default | `eventmill-anthropic-daybreak` | `eventmill-openai-cyber` |
| Secret override var | `EVENTMILL_SECRET_OPENAI_DAYBREAK` | `EVENTMILL_SECRET_OPENAI_CYBER` |
| Mount switch | `EVENTMILL_MOUNT_DAYBREAK` / `MOUNT_DAYBREAK` | `EVENTMILL_MOUNT_OPENAI_CYBER` / `MOUNT_OPENAI_CYBER` |
| Cloud Build substitution | `_SECRET_OPENAI_DAYBREAK` | `_SECRET_OPENAI_CYBER` |

Line numbers below are as of commit `f3ad564`; re-grep before editing.

## Steps

### 1. Provider file and client

- `git mv` the provider file to `openai_cyber.json`. Change `provider_id`,
  `display_name` ("OpenAI (Daybreak cyber access)"), both tiers' `api_key_env`
  to `OPENAI_CYBER_API_KEY`, and the model ids (decision 5). Rewrite `_verified`
  and `_vendor_note` for the new mechanism; keep it **UNVERIFIED** until
  `providers probe openai_cyber` has run. Keep `vendor: "openai"`.
- Add to its `request_constraints`:
  `"access_programs": {"cyber": "daybreak_blue"}`, with a `_note` citing the
  help article. Vendor facts live in the provider file (CLAUDE.md), so the
  client reads this field rather than branching on provider id.
- `framework/llm/clients/openai.py`: in both request builders (text path ~line
  392, document path ~line 530), copy `request_constraints.access_programs`
  into the request when present. `openai.json` has no such field, so `openai`
  requests are unchanged. Keep `store: False`.

### 2. Registry

- `framework/llm/factory.py:41-83`: rename the key in `PROVIDER_CLIENTS`,
  `PROVIDER_SECRETS` (value `("eventmill-openai-cyber",)`) and
  `PROVIDER_SDK_INSTALL`. Update the comments: drop the "anthropic substring"
  explanation; refer to `anthropic_cyber` as the sibling pattern.

### 3. Deploy scripts (run `bash -n` on each after editing)

- `cloud_install/deploy-cloudrun-secrets.sh`: 127-133 (mount switch and
  comment), 147-151 (secret default and override var), 172-173 (default list),
  331, 339-354 (preflight and error text, including the known-ids list), 395-396
  (mount `OPENAI_CYBER_API_KEY=${SECRET_OPENAI_CYBER}:latest`).
- `cloud_install/cloudbuild.yaml`: 124, 236, 268-271, 284.
- `cloud_install/deploy-cloudrun.sh`: 18, 127, 183, 185.
- `cloud_install/deploy-cloudrun-api.sh`: 84.
- `cloud_install/provision-secrets.sh`: 251-257, 315 (creates the secret: new
  name, new mount wording).
- `cloud_install/provision-gcp-project.sh`: 109 (placeholder secret list).
- `cloud_install/setup-deploy-server.sh`: 121, 131.
- `cloud_install/lab/lab-deploy.sh`: 18, 88, 149.
- `cloud_install/version/version.env.example`: ~line 40 comment.

### 4. Local config

- `docker-compose.yml`: 20, 44.
- `cloud_install/docker-compose.cloudrun.yml`: 27, 34.
- `.env.example`: 87-92 (key block and its comment, describe the
  per-project Daybreak toggle), 104, 122. **Do not edit the operator's `.env`.**

### 5. Tests

- `tests/framework/test_provider_registry.py`: 37, 74.
- `tests/framework/test_provider_vendor_identity.py`: ~14 uses of the id.
- `tests/framework/test_llm_dispatcher.py`: 759-761 (rename the test too).
- New tests in the OpenAI client tests (find the existing file with
  `grep -rl OpenAIClient tests/`): with a fake SDK, `openai_cyber` sends
  `access_programs == {"cyber": "daybreak_blue"}` on the text and document
  paths; `openai` sends no `access_programs`; both still send `store: False`.
- A registry test that `openai_daybreak_blue` is now refused as unknown.

### 6. Docs

- `cloud_install/README.md`: 140, 178, 337, 372, 429, 576, 593.
- `AGENTS.md`: status rows 27-36 and the vendor paragraph at 199-206. Add a row
  for the rename; keep the Daybreak history rows as history.
- `docs/specs/multi_provider_llm_clients.md`: add a short italic note after
  line 594 (same style as the Red-removed note). Do not rewrite the stage.
- New `docs/change_log/2026-12-XX-openai-cyber-provider.md` plus an index row in
  `docs/change_log/README.md`. Include the operator steps in section 8.
- **Do not edit** dated change logs (2026-09-14, 2026-10-10, 2026-10-27, …):
  they are history. **Ignore** the unrelated "daybreak" text matches in
  `framework/reference_data/mitre_relationships.json` and
  `plugins/threat_modeling/adversary_path_projector/schemas/projection_run.schema.json`.
- `scripts/probe_foundation_models.py` is the operator's untracked file: leave
  it unless they ask.

### 7. Verify (no paid calls)

```bash
grep -rn --exclude-dir=.git --exclude-dir=__pycache__ -i "daybreak" . \
  | grep -v "docs/change_log/2026-0\|docs/change_log/2026-10" \
  | grep -v "mitre_relationships\|projection_run.schema"
# expect only: AGENTS.md history rows, the spec note, the new change log,
# the provider file's _notes, the probe script
grep -rn "OPENAI_DAYBREAK" --exclude-dir=.git .   # expect: probe script only
PYTHONIOENCODING=utf-8 pytest -q
PYTHONIOENCODING=utf-8 python scripts/validate_schemas.py
ruff check framework tests
for f in cloud_install/*.sh cloud_install/lab/*.sh cloud_install/version/*.sh; do bash -n "$f"; done
```

Do **not** run `providers probe openai_cyber` or any live OpenAI call without
the operator's say-so; it is a paid call on a key with restricted access.

### 8. Operator steps (outside the repo; list them in the final report)

1. Create Secret Manager secret `eventmill-openai-cyber` with the key value and
   grant `eventmill-runner` access (same as `provision-secrets.sh` does), or
   keep the old secret by setting `EVENTMILL_SECRET_OPENAI_CYBER=eventmill-anthropic-daybreak`.
2. In `~/.eventmill/deploy.env` and `~/.eventmill/versions/*.env`, rename any
   `EVENTMILL_MOUNT_DAYBREAK` / `EVENTMILL_SECRET_OPENAI_DAYBREAK`, and replace
   `openai_daybreak_blue` in any `EVENTMILL_LLM_PROVIDERS` (it will be refused).
3. Have an OpenAI org admin enable Daybreak on the API project the key belongs
   to (per-project toggle; up to ~15 minutes to apply).
4. When ready: `providers probe openai_cyber`, then mark the provider file
   verified with the measured facts.
