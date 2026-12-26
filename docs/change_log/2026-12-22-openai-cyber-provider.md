# `openai_daybreak_blue` becomes `openai_cyber`

## Why

The name now matches `anthropic_cyber`, and the old secret name said "anthropic" while holding an OpenAI key. OpenAI also changed how Daybreak works: it is no longer a model alias but an access program that each request asks for. The old provider named `gpt-daybreak-blue-latest`, which OpenAI's current guide does not list, and never asked for the access.

## What

| Thing | Old | New |
|---|---|---|
| Provider | `openai_daybreak_blue` | `openai_cyber` |
| Key | `OPENAI_DAYBREAK_API_KEY` | `OPENAI_CYBER_API_KEY` |
| GCP secret | `eventmill-anthropic-daybreak` | `eventmill-openai-cyber` |
| Secret name override | `EVENTMILL_SECRET_OPENAI_DAYBREAK` | `EVENTMILL_SECRET_OPENAI_CYBER` |
| Mount switch | `EVENTMILL_MOUNT_DAYBREAK` | `EVENTMILL_MOUNT_OPENAI_CYBER` |
| Cloud Build substitution | `_SECRET_OPENAI_DAYBREAK` | `_SECRET_OPENAI_CYBER` |

- Requests from `openai_cyber` carry `access_programs: {"cyber": "daybreak_blue"}`, read from the provider file. `openai` requests are unchanged, and both still send `store: false`.
- No aliases. The old provider id is refused as unknown, and `deploy-cloudrun-secrets.sh` stops with a message if either old variable is still set.

## Different from the plan

- **Models.** The plan suggested `gpt-6-terra`, which is on none of OpenAI's pages. This uses `gpt-5.6-terra` and `gpt-5.6-sol`: both are listed for Daybreak Blue, they match `openai`, and their limits were measured there. `gpt-6-sol` is also listed and cheaper; try it with `EVENTMILL_MODEL_OPENAI_CYBER_HEAVY=gpt-6-sol`.
- **PDFs.** Because the models match, the provider now declares native PDF reading, as `anthropic_cyber` does.

## Operator steps

**Do these before the next deploy.** The cyber secret is mounted by default, so a deploy stops until it exists.

1. Create the secret `eventmill-openai-cyber` with the key, or keep the old one with `EVENTMILL_SECRET_OPENAI_CYBER=eventmill-anthropic-daybreak`, or skip it with `EVENTMILL_MOUNT_OPENAI_CYBER=0`. Cloud Build has no mount switch: use the first option or set `_SECRET_OPENAI_CYBER`.
2. In `~/.eventmill/deploy.env` and `~/.eventmill/versions/*.env`, rename the old variables and replace `openai_daybreak_blue` in `EVENTMILL_LLM_PROVIDERS`.
3. An OpenAI organisation owner enables Daybreak on the key's API project.
4. Run `providers probe openai_cyber`, then record what it shows in the provider file.

## Fix, 2026-12-26: only named providers are checked and mounted

A v03 deploy failed at Step 7, after the build, because `eventmill-openai-cyber` did not exist, although `EVENTMILL_LLM_PROVIDERS` left `openai_cyber` out. The mounts ignored that list, and the preflight never checked either cyber secret. In `deploy-cloudrun-secrets.sh`:

- `EVENTMILL_LLM_PROVIDERS` now decides, for all five providers, which keys are checked and mounted. A provider left out needs no secret. The web login pair is always checked.
- With the list unset, the default is unchanged: all five, less any switched off with `EVENTMILL_MOUNT_OPENAI_CYBER=0` or `EVENTMILL_MOUNT_ANTHROPIC_CYBER=0`. Those switches never add a provider the list leaves out.
- Step 3 also checks that each secret holds a version, so a missing or empty one stops before the build.

**The cost:** adding a provider to a shortened list takes a redeploy, not just a new secret version and a restart.

The script checks that a key exists, not that the vendor accepts it. Use `providers probe <id>` for that.

Tested by running the script against a fake `gcloud` (`tests/framework/test_deploy_secret_mounts.py`); not run against GCP. Cloud Build (`cloudbuild.yaml`) still checks and mounts all of them.

## Verified

Unit tests on the request sent for text and PDFs, the refused old id, and `bash -n` on every deploy script. OpenAI's Daybreak guide, models and pricing pages were read on 2026-12-22.

## Not run

No call was made on the cyber key, and nothing was deployed. `scripts/probe_foundation_models.py` still reads the old key name.
