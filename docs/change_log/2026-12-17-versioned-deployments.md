# 2026-12-17: versioned deployments in one project

## What

New `cloud_install/version/`:

- `version.env.example` is a per-version config template (copy it to
  `~/.eventmill/versions/<v>.env`).
- `version-common.sh` holds the shared version guard.
- `provision-version.sh <v>` creates or adopts that version's buckets: every
  pillar slug in `framework/cloud/resolver.py`, plus common. It labels them
  `eventmill_version=<v>`, grants `eventmill-runner` objectAdmin, creates the
  common folders, and can make a one-off copy of another version's common
  bucket and set up its own web-terminal login.
- `deploy-version.sh <v>` checks the guard, the branch, uncommitted code, the
  buckets and that the service belongs to this version, then hands over to
  `deploy-cloudrun-secrets.sh` unchanged.

## Why

Several branches under test need to run in the same project. They differ
only in bucket prefix and Cloud Run service name, so the costly mistake is
running a script with the wrong config loaded. The default `deploy.env` names
the original `event-mill` service, and only project, region and prefix survive
the deploy script's config reload.

`provision-gcp-project.sh` creates three pillar buckets. The runtime knows
six (cloud-investigation, risk-assessment and incident-response were never
provisioned). The new script reads the slugs from the resolver, so a pillar
added in code gets its bucket without anyone editing the script.

## Tested

The guard and both scripts were run in Git Bash against a fake `gcloud`:

- refusals: nothing sourced, the wrong version, the prefix or service not
  versioned, a config file for another version, a bad label, a bucket owned by
  another version, the wrong branch, uncommitted image paths, and a service
  serving another prefix;
- a dry run changes nothing, a full run creates the 7 buckets, and a re-run is
  idempotent;
- the hand-off: `deploy-cloudrun-secrets.sh` loaded the version file and
  targeted `event-mill-v03`, `evtm-v03` and `event-mill-v03:<sha>`.

## Live

The operator provisioned and deployed v03 in the project that holds v011 on
2026-12-17, with `provision-version.sh v03` and `deploy-version.sh v03`. The
v03 service came up on its own buckets, and v011 was untouched. v03 was later
redeployed with the paste fix (`d06d802`) and tested in its web TTY (see
`2026-12-17-first-moves-paste-at-prompt.md`).

## Using it for more branches

Each branch under test gets a file `~/.eventmill/versions/<v>.env`, copied from
`cloud_install/version/version.env.example`, and the same two commands. Buckets
are labelled `eventmill_version=<v>`, so what a version owns can be listed and
retired on purpose. Nothing in these scripts deletes anything. See
`cloud_install/version/README.md`.

## Follow-up: the deploy preflight checks every bucket

`deploy-cloudrun-secrets.sh` Step 3 and its end-of-run summary listed four
buckets: three pillars and common. Both now use one list:

- every pillar slug in `framework/cloud/resolver.py`, plus common;
- when `EVENTMILL_VERSION` is set (a versioned deploy), every bucket labelled
  `eventmill_version=<version>`.

A missing bucket fails a versioned deploy. For an unversioned deploy, a
missing bucket outside the original four is a warning, because
`provision-gcp-project.sh` never created cloud-investigation, risk-assessment
or incident-response, and failing on them would block existing deployments
such as v011 on their next redeploy.

Tested with a fake `gcloud`:

- v03 with all seven buckets plus an extra labelled one: 8 checked, passes;
- v03 with incident-response missing: fails with the provision command;
- unversioned v011 with only the original four: three warnings, passes.

## Fix 2026-12-20: the version template no longer pins the provider list

`version.env.example` exported
`EVENTMILL_LLM_PROVIDERS="gcp_gemini anthropic openai"`. That value replaces
the list `deploy-cloudrun-secrets.sh` builds when the variable is unset (the
three foundation providers plus `openai_daybreak_blue` and `anthropic_cyber`
when their switches are on). So v03, deployed from a copy of the template,
dropped `anthropic_cyber` with no error, even though its key was provisioned.

The line is now commented out, with a note that setting it replaces the
automatic list. Copies made earlier keep the line until edited by hand.

**Verified live:** with the line removed from `~/.eventmill/versions/v03.env`
and v03 redeployed, `models` lists Claude Sonnet 5.5 (CVP) and Claude Opus 5.5
(CVP) under `anthropic_cyber`. No code changed; no tests apply.
