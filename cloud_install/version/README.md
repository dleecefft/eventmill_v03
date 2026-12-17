# Versioned deployments: several branches in one GCP project

Use these scripts to run a branch under test (v03, v04, ...) next to the
existing service without touching it. Each version gets:

| | Per version | Shared by all versions |
|---|---|---|
| Buckets | `<prefix>-<pillar>` for every pillar in `framework/cloud/resolver.py`, plus `<prefix>-common`, labelled `eventmill_version=<version>` | |
| Cloud Run | its own service, `event-mill-<version>` | the region |
| Image | `…/eventmill/event-mill-<version>:<commit>` | the Artifact Registry repo |
| Login | optional own pair, `eventmill-ttyd-user/cred-<version>` | otherwise the default pair |
| | | the project, the runtime service account `eventmill-runner`, the LLM key secrets, APIs and actAs grants |

The project must already be bootstrapped once by `provision-gcp-project.sh`.
These scripts never change project-wide resources.

## One-time: a config file per version

The config file holds your project ID, so keep it outside the repo:

```bash
mkdir -p ~/.eventmill/versions
cp cloud_install/version/version.env.example ~/.eventmill/versions/v03.env
nano ~/.eventmill/versions/v03.env      # set project, region, branch
```

## Every time: a fresh shell, source, then run

```bash
cd ~/eventmill_v03 && git checkout first-moves-prototype && git pull
source ~/.eventmill/versions/v03.env

DRY_RUN=1 bash cloud_install/version/provision-version.sh v03
bash cloud_install/version/provision-version.sh v03      # buckets, folders, optional login

DRY_RUN=1 bash cloud_install/version/deploy-version.sh v03
bash cloud_install/version/deploy-version.sh v03         # builds and deploys
```

Use a fresh shell for each version. Sourcing `~/.eventmill/deploy.env` or
another version's file in the same shell makes the guard refuse to run.

## What the guard checks

Both scripts stop before changing anything unless all of these hold:

- the version on the command line equals `EVENTMILL_VERSION` in your shell;
- `EVENTMILL_DEPLOY_ENV` points at a file that declares that same version. The
  version file sets this variable to its own path, so when
  `deploy-cloudrun-secrets.sh` reloads its config it reloads this version, not
  `~/.eventmill/deploy.env`;
- the bucket prefix and the service name both end in `-<version>`. The
  unversioned `event-mill` is never a valid target.

`provision-version.sh` also refuses any bucket labelled for a different
version.

`deploy-version.sh` also refuses:

- a checkout on a branch other than `EVENTMILL_BRANCH`;
- uncommitted changes under `framework/`, `plugins/`, `pyproject.toml` or
  `README.md`, because the image tag would name a commit it doesn't match
  (`ALLOW_DIRTY=1` overrides);
- a missing bucket of this version;
- an existing service that serves a different bucket prefix.

## Day to day

```bash
# What a version owns
gcloud storage buckets list --project=$GOOGLE_CLOUD_PROJECT \
    --filter="labels.eventmill_version=v03" --format="value(name)"

# Which services run, and on which prefix
gcloud run services list --project=$GOOGLE_CLOUD_PROJECT --region=$CLOUD_RUN_REGION

# Redeploy the same image after changing a secret (no build)
SKIP_BUILD=1 bash cloud_install/version/deploy-version.sh v03
```

## Retiring a version (by hand, on purpose)

Nothing here deletes anything. When a version is finished:

```bash
gcloud run services delete event-mill-v03 --region=$CLOUD_RUN_REGION --project=$GOOGLE_CLOUD_PROJECT
for b in $(gcloud storage buckets list --project=$GOOGLE_CLOUD_PROJECT \
             --filter="labels.eventmill_version=v03" --format="value(name)"); do
    echo "would delete gs://$b"     # check the list, then: gcloud storage rm -r gs://$b
done
```

## Limits

- Every version runs as `eventmill-runner`, so every version can read and
  write every other version's buckets. The prefix decides only which buckets a
  version uses by default. If you need real separation, give the version its
  own service account with `EVENTMILL_SA_NAME`.
- `cloudbuild.yaml` triggers, the PCAP trigger and `event-mill-api` are not
  versioned; they stay with the original deployment.
- The version file is bash (`BASH_SOURCE`); source it from bash, not zsh.
