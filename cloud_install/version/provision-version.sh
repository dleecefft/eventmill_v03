#!/bin/bash
# =============================================================================
# Event Mill — provision one version's storage, side by side with others
# =============================================================================
#
# Creates the bucket set for one version of Event Mill (one branch under test)
# in a project that provision-gcp-project.sh has already bootstrapped. Runs
# only after the version guard passes (see version-common.sh).
#
# Creates or adopts, for prefix P = ${EVENTMILL_BUCKET_PREFIX}:
#   gs://P-<pillar>   one per pillar in framework/cloud/resolver.py, 90-day expiry
#   gs://P-common     shared reference data, 365-day expiry, folder placeholders
# Each bucket gets the label eventmill_version=<version> and gives
# eventmill-runner objectAdmin. A bucket already labelled for a DIFFERENT
# version stops the run before anything changes.
#
# Optional, from the version file:
#   EVENTMILL_COPY_COMMON_FROM   copy another version's common bucket once
#   EVENTMILL_SECRET_TTYD_USER / _CRED   a login of this version's own
#
# Does NOT touch project-wide resources: APIs, the service account, Artifact
# Registry, the LLM key secrets and the actAs grants are shared by every
# version and belong to provision-gcp-project.sh.
#
# Usage (fresh shell):
#   source ~/.eventmill/versions/v03.env
#   DRY_RUN=1 bash cloud_install/version/provision-version.sh v03   # check only
#   bash cloud_install/version/provision-version.sh v03
#
# List what a version owns:
#   gcloud storage buckets list --project=<project> \
#       --filter="labels.eventmill_version=v03" --format="value(name)"
#
# Idempotent: safe to re-run.
# =============================================================================

set -uo pipefail

# shellcheck source=version-common.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/version-common.sh"

DRY_RUN="${DRY_RUN:-0}"

echo ""
echo "🧩 Event Mill — provision version storage"
echo "========================================================="
version_guard "${1:-}"

VERSION="${EVENTMILL_VERSION}"
LABEL_KEY="eventmill_version"
COMMON_FOLDERS=(mitre capec cisa vendor_advisories threat_actors campaigns
                vulnerabilities generated/threat_report_analyzer exports)
COPY_FROM="${EVENTMILL_COPY_COMMON_FROM:-}"
TTYD_USER_SECRET="${EVENTMILL_SECRET_TTYD_USER:-}"
TTYD_CRED_SECRET="${EVENTMILL_SECRET_TTYD_CRED:-}"

mapfile -t PILLAR_SLUGS < <(version_pillar_slugs)
if [ "${#PILLAR_SLUGS[@]}" -eq 0 ]; then
    echo "ERROR: no pillar slugs found in ${RESOLVER_PY}."
    echo "       Is this a complete Event Mill checkout?"
    exit 1
fi
BUCKETS=()
for slug in "${PILLAR_SLUGS[@]}"; do
    BUCKETS+=("${BUCKET_PREFIX}-${slug}")
done
COMMON_BUCKET="${BUCKET_PREFIX}-common"
BUCKETS+=("${COMMON_BUCKET}")

BRANCH_NOW="$(version_current_branch)"

echo "Version:        ${VERSION}"
echo "Project:        ${PROJECT_ID}"
echo "Region:         ${REGION}"
echo "Bucket prefix:  ${BUCKET_PREFIX}"
echo "Service (later):${SERVICE_NAME}"
echo "Runtime SA:     ${SA_EMAIL}"
echo "Checkout:       ${REPO_ROOT} (branch ${BRANCH_NOW:-unknown})"
echo "Buckets:"
for b in "${BUCKETS[@]}"; do
    echo "   gs://${b}"
done
[ -n "${COPY_FROM}" ] && echo "Copy common:    gs://${COPY_FROM}-common -> gs://${COMMON_BUCKET} (first run only)"
[ -n "${TTYD_USER_SECRET}${TTYD_CRED_SECRET}" ] && \
    echo "Own login:      ${TTYD_USER_SECRET:-<default>} / ${TTYD_CRED_SECRET:-<default>}"
echo ""

if [ -n "${EVENTMILL_BRANCH:-}" ] && [ -n "${BRANCH_NOW}" ] \
   && [ "${BRANCH_NOW}" != "${EVENTMILL_BRANCH}" ]; then
    echo "⚠  The version file names branch ${EVENTMILL_BRANCH}, but this checkout is"
    echo "   on ${BRANCH_NOW}. Provisioning does not depend on the code, so this"
    echo "   continues; deploy-version.sh will refuse until they match."
    echo ""
    WARNED=$((WARNED + 1))
fi

# ---------------------------------------------------------------------------
# Section 1: Preflight. Nothing changes until every check passes.
# ---------------------------------------------------------------------------
echo "🔍 Section 1: Preflight..."

if err=$(gcloud projects describe "${PROJECT_ID}" 2>&1 >/dev/null); then
    echo "   ✓ Project ${PROJECT_ID} accessible"
else
    version_report_error "Project ${PROJECT_ID}" "${err}"
    exit 1
fi

# A geo-blocked or unauthenticated host would report every bucket as missing.
if err=$(gcloud storage ls --project="${PROJECT_ID}" 2>&1 >/dev/null); then
    echo "   ✓ Cloud Storage API reachable"
else
    version_report_error "Cloud Storage API" "${err}"
    echo "     Aborting: bucket checks would be unreliable."
    exit 1
fi

if gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "   ✓ Runtime SA ${SA_EMAIL}"
else
    version_fail "Runtime SA ${SA_EMAIL} not found. This project has not been"
    echo "     bootstrapped: run cloud_install/provision-gcp-project.sh once first."
fi

AR_REPO="${EVENTMILL_AR_REPO:-eventmill}"
if gcloud artifacts repositories describe "${AR_REPO}" \
        --project="${PROJECT_ID}" --location="${REGION}" >/dev/null 2>&1; then
    echo "   ✓ Artifact Registry ${AR_REPO} in ${REGION}"
else
    version_warn "Artifact Registry ${AR_REPO} not found in ${REGION}; deploy will fail."
    echo "     Check CLOUD_RUN_REGION matches the other versions."
fi

# Ownership: every bucket in this set is either absent, unlabelled, or ours.
for b in "${BUCKETS[@]}"; do
    if owner=$(gcloud storage buckets describe "gs://${b}" --project="${PROJECT_ID}" \
                  --format="value(labels.${LABEL_KEY})" 2>/dev/null); then
        if [ -n "${owner}" ] && [ "${owner}" != "${VERSION}" ]; then
            version_fail "gs://${b} belongs to version '${owner}', not '${VERSION}'."
        fi
    fi
done

if [ -n "${COPY_FROM}" ]; then
    if [ "${COPY_FROM}" = "${BUCKET_PREFIX}" ]; then
        version_fail "EVENTMILL_COPY_COMMON_FROM is this version's own prefix."
    elif gcloud storage buckets describe "gs://${COPY_FROM}-common" \
            --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "   ✓ Copy source gs://${COPY_FROM}-common"
    else
        version_fail "Copy source gs://${COPY_FROM}-common not found (give the prefix, not a URL)."
    fi
fi

if [ "${FAILED}" -gt 0 ]; then
    echo ""
    echo "Preflight failed (${FAILED}). Nothing was changed."
    exit 1
fi
echo ""

if [ "${DRY_RUN}" = "1" ]; then
    echo "DRY_RUN=1 — preflight passed, stopping before any changes."
    exit 0
fi

# ---------------------------------------------------------------------------
# Section 2: Buckets
# ---------------------------------------------------------------------------
echo "📦 Section 2: Buckets (region ${REGION})..."
LIFECYCLE_90D=$(mktemp "${TMPDIR:-/tmp}/eventmill-lifecycle-90d.XXXXXX")
LIFECYCLE_365D=$(mktemp "${TMPDIR:-/tmp}/eventmill-lifecycle-365d.XXXXXX")
trap 'rm -f "${LIFECYCLE_90D}" "${LIFECYCLE_365D}"' EXIT
printf '{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 90}}]}\n'  > "${LIFECYCLE_90D}"
printf '{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 365}}]}\n' > "${LIFECYCLE_365D}"

ensure_bucket() {
    local bucket="$1" lifecycle="$2" err="" loc=""
    if loc=$(gcloud storage buckets describe "gs://${bucket}" --project="${PROJECT_ID}" \
                --format="value(location)" 2>/dev/null); then
        if [ -n "${loc}" ] && [ "${loc,,}" != "${REGION,,}" ]; then
            version_warn "gs://${bucket} exists in ${loc}, not ${REGION}"
        else
            echo "   ✓ Exists: gs://${bucket}"
        fi
    elif err=$(gcloud storage buckets create "gs://${bucket}" \
                  --project="${PROJECT_ID}" \
                  --location="${REGION}" \
                  --uniform-bucket-level-access 2>&1 >/dev/null); then
        echo "   ✓ Created: gs://${bucket}"
    else
        version_report_error "Create gs://${bucket}" "${err}"
        if echo "${err}" | grep -qiE "already own|already exists|not available|409"; then
            echo "       Bucket names are global; another project may own it."
        fi
        FAILED=$((FAILED + 1))
        return 1
    fi

    if ! err=$(gcloud storage buckets update "gs://${bucket}" \
                  --project="${PROJECT_ID}" \
                  --lifecycle-file="${lifecycle}" \
                  --update-labels="${LABEL_KEY}=${VERSION},app=eventmill" 2>&1 >/dev/null); then
        version_warn "gs://${bucket}: lifecycle or label not applied"
        echo "${err}" | head -2 | sed 's/^/       /'
    fi
    if ! err=$(gcloud storage buckets add-iam-policy-binding "gs://${bucket}" \
                  --project="${PROJECT_ID}" \
                  --member="serviceAccount:${SA_EMAIL}" \
                  --role="roles/storage.objectAdmin" \
                  --quiet 2>&1 >/dev/null); then
        version_report_error "objectAdmin for ${SA_NAME} on gs://${bucket}" "${err}"
        FAILED=$((FAILED + 1))
    fi
}

for slug in "${PILLAR_SLUGS[@]}"; do
    ensure_bucket "${BUCKET_PREFIX}-${slug}" "${LIFECYCLE_90D}"
done
ensure_bucket "${COMMON_BUCKET}" "${LIFECYCLE_365D}"
echo ""

# ---------------------------------------------------------------------------
# Section 3: Common bucket folders
# ---------------------------------------------------------------------------
echo "📁 Section 3: Common bucket folders..."
for folder in "${COMMON_FOLDERS[@]}"; do
    dest="gs://${COMMON_BUCKET}/${folder}/.keep"
    if gcloud storage objects describe "${dest}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "   ✓ ${folder}/"
    elif printf '' | gcloud storage cp - "${dest}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "   ✓ ${folder}/ (created)"
    else
        version_warn "${folder}/ placeholder not created (non-fatal)"
    fi
done
echo ""

# ---------------------------------------------------------------------------
# Section 4: Copy reference data from another version, once
# ---------------------------------------------------------------------------
# A marker records the copy. Re-running rsync later would overwrite files this
# version has since changed with the source version's copies.
if [ -n "${COPY_FROM}" ]; then
    echo "📋 Section 4: Copy common data from ${COPY_FROM}..."
    marker="gs://${COMMON_BUCKET}/.eventmill/copied-from-${COPY_FROM}"
    if gcloud storage objects describe "${marker}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "   ✓ Already copied (marker ${marker}); skipped"
    elif err=$(gcloud storage rsync "gs://${COPY_FROM}-common" "gs://${COMMON_BUCKET}" \
                  --recursive --project="${PROJECT_ID}" 2>&1 >/dev/null); then
        date -u +%Y-%m-%dT%H:%M:%SZ | gcloud storage cp - "${marker}" \
            --project="${PROJECT_ID}" >/dev/null 2>&1 \
            || version_warn "copy done but marker not written; a re-run will copy again"
        echo "   ✓ Copied gs://${COPY_FROM}-common -> gs://${COMMON_BUCKET}"
    else
        version_report_error "rsync from gs://${COPY_FROM}-common" "${err}"
        FAILED=$((FAILED + 1))
    fi
    echo ""
fi

# ---------------------------------------------------------------------------
# Section 5: This version's own web-terminal login (optional)
# ---------------------------------------------------------------------------
ensure_secret() {
    local secret="$1" label="$2" hidden="$3" value="" err=""
    if gcloud secrets describe "${secret}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "   ✓ Exists: ${secret}"
    elif [ ! -t 0 ]; then
        version_fail "${secret} missing and no terminal to prompt for the ${label}. Create it with:"
        echo "       printf '%s' '<${label}>' | gcloud secrets create ${secret} \\"
        echo "           --project=${PROJECT_ID} --data-file=-"
        return 1
    else
        if [ "${hidden}" = "1" ]; then
            read -r -s -p "   ${label} for ${secret}: " value; echo ""
        else
            read -r -p "   ${label} for ${secret}: " value
        fi
        if [ -z "${value}" ] || [ "${value}" = "placeholder" ]; then
            version_fail "${secret}: empty or 'placeholder' value refused"
            return 1
        fi
        if err=$(printf '%s' "${value}" | gcloud secrets create "${secret}" \
                    --project="${PROJECT_ID}" --data-file=- \
                    --labels="app=eventmill,${LABEL_KEY}=${VERSION}" 2>&1 >/dev/null); then
            echo "   ✓ Created: ${secret}"
        else
            version_report_error "Create ${secret}" "${err}"
            FAILED=$((FAILED + 1))
            return 1
        fi
        value=""
    fi
    # Cloud Run rejects a revision whose runtime SA cannot read a mounted
    # secret, and deploy-cloudrun-secrets.sh only verifies, never grants.
    if ! err=$(gcloud secrets add-iam-policy-binding "${secret}" \
                  --project="${PROJECT_ID}" \
                  --member="serviceAccount:${SA_EMAIL}" \
                  --role="roles/secretmanager.secretAccessor" \
                  --quiet 2>&1 >/dev/null); then
        version_report_error "secretAccessor for ${SA_NAME} on ${secret}" "${err}"
        FAILED=$((FAILED + 1))
        return 1
    fi
    echo "     ${SA_NAME} can read ${secret}"
}

if [ -n "${TTYD_USER_SECRET}${TTYD_CRED_SECRET}" ]; then
    echo "🔑 Section 5: Web-terminal login for ${VERSION}..."
    if [ -z "${TTYD_USER_SECRET}" ] || [ -z "${TTYD_CRED_SECRET}" ]; then
        version_fail "Set both EVENTMILL_SECRET_TTYD_USER and EVENTMILL_SECRET_TTYD_CRED, or neither."
    else
        ensure_secret "${TTYD_USER_SECRET}" "username" 0
        ensure_secret "${TTYD_CRED_SECRET}" "password" 1
    fi
    echo ""
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "========================================================="
if [ "${FAILED}" -eq 0 ] && [ "${WARNED}" -eq 0 ]; then
    echo "✅ ${VERSION} storage ready."
elif [ "${FAILED}" -eq 0 ]; then
    echo "✅ ${VERSION} storage ready with ${WARNED} warning(s); review above."
else
    echo "❌ ${FAILED} error(s), ${WARNED} warning(s). Fix and re-run; it is idempotent."
fi
echo "========================================================="
echo ""
echo "Owned by ${VERSION}:"
echo "   gcloud storage buckets list --project=${PROJECT_ID} \\"
echo "       --filter=\"labels.${LABEL_KEY}=${VERSION}\" --format=\"value(name)\""
echo ""
echo "Next, from this checkout on branch ${EVENTMILL_BRANCH:-<any>}:"
echo "   DRY_RUN=1 bash cloud_install/version/deploy-version.sh ${VERSION}"
echo "   bash cloud_install/version/deploy-version.sh ${VERSION}"
echo ""
[ "${FAILED}" -eq 0 ] || exit 1
exit 0
