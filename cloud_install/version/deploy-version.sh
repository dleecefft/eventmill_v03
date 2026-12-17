#!/bin/bash
# =============================================================================
# Event Mill — deploy one version, side by side with others
# =============================================================================
#
# A guard in front of cloud_install/deploy-cloudrun-secrets.sh. It adds no
# deploy logic of its own; it refuses to start that script unless:
#
#   1. the version guard passes (version-common.sh)
#   2. this checkout is on the branch the version file names (EVENTMILL_BRANCH)
#   3. framework/, plugins/, pyproject.toml and README.md have no uncommitted
#      changes, because the image is tagged with the commit SHA and would not
#      match it (ALLOW_DIRTY=1 to override; ignored with SKIP_BUILD=1)
#   4. every bucket of this version exists (run provision-version.sh first)
#   5. if the Cloud Run service already exists, it is serving THIS version's
#      bucket prefix, so a test branch can never be deployed over a service
#      that belongs to another version
#
# Usage (fresh shell):
#   source ~/.eventmill/versions/v03.env
#   DRY_RUN=1 bash cloud_install/version/deploy-version.sh v03   # check only
#   bash cloud_install/version/deploy-version.sh v03
#
# Every other deploy-cloudrun-secrets.sh setting (SKIP_BUILD, ALLOW_UNAUTH,
# CLOUD_RUN_MAX_INSTANCES, ...) passes through unchanged.
# =============================================================================

set -uo pipefail

# shellcheck source=version-common.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/version-common.sh"

DEPLOY_SCRIPT="${REPO_ROOT}/cloud_install/deploy-cloudrun-secrets.sh"

echo ""
echo "🚀 Event Mill — deploy version"
echo "========================================================="
version_guard "${1:-}"
VERSION="${EVENTMILL_VERSION}"

echo "🔍 Version checks..."

# 2. Branch
BRANCH_NOW="$(version_current_branch)"
if [ -n "${EVENTMILL_BRANCH:-}" ]; then
    if [ "${BRANCH_NOW}" = "${EVENTMILL_BRANCH}" ]; then
        echo "   ✓ Branch ${BRANCH_NOW}"
    else
        version_fail "Checkout is on '${BRANCH_NOW:-unknown}', version ${VERSION} deploys '${EVENTMILL_BRANCH}'."
        echo "       git -C ${REPO_ROOT} checkout ${EVENTMILL_BRANCH}"
    fi
else
    echo "   ⊘ EVENTMILL_BRANCH unset; deploying branch ${BRANCH_NOW:-unknown} unchecked"
fi

# 3. Clean image paths
if [ "${SKIP_BUILD:-0}" = "1" ]; then
    echo "   ⊘ SKIP_BUILD=1; no build, so the working tree is not checked"
elif [ -n "$(git -C "${REPO_ROOT}" status --porcelain -- "${IMAGE_PATHS[@]}" 2>/dev/null)" ]; then
    if [ "${ALLOW_DIRTY:-0}" = "1" ]; then
        version_warn "ALLOW_DIRTY=1: building uncommitted changes; the image tag will not match them"
    else
        version_fail "Uncommitted changes in paths that go into the image:"
        git -C "${REPO_ROOT}" status --short -- "${IMAGE_PATHS[@]}" | head -10 | sed 's/^/       /'
        echo "       Commit them, or ALLOW_DIRTY=1 to build anyway."
    fi
else
    echo "   ✓ Image paths committed ($(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null))"
fi

# 4. This version's buckets
mapfile -t PILLAR_SLUGS < <(version_pillar_slugs)
missing=0
for slug in "${PILLAR_SLUGS[@]}" common; do
    if ! gcloud storage buckets describe "gs://${BUCKET_PREFIX}-${slug}" \
            --project="${PROJECT_ID}" >/dev/null 2>&1; then
        version_fail "gs://${BUCKET_PREFIX}-${slug} not found"
        missing=$((missing + 1))
    fi
done
if [ "${missing}" -eq 0 ]; then
    echo "   ✓ $(( ${#PILLAR_SLUGS[@]} + 1 )) buckets with prefix ${BUCKET_PREFIX}"
else
    echo "       Run: bash cloud_install/version/provision-version.sh ${VERSION}"
fi

# 5. The service, if it exists, must already be this version's
if svc=$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" \
            --region="${REGION}" --format=export 2>/dev/null); then
    live_prefix=$(printf '%s\n' "${svc}" \
        | grep -A1 -E 'name:[[:space:]]*EVENTMILL_BUCKET_PREFIX[[:space:]]*$' \
        | sed -n 's/^[[:space:]]*value:[[:space:]]*//p' | head -1 | tr -d "\"'")
    if [ "${live_prefix}" = "${BUCKET_PREFIX}" ]; then
        echo "   ✓ ${SERVICE_NAME} exists and serves ${BUCKET_PREFIX}: this is an update"
    else
        version_fail "${SERVICE_NAME} exists but serves prefix '${live_prefix:-unknown}', not ${BUCKET_PREFIX}."
        echo "       It belongs to another version. Pick another CLOUD_RUN_SERVICE."
    fi
else
    echo "   ✓ ${SERVICE_NAME} does not exist yet: this is a new service"
fi

if [ "${FAILED}" -gt 0 ]; then
    echo ""
    echo "Version checks failed (${FAILED}). Nothing was built or deployed."
    exit 1
fi
echo ""

# EVENTMILL_DEPLOY_ENV is the version file (checked by the guard), so the
# deploy script's own config re-load picks up this version and nothing else.
echo "➡  Handing over to deploy-cloudrun-secrets.sh for ${VERSION}"
echo "   (service ${SERVICE_NAME}, prefix ${BUCKET_PREFIX}, config ${EVENTMILL_DEPLOY_ENV})"
echo ""
bash "${DEPLOY_SCRIPT}"
rc=$?
if [ "${rc}" -eq 0 ] && [ "${DRY_RUN:-0}" != "1" ]; then
    echo "Version ${VERSION} deployed from branch ${BRANCH_NOW:-unknown}."
fi
exit "${rc}"
