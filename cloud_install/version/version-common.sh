#!/bin/bash
# =============================================================================
# Event Mill — versioned deployments, shared guard
# =============================================================================
#
# Sourced by provision-version.sh and deploy-version.sh, never run directly.
#
# Several versions of Event Mill (one per branch under test) live in one GCP
# project. They differ only by bucket prefix and Cloud Run service name, so
# the costly mistake is running a script with the wrong version's settings
# loaded: the default config (~/.eventmill/deploy.env) names the original
# service, and deploying a test branch over it replaces production.
#
# version_guard <version> refuses to continue unless ALL of these hold:
#   1. <version> is a valid label (lowercase, digits, hyphens; 1-20 chars)
#   2. EVENTMILL_VERSION was sourced and equals <version>
#   3. EVENTMILL_DEPLOY_ENV names an existing file that itself declares
#      EVENTMILL_VERSION="<version>", so the file child scripts re-load is the
#      same version you sourced
#   4. GOOGLE_CLOUD_PROJECT and CLOUD_RUN_REGION are set
#   5. EVENTMILL_BUCKET_PREFIX and CLOUD_RUN_SERVICE both end in -<version>
# =============================================================================

VERSION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${VERSION_DIR}/../.." && pwd)"
RESOLVER_PY="${REPO_ROOT}/framework/cloud/resolver.py"

# Paths Dockerfile.cloudrun copies into the image. Uncommitted changes here
# mean the image would not match the commit it is tagged with.
IMAGE_PATHS=(framework plugins pyproject.toml README.md)

FAILED=0
WARNED=0

version_fail() {
    echo "   ✗ $*"
    FAILED=$((FAILED + 1))
}

version_warn() {
    echo "   ⚠ $*"
    WARNED=$((WARNED + 1))
}

# Report a gcloud failure with what gcloud actually said.
version_report_error() {
    local label="$1" err="$2"
    echo "   ✗ ${label}"
    echo "${err}" | head -5 | sed 's/^/       /'
    if echo "${err}" | grep -qi "not available in your location"; then
        echo "       Google geo-blocked this client IP; see AGENTS.md."
    fi
}

version_guard() {
    local want="${1:-}" errors=0

    echo "🔒 Version guard"
    if [ -z "${want}" ]; then
        echo "   ✗ No version given. Usage: $(basename "$0") <version>   e.g. v03"
        exit 2
    fi
    if ! [[ "${want}" =~ ^[a-z0-9][a-z0-9-]{0,19}$ ]]; then
        echo "   ✗ '${want}' is not a valid version label."
        echo "     Lowercase letters, digits and hyphens, 1-20 characters: it goes"
        echo "     into bucket names, a service name and a GCP label value."
        exit 2
    fi

    if [ -z "${EVENTMILL_VERSION:-}" ]; then
        echo "   ✗ EVENTMILL_VERSION is not set: no version file has been sourced."
        echo "       source ~/.eventmill/versions/${want}.env"
        echo "     (template: cloud_install/version/version.env.example)"
        exit 2
    fi
    if [ "${EVENTMILL_VERSION}" != "${want}" ]; then
        echo "   ✗ You asked for '${want}' but this shell has '${EVENTMILL_VERSION}' sourced."
        echo "     Open a fresh shell and: source ~/.eventmill/versions/${want}.env"
        exit 2
    fi
    echo "   ✓ EVENTMILL_VERSION=${EVENTMILL_VERSION}"

    if [ -z "${EVENTMILL_DEPLOY_ENV:-}" ] || [ ! -f "${EVENTMILL_DEPLOY_ENV}" ]; then
        echo "   ✗ EVENTMILL_DEPLOY_ENV does not name an existing file."
        echo "     The version file must end with the EVENTMILL_DEPLOY_ENV line from"
        echo "     the template, so child scripts re-load this version and not"
        echo "     ~/.eventmill/deploy.env."
        errors=$((errors + 1))
    elif ! grep -Eq "^[[:space:]]*(export[[:space:]]+)?EVENTMILL_VERSION=[\"']?${want}[\"']?[[:space:]]*(#.*)?$" \
            "${EVENTMILL_DEPLOY_ENV}"; then
        echo "   ✗ ${EVENTMILL_DEPLOY_ENV} does not declare EVENTMILL_VERSION=\"${want}\"."
        echo "     Child scripts re-load that file, so they would run another version."
        errors=$((errors + 1))
    else
        echo "   ✓ Config file ${EVENTMILL_DEPLOY_ENV}"
    fi

    if [ -z "${GOOGLE_CLOUD_PROJECT:-}" ]; then
        echo "   ✗ GOOGLE_CLOUD_PROJECT is empty in the version file."
        errors=$((errors + 1))
    fi
    if [ -z "${CLOUD_RUN_REGION:-}" ]; then
        echo "   ✗ CLOUD_RUN_REGION is empty in the version file. It must match the"
        echo "     region the other versions use; the image path embeds it."
        errors=$((errors + 1))
    fi

    case "${EVENTMILL_BUCKET_PREFIX:-}" in
        *-"${want}")
            echo "   ✓ Bucket prefix ${EVENTMILL_BUCKET_PREFIX}" ;;
        *)
            echo "   ✗ EVENTMILL_BUCKET_PREFIX='${EVENTMILL_BUCKET_PREFIX:-}' must end in -${want}."
            errors=$((errors + 1)) ;;
    esac
    case "${CLOUD_RUN_SERVICE:-}" in
        *-"${want}")
            echo "   ✓ Cloud Run service ${CLOUD_RUN_SERVICE}" ;;
        *)
            echo "   ✗ CLOUD_RUN_SERVICE='${CLOUD_RUN_SERVICE:-}' must end in -${want}."
            echo "     (The unversioned default 'event-mill' is never a valid target here.)"
            errors=$((errors + 1)) ;;
    esac

    if [ "${errors}" -gt 0 ]; then
        echo ""
        echo "Version guard failed. Nothing was changed."
        exit 2
    fi

    PROJECT_ID="${GOOGLE_CLOUD_PROJECT}"
    REGION="${CLOUD_RUN_REGION}"
    BUCKET_PREFIX="${EVENTMILL_BUCKET_PREFIX}"
    SERVICE_NAME="${CLOUD_RUN_SERVICE}"
    SA_NAME="${EVENTMILL_SA_NAME:-eventmill-runner}"
    SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
    echo ""
}

# The branch this checkout is on, or empty when git is unavailable.
version_current_branch() {
    git -C "${REPO_ROOT}" branch --show-current 2>/dev/null || true
}

# Pillar bucket slugs, read from the runtime resolver so a pillar added in code
# gets its bucket here without anyone editing this script.
version_pillar_slugs() {
    if [ ! -f "${RESOLVER_PY}" ]; then
        return 1
    fi
    sed -n '/^PILLAR_SLUGS/,/^}/p' "${RESOLVER_PY}" | grep -o '"[a-z0-9-]*"' | tr -d '"'
}
