#!/usr/bin/env bash
# =============================================================================
# Azure Resource Guardian — container image build & push
# =============================================================================
#
# Builds and pushes backend, worker, and frontend images to GitHub Container Registry
# (ghcr.io/jahmed-cloud). Set ARG_REGISTRY to push elsewhere, e.g. ARG_REGISTRY=docker.io/jahmed22.
# Default: linux/amd64 only (fast — ~5 min).
# Optional: add --arm to also build linux/arm64 (slow — ~60 min, uses QEMU).
#
# Prerequisites:
#   1. gh auth refresh -h github.com -s write:packages   (once)
#      gh auth token | docker login ghcr.io -u jahmed-cloud --password-stdin
#   2. docker buildx create --use --name arg-builder --driver docker-container --bootstrap
#      (one-time setup — only needed for --arm builds)
#
# Usage:
#   ./build-push.sh              # amd64 only, push
#   ./build-push.sh --arm        # amd64 + arm64 (multi-arch), push
#   ./build-push.sh --no-push    # amd64 only, build locally (no push)
#   ./build-push.sh --arm --no-push  # multi-arch, local only
#
# Images pushed:
#   ghcr.io/jahmed-cloud/azure-resource-guardian-backend:<commit> + :latest
#   ghcr.io/jahmed-cloud/azure-resource-guardian-worker:<commit> + :latest
#   ghcr.io/jahmed-cloud/azure-resource-guardian-frontend:<commit> + :latest
#
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
REGISTRY="${ARG_REGISTRY:-ghcr.io/jahmed-cloud}"
APP_NAME="azure-resource-guardian"
SOURCE="https://github.com/jahmed-cloud/ARG"
BUILDER_NAME="arg-builder"

# ---------------------------------------------------------------------------
# Parse flags
# ---------------------------------------------------------------------------
PUSH=true
MULTI_ARCH=false

for arg in "$@"; do
  case "$arg" in
    --no-push)  PUSH=false ;;
    --arm)      MULTI_ARCH=true ;;
    --help|-h)
      sed -n '3,26p' "$0" | sed 's/^# \?//'
      exit 0 ;;
  esac
done

if [[ "${MULTI_ARCH}" == true ]]; then
  PLATFORMS="linux/amd64,linux/arm64"
else
  PLATFORMS="linux/amd64"
fi

# ---------------------------------------------------------------------------
# Colours
# ---------------------------------------------------------------------------
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; RESET='\033[0m'

log()  { echo -e "${CYAN}▶ $*${RESET}"; }
ok()   { echo -e "${GREEN}OK   $*${RESET}"; }
warn() { echo -e "${YELLOW}WARN $*${RESET}"; }

# ---------------------------------------------------------------------------
# Ensure we're in the project root
# ---------------------------------------------------------------------------
cd "$(dirname "$0")"

REVISION="$(git rev-parse HEAD)"
VERSION="${ARG_IMAGE_TAG:-${REVISION:0:7}}"
LABELS=(--label "org.opencontainers.image.source=${SOURCE}" --label "org.opencontainers.image.revision=${REVISION}")

log "Azure Resource Guardian — image build"
echo "  Registry  : ${REGISTRY}"
echo "  Version   : ${VERSION}"
echo "  Platforms : ${PLATFORMS}"
echo "  Push      : ${PUSH}"
echo ""

# ---------------------------------------------------------------------------
# For multi-arch (--arm) we need a BuildKit container builder.
# For amd64-only the default docker driver is sufficient and faster.
# ---------------------------------------------------------------------------
if [[ "${MULTI_ARCH}" == true ]]; then
  if ! docker buildx inspect "${BUILDER_NAME}" &>/dev/null; then
    log "Creating multi-arch BuildKit builder '${BUILDER_NAME}'..."
    docker buildx create \
      --name "${BUILDER_NAME}" \
      --driver docker-container \
      --driver-opt network=host \
      --bootstrap
    ok "Builder created"
  fi
  docker buildx use "${BUILDER_NAME}"
  log "Multi-arch build enabled (amd64 + arm64) — expect ~60 min"
else
  log "Building amd64 only — use --arm flag to also build arm64"
fi

# ---------------------------------------------------------------------------
# Helper — build and optionally push a single image
# ---------------------------------------------------------------------------
build_image() {
  local service="$1"
  local dockerfile="$2"
  local extra_args="${3:-}"
  local repo="${REGISTRY}/${APP_NAME}-${service}"

  log "Building ${service} → ${repo}:${VERSION} + :latest"

  if [[ "${MULTI_ARCH}" == true ]]; then
    # Multi-arch requires buildx + --push (cannot load multi-arch locally)
    local push_flag="--push"
    if [[ "${PUSH}" == false ]]; then
      push_flag="--output=type=cacheonly"
      warn "  --arm + --no-push: will build but not push (images won't be loadable locally)"
    fi
    # shellcheck disable=SC2086
    docker buildx build \
      --platform "${PLATFORMS}" \
      -t "${repo}:${VERSION}" \
      -t "${repo}:latest" \
      "${LABELS[@]}" \
      --file "${dockerfile}" \
      --progress=plain \
      ${push_flag} \
      ${extra_args} \
      .
  else
    # amd64-only: plain docker build is faster and loads into local daemon
    docker build \
      -t "${repo}:${VERSION}" \
      -t "${repo}:latest" \
      "${LABELS[@]}" \
      --file "${dockerfile}" \
      ${extra_args} \
      .
    if [[ "${PUSH}" == true ]]; then
      docker push "${repo}:${VERSION}"
      docker push "${repo}:latest"
    fi
  fi

  ok "${service} done"
}

# ---------------------------------------------------------------------------
# Build each service
# ---------------------------------------------------------------------------
START=$(date +%s)

build_image "backend"  "docker/Dockerfile.backend"
build_image "worker"   "docker/Dockerfile.worker"
build_image "frontend" "docker/Dockerfile.frontend" "--build-arg VITE_API_URL=/api/v1"

END=$(date +%s)
ELAPSED=$(( END - START ))

echo ""
ok "All images built in ${ELAPSED}s"

if [[ "${PUSH}" == true ]]; then
  echo ""
  echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo -e "${GREEN}  Pushed to ${REGISTRY}:${RESET}"
  echo "    ${REGISTRY}/${APP_NAME}-backend:${VERSION}"
  echo "    ${REGISTRY}/${APP_NAME}-backend:latest"
  echo "    ${REGISTRY}/${APP_NAME}-worker:${VERSION}"
  echo "    ${REGISTRY}/${APP_NAME}-worker:latest"
  echo "    ${REGISTRY}/${APP_NAME}-frontend:${VERSION}"
  echo "    ${REGISTRY}/${APP_NAME}-frontend:latest"
  echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
fi
