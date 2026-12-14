#!/usr/bin/env bash
# =============================================================================
# REXDR v2 - Tooling
# verify_release.sh - Verify image signatures before deploying an update
#
# Author  : Rayyan Umair
# Date    : 2026-12-08
# Purpose : Refuses to continue unless every REXDR image for the given
#           version carries a valid Sigstore signature from this
#           repository's release workflow. Use before `docker compose pull`.
#
# Updated : 2026-12-13 - The setup service image (rexdr-setup).
# Updated : 2026-12-13 - Checks the console image too, and takes the
#           repository name, so a fork or an organisation repository with
#           another name verifies against its own release workflow.
#
# Usage   : scripts/verify_release.sh 2.0.0 [owner] [repository]
#           owner      GitHub user or organisation (default rexdr-security)
#           repository repository name (default rexdr)
# =============================================================================

set -euo pipefail

VERSION="${1:?usage: verify_release.sh <version> [owner] [repository]}"
VERSION="${VERSION#v}"
OWNER="${2:-rexdr-security}"
REPO="${3:-rexdr}"
REGISTRY_OWNER="$(echo "$OWNER" | tr '[:upper:]' '[:lower:]')"   # registry paths are lower case
IDENTITY="https://github.com/${OWNER}/${REPO}/.github/workflows/release.yml@refs/tags/v${VERSION}"
SERVICES="entity-store windows-event network-flow siem dns identity response asset-discovery vulnerability \
gateway vault assurance validation cloud-sources intel ai-gateway integrations setup frontend"

command -v cosign >/dev/null || { echo "cosign is required: https://docs.sigstore.dev"; exit 1; }

for service in $SERVICES; do
  image="ghcr.io/${REGISTRY_OWNER}/rexdr-${service}:${VERSION}"
  if cosign verify --certificate-identity "$IDENTITY" \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image" >/dev/null 2>&1; then
    printf '  verified  %s\n' "$image"
  else
    printf '  REFUSED   %s (missing or invalid signature)\n' "$image"
    exit 1
  fi
done
echo "All REXDR ${VERSION} images are signed by the release workflow."
