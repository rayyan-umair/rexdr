#!/usr/bin/env bash
# =============================================================================
# REXDR - Build Preparation Script
# prepare_build.sh
#
# Author  : Rayyan Umair
# Date    : 2026-06-21
# Updated : 2026-12-09 - REXDR v2 builds rexdr_core into a shared base image
#           (core-shared/Dockerfile -> rexdr-base:2.0.0) that every Python
#           engine builds FROM, so there is no wheel to copy any more. This
#           script now builds that base image, which must exist before
#           `docker compose build`. The launcher's Build button calls it.
# Updated : 2026-07-31 - Pointed at core-shared/dist/ and refused stale wheels
#           (v1 history; the wheel step is gone).
# Purpose : Builds the shared base image every engine image starts from.
#           Run this BEFORE `docker compose build` (or `up -d --build`).
#           Linux/macOS equivalent of scripts/prepare_build.ps1.
# =============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo -e "\033[36mBuilding the shared base image (rexdr-base:2.0.0) from core-shared/...\033[0m"
docker compose --profile build-only build rexdr-base
echo -e "\033[32mDone. Ready to run: docker compose build\033[0m"
