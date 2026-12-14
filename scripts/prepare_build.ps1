# =============================================================================
# REXDR - Build Preparation Script
# prepare_build.ps1
#
# Author  : Rayyan Umair
# Date    : 2026-06-18
# Updated : 2026-12-09 - REXDR v2 builds rexdr_core into a shared base image
#           (core-shared/Dockerfile -> rexdr-base:2.0.0) that every Python
#           engine builds FROM, so there is no wheel to copy any more. This
#           script now builds that base image, which must exist before
#           `docker compose build`. The launcher's Build button calls it.
# Updated : 2026-07-31 - Pointed at core-shared\dist\ and refused stale wheels
#           (v1 history; the wheel step is gone).
# Purpose : Builds the shared base image every engine image starts from.
#           Run this BEFORE `docker compose build` (or `up -d --build`).
# =============================================================================

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

Write-Host "Building the shared base image (rexdr-base:2.0.0) from core-shared\..." -ForegroundColor Cyan
docker compose --profile build-only build rexdr-base
if ($LASTEXITCODE -ne 0) { throw "Base image build failed (exit $LASTEXITCODE)." }
Write-Host "Done. Ready to run: docker compose build" -ForegroundColor Green
