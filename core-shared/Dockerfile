# =============================================================================
# REXDR - Shared Core Base Image
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-08-01
# Updated : 2026-12-08 - REXDR v2 base (security, vault client, retention).
# Updated : 2026-12-13 - Creates /settings for the setup wizard's volume.
# Updated : 2026-12-31 - Patches the base image's system packages and pip tools.
# Purpose : Builds rexdr_core from source and installs it, producing the base
#           image every Python engine builds on. This replaces the previous
#           arrangement where a pre-built wheel was committed to the repo and
#           copied into each engine's build context by prepare_build - that
#           allowed the binary to drift from the source it was built from,
#           which silently downgraded rexdr_core across all nine engines and
#           took the platform down three times on 2026-07-31. Building from
#           source here makes that failure structurally impossible.
# =============================================================================

FROM python:3.11-slim

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR shared core library base image"
LABEL version="2.0.0"

WORKDIR /build

# Exact versions for this image and every engine built on it
COPY constraints.txt /constraints.txt
ENV PIP_CONSTRAINT=/constraints.txt PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore

# The base image's own packages, patched: the release scan refuses a fixable
# HIGH or CRITICAL vulnerability, and python:3.11-slim ships old pip,
# setuptools and wheel.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip==26.3.1 setuptools==84.2.1 wheel==0.48.0 \
    && pip install --no-cache-dir build

COPY pyproject.toml ./
COPY rexdr_core ./rexdr_core

RUN python -m build --wheel --outdir /wheels \
    && pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /build

# The settings volume (setup wizard). Created here, owned by the service
# account, so the volume is writable by the setup service whichever container
# Docker mounts it into first.
RUN mkdir -p /settings && chown 10001:10001 /settings && chmod 750 /settings

WORKDIR /app