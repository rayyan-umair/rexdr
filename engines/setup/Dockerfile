# =============================================================================
# REXDR v2 - Setup
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-12-13
# Purpose : The setup wizard's service: site settings, connection tests and
#           apply. Unprivileged; writes only /data and the settings volume
#           (/settings), which every other service mounts read-only.
# =============================================================================

FROM rexdr-base:2.0.0

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Setup"
LABEL version="2.0.0"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# The build tools go once everything is installed: nothing here needs them to run,
# and pip carries its own old copy of setuptools, which the release scan refuses.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y build pyproject_hooks setuptools wheel pip

COPY . ./setup

RUN useradd --system --uid 10001 --home /app rexdr \
    && mkdir -p /data /settings \
    && chown -R rexdr:rexdr /data /settings

USER rexdr

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -fsS http://localhost:8019/health || exit 1

EXPOSE 8019

CMD ["python", "-m", "setup.main"]
