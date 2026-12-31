# =============================================================================
# REXDR v2 - Cloud and Identity Sources
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-12-08
# Purpose : Entra ID, CloudTrail, Kubernetes audit, Zeek and Suricata.
#           Runs as an unprivileged user; only /data is writable.
# =============================================================================

FROM rexdr-base:2.0.0

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Cloud and Identity Sources"
LABEL version="2.0.0"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# The build tools go once everything is installed: nothing here needs them to run,
# and pip carries its own old copy of setuptools, which the release scan refuses.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y build pyproject_hooks setuptools wheel pip

COPY . ./cloud_sources

RUN useradd --system --uid 10001 --home /app rexdr \
    && mkdir -p /data /data/archive /keys /anchors \
    && chown -R rexdr:rexdr /data /keys /anchors

USER rexdr

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -fsS http://localhost:8014/health || exit 1

EXPOSE 8014

CMD ["python", "-m", "cloud_sources.main"]
