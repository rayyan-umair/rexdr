# =============================================================================
# REXDR v2 - Sample World
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-12-09
# Purpose : A fictional organisation's engine data, served only to the
#           "sample" tenant (docker compose --profile sample). Stateless,
#           read-only, unprivileged; reads /config for zone and target names.
# =============================================================================

FROM rexdr-base:2.0.0

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Sample World"
LABEL version="2.0.0"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# The build tools go once everything is installed: nothing here needs them to run,
# and pip carries its own old copy of setuptools, which the release scan refuses.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y build pyproject_hooks setuptools wheel pip

COPY . ./sample_world

RUN useradd --system --uid 10001 --home /app rexdr

USER rexdr

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS http://localhost:8018/health || exit 1

EXPOSE 8018

CMD ["python", "-m", "sample_world.main"]
