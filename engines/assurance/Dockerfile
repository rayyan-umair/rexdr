# =============================================================================
# REXDR v2 - Control Assurance
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-12-08
# Purpose : Controls, continuous tests, risk, Time Machine, OSCAL and reports.
#           Runs as an unprivileged user; only /data is writable.
# =============================================================================

FROM rexdr-base:2.0.0

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Control Assurance"
LABEL version="2.0.0"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . ./assurance

RUN useradd --system --uid 10001 --home /app rexdr \
    && mkdir -p /data /data/archive /keys /anchors \
    && chown -R rexdr:rexdr /data /keys /anchors

USER rexdr

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -fsS http://localhost:8012/health || exit 1

EXPOSE 8012

CMD ["python", "-m", "assurance.main"]
