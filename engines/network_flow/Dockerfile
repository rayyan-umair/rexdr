# =============================================================================
# REXDR - Network Flow Intelligence Engine
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-06-17
# Updated : 2026-12-08 - Builds on rexdr-base:2.0.0.
# =============================================================================

FROM rexdr-base:2.0.0

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Network Flow Intelligence Engine"
LABEL version="2.0.0"

WORKDIR /app

# libpcap is required for scapy live packet capture
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libpcap-dev \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# The build tools go once everything is installed: nothing here needs them to run,
# and pip carries its own old copy of setuptools, which the release scan refuses.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y build pyproject_hooks setuptools wheel pip

COPY . ./network_flow
COPY intel/known_bad.txt /app/intel/known_bad.txt

RUN mkdir -p /data /data/archive /config /app/intel

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

EXPOSE 8001

CMD ["python", "-m", "network_flow.main"]