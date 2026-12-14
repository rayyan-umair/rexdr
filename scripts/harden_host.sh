#!/usr/bin/env bash
# =============================================================================
# REXDR v2 - Tooling
# harden_host.sh - Firewall the Docker host so only nginx is reachable
#
# Author  : Rayyan Umair
# Date    : 2026-12-08
# Purpose : The packet-capture engines use host networking and bind their
#           APIs on the host (8001, 8003, 8006) so nginx can reach them via
#           the Docker gateway. This allows those ports only from Docker's
#           bridge networks and loopback, and opens 80/443 to everyone else.
#           Run once on the REXDR host (Ubuntu, ufw).
# =============================================================================

set -euo pipefail

command -v ufw >/dev/null || { echo "ufw is required (apt install ufw)"; exit 1; }

ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 80/tcp comment 'REXDR HTTP redirect'
ufw allow 443/tcp comment 'REXDR HTTPS'
for port in 8001 8003 8006; do
  ufw allow from 172.16.0.0/12 to any port "$port" proto tcp comment 'REXDR engine API from Docker bridges'
  ufw allow from 127.0.0.1 to any port "$port" proto tcp comment 'REXDR engine API from loopback'
done
ufw --force enable
ufw status verbose
