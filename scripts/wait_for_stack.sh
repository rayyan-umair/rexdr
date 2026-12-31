#!/usr/bin/env bash
# =============================================================================
# REXDR - Tooling
# wait_for_stack.sh
#
# Author  : Rayyan Umair
# Date    : 2026-12-09
# Purpose : Waits until every running Compose service reports healthy (or,
#           for services with no health check, is running), then prints the
#           table and exits 0. Exits 1 with the table and the last log lines
#           of every service that is not healthy when the time runs out or a
#           container exits. Used by CI after `docker compose up -d`, and by
#           people who would rather not refresh `docker compose ps`.
#
# Usage   : bash scripts/wait_for_stack.sh [timeout-seconds]   (default 600)
# =============================================================================

set -uo pipefail

TIMEOUT="${1:-600}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

deadline=$(( $(date +%s) + TIMEOUT ))
# (awk, not `column`: minimal servers do not have it)
show() { echo "$1" | awk '{printf "  %-16s %-10s %s\n", $1, $2, $3}'; }
while :; do
    # one line per service: name state health ("" when there is no health check)
    table="$(docker compose ps --all --format '{{.Service}} {{.State}} {{.Health}}')"
    waiting="$(echo "$table" | awk '$2=="running" && ($3=="starting") {print $1}')"
    broken="$(echo "$table"  | awk '$2!="running" || $3=="unhealthy" {print $1}')"
    if [ -z "$waiting" ] && [ -z "$broken" ] && [ -n "$table" ]; then
        echo "All services healthy:"; show "$table"
        exit 0
    fi
    if [ -n "$broken" ] && [ -z "$waiting" ] || [ "$(date +%s)" -ge "$deadline" ]; then
        echo "Stack did not become healthy:"; show "$table"
        for svc in $broken $waiting; do
            echo; echo "---- last 40 log lines: $svc ----"
            docker compose logs --no-color --tail 40 "$svc"
        done
        exit 1
    fi
    sleep 5
done
