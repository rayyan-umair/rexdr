#!/usr/bin/env bash
# =============================================================================
# REXDR - Tooling
# up.sh - Install, start or update REXDR with one command
#
# Author  : Rayyan Umair
# Date    : 2026-12-30
# Purpose : Checks this machine first and says what to fix, in one list. Then
#           creates whatever is missing (secrets, certificate, starting
#           configuration), builds the images, starts every service and waits
#           until all are healthy. Safe to run again at any time: it never
#           replaces a secret, a setting or data, so it is also how to update
#           after `git pull`.
#
# Usage   : bash scripts/up.sh --hostname rexdr.lab     first install
#           bash scripts/up.sh                          start, or update
#           bash scripts/up.sh --check                  only check this machine
#           bash scripts/up.sh --test                   also run the smoke test
#           bash scripts/up.sh --sample                 also load the sample
#                                                       organisation (needs a
#                                                       smoke test run first)
# =============================================================================

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

HOSTNAME_ARG="" ; CHECK_ONLY=0 ; RUN_TEST=0 ; SAMPLE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --hostname) HOSTNAME_ARG="${2:?--hostname needs a name, for example rexdr.lab}"; shift ;;
        --check)    CHECK_ONLY=1 ;;
        --test)     RUN_TEST=1 ;;
        --sample)   SAMPLE=1 ;;
        -h|--help)  sed -n '/^# Usage/,/^# ====/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *)          echo "Unknown option: $1 (see --help)"; exit 2 ;;
    esac
    shift
done

step() { printf '\n\033[36m== %s\033[0m\n' "$1"; }
ok()   { printf '  \033[32mok\033[0m    %s\n' "$1"; }
warn() { printf '  \033[33mnote\033[0m  %s\n' "$1"; }
PROBLEMS=0
bad()  { printf '  \033[31mfix\033[0m   %s\n        %s\n' "$1" "$2"; PROBLEMS=$((PROBLEMS + 1)); }

# is version $1 at least $2?
at_least() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
env_value() { [ -f .env ] && sed -n "s/^$1=//p" .env | head -1 || true; }

# The name in the certificate, once there is one, is the name people open
cert_name() { openssl x509 -in nginx/certs/rexdr.crt -noout -subject -nameopt multiline 2>/dev/null \
              | sed -n 's/ *commonName *= *//p'; }
if [ -f nginx/certs/rexdr.crt ]; then NAME="$(cert_name)"; NAME="${NAME:-localhost}"
else NAME="${HOSTNAME_ARG:-rexdr.local}"; fi

# -----------------------------------------------------------------------------
step "Checking this machine"
# -----------------------------------------------------------------------------

if ! command -v docker >/dev/null; then
    bad "Docker is not installed" "Install it: https://docs.docker.com/engine/install/ubuntu/"
elif ! docker info >/dev/null 2>&1; then
    if systemctl is-active --quiet docker 2>/dev/null; then
        bad "Your user may not use Docker" "Run: sudo usermod -aG docker $USER   then sign out and in again"
    else
        bad "Docker is not running" "Run: sudo systemctl enable --now docker"
    fi
else
    engine="$(docker version --format '{{.Server.Version}}')"
    if at_least "$engine" 25; then ok "Docker $engine"; else bad "Docker $engine is too old" "Version 25 or newer is needed"; fi
    compose="$(docker compose version --short 2>/dev/null | sed 's/^v//')"
    if [ -n "$compose" ] && at_least "$compose" 2.24; then ok "Docker Compose $compose"
    else bad "Docker Compose ${compose:-is missing}" "Run: sudo apt install docker-compose-plugin   (2.24 or newer)"; fi

    root="$(docker info --format '{{.DockerRootDir}}')"
    free_gb="$(df -BG --output=avail "$root" 2>/dev/null | tail -1 | tr -dc '0-9' || true)"
    built="$(docker images -q rexdr-base 2>/dev/null)"
    need=20; [ -n "$built" ] && need=6
    if [ -z "$free_gb" ]; then warn "Could not read the free disk space under $root"
    elif [ "$free_gb" -ge "$need" ]; then ok "$free_gb GB of free disk space"
    else bad "Only $free_gb GB of free disk space; $need GB is needed" "Free some with: docker system prune -f   or enlarge the disk"; fi

    # Our own nginx may hold these ports already; anyone else's may not
    if [ -z "$(docker compose ps -q nginx 2>/dev/null)" ]; then
        for port in 80 443; do
            if [ -n "$(ss -Hltn "sport = :$port" 2>/dev/null)" ]; then
                bad "Port $port is in use by another program" "See which: sudo ss -ltnp 'sport = :$port'"
            fi
        done
    fi
fi

mem_mb="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
if [ "$mem_mb" -ge 7000 ]; then ok "$((mem_mb / 1024 + 1)) GB of memory"
elif [ "$mem_mb" -ge 5500 ]; then warn "$mem_mb MB of memory: enough to try REXDR, 8 GB is recommended"
else bad "Only $mem_mb MB of memory" "Give the machine 8 GB"; fi

if ! command -v python3 >/dev/null; then bad "Python 3 is not installed" "Run: sudo apt install python3"
elif ! python3 -c "import cryptography" 2>/dev/null; then
    bad "Python's cryptography library is missing" "Run: sudo apt install python3-cryptography"
else ok "$(python3 --version) with cryptography"; fi

if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo yes)" = no ]; then
    warn "The clock is not synchronised, and authenticator codes depend on it. Check: timedatectl"
fi
if ! getent hosts "$NAME" >/dev/null; then
    warn "$NAME is not known on this machine. Add it: echo \"127.0.0.1 $NAME\" | sudo tee -a /etc/hosts"
fi
if [ -n "$HOSTNAME_ARG" ] && [ "$NAME" != "$HOSTNAME_ARG" ]; then
    warn "The certificate is for $NAME, so --hostname $HOSTNAME_ARG changes nothing. To change it, delete nginx/certs/rexdr.* first"
fi

if [ "$PROBLEMS" -gt 0 ]; then
    printf '\n%s to fix, then run this again.\n' "$PROBLEMS thing$([ "$PROBLEMS" = 1 ] || echo s)"; exit 1
fi
if [ "$CHECK_ONLY" = 1 ]; then printf '\nThis machine is ready.\n'; exit 0; fi

# -----------------------------------------------------------------------------
step "Secrets and starting configuration"
# -----------------------------------------------------------------------------

python3 scripts/generate_secrets.py --hostname "$NAME"

# Fill a blank line in .env; never touch one that has a value
default_env() {
    if [ -z "$(env_value "$1")" ] && [ -n "$2" ]; then
        sed -i "s|^$1=.*|$1=$2|" .env
        echo "  set      $1=$2"
    fi
}
default_env PUBLIC_URL "https://$NAME"
default_env CAPTURE_INTERFACE "$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}')"

# The engines need these files to start. The setup wizard writes its own later.
for file in zones targets; do
    if [ ! -f "config/$file.yaml" ]; then
        printf '# Empty: filled in from the console (Setup). See %s.yaml.example for the format.\n%s: []\n' \
               "$file" "$file" > "config/$file.yaml"
        echo "  created  config/$file.yaml (empty; the setup wizard fills it in)"
    fi
done

# -----------------------------------------------------------------------------
step "Building (15 to 25 minutes the first time, seconds when nothing changed)"
# -----------------------------------------------------------------------------

bash scripts/prepare_build.sh
profile=()
if [ "$SAMPLE" = 1 ]; then profile=(--profile sample); fi
docker compose "${profile[@]}" build

# -----------------------------------------------------------------------------
step "Starting"
# -----------------------------------------------------------------------------

# On a failure, carry on to the health check: it names the service and prints its log
docker compose "${profile[@]}" up -d --remove-orphans || true
# nginx reads its configuration through file mounts, which keep showing the old
# file after `git pull` replaces it. A new container sees the new one.
docker compose up -d --force-recreate --no-deps nginx
if ! bash scripts/wait_for_stack.sh; then
    printf '\nCollect everything needed to look into this:  python3 scripts/diagnostics.py\n'
    exit 1
fi

if [ "$RUN_TEST" = 1 ]; then
    step "Smoke test"
    python3 scripts/smoke_test.py --url "https://$NAME" --insecure --compose
fi
if [ "$SAMPLE" = 1 ]; then
    step "Sample organisation"
    python3 scripts/seed_sample_data.py --url "https://$NAME" --insecure
fi

printf '\n\033[32mREXDR is running at https://%s\033[0m\n' "$NAME"
