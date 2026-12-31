#!/usr/bin/env python3
"""
rexdr - Tooling
diagnostics.py - One file with everything needed to look into a problem

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : Collects versions, container states, health answers and recent logs
          from a Docker Compose installation into one text file. Every secret
          this installation uses (.env, the smoke test's accounts, the setup
          wizard's settings) is replaced by [removed] before anything is
          written, so the file can be sent to whoever is helping.

Usage   : python3 scripts/diagnostics.py            writes rexdr-diagnostics-<time>.txt
          python3 scripts/diagnostics.py --lines 500
Needs   : Python 3.10+. Standard library only.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
SECRET_NAME = re.compile(r"password|secret|token|key|credential", re.IGNORECASE)
# Secrets by their shape, for any that appear only in a log line
SECRET_SHAPES = [
    re.compile(r"eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}"),                     # a session token
    re.compile(r"(?i)((?:authorization|x-rexdr-internal|x-api-key|cookie)['\"]?\s*[:=]\s*)\S.*"),
    re.compile(r"(?i)([?&](?:token|key|code|secret|password)=)[^&\s\"]+"),
]


def run(*command: str, timeout: int = 60) -> str:
    try:
        done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        return (done.stdout + done.stderr).strip() or "(no output)"
    except (OSError, subprocess.SubprocessError) as e:
        return f"(could not run: {e})"


def values_of(node, name: str = "") -> set[str]:
    """Every text value in nested JSON stored under a name that sounds secret."""
    if isinstance(node, dict):
        return set().union(*(values_of(v, k) for k, v in node.items()), set())
    if isinstance(node, list):
        return set().union(*(values_of(v, name) for v in node), set())
    return {str(node)} if isinstance(node, str) and SECRET_NAME.search(name) else set()


def known_secrets() -> list[str]:
    found: set[str] = set()
    try:
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            name, _, value = line.partition("=")
            if SECRET_NAME.search(name) and not line.startswith("#"):
                found.add(value.strip().strip("'\""))
    except OSError:
        pass
    try:
        smoke = json.loads((ROOT / ".rexdr-smoke.json").read_text(encoding="utf-8"))
        found |= values_of(smoke) | {str(v) for v in smoke.get("users", {}).values()}
    except (OSError, ValueError):
        pass
    for name in ("site.json", "draft.json"):
        try:
            found |= values_of(json.loads(run("docker", "compose", "exec", "-T", "setup", "cat", f"/settings/{name}")))
        except ValueError:
            pass
    # Longest first, so a secret inside another cannot leave the rest behind. Very short
    # values are skipped: replacing "1" everywhere would destroy the report.
    return sorted((v for v in found if len(v) >= 6), key=len, reverse=True)


def clean(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, "[removed]")
    for shape in SECRET_SHAPES:
        text = shape.sub(lambda m: (m.group(1) if m.groups() else "") + "[removed]", text)
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect REXDR diagnostics into one file, without secrets.")
    parser.add_argument("--lines", type=int, default=150, help="Log lines per service (default 150)")
    args = parser.parse_args()

    services = [s for s in run("docker", "compose", "--profile", "sample", "ps", "--all", "--services").split()
                if re.fullmatch(r"[a-z][a-z-]+", s)]
    sections = [
        ("Version", run("git", "log", "--oneline", "-3") + "\n" + run("git", "status", "--short")),
        ("System", run("uname", "-a") + "\n" + run("cat", "/etc/os-release") + "\n" + run("free", "-m") + "\n"
         + run("df", "-h", "/") + "\n" + run("ip", "-brief", "-4", "addr") + "\n" + run("timedatectl")),
        ("Docker", run("docker", "version") + "\n" + run("docker", "compose", "version") + "\n"
         + run("docker", "system", "df")),
        ("Services", run("docker", "compose", "--profile", "sample", "ps", "--all")),
        ("Restarts", run("bash", "-c", "docker inspect -f '{{.Name}} restarts={{.RestartCount}} exit={{.State.ExitCode}} "
                                       "oom={{.State.OOMKilled}}' $(docker compose --profile sample ps -aq)")),
        ("Memory", run("docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}")),
        ("Configuration", run("docker", "compose", "config", "--quiet")),
    ]
    sections += [(f"Log: {service}", run("docker", "compose", "--profile", "sample", "logs", "--no-color", "--tail",
                                         str(args.lines), service)) for service in services]

    secrets = known_secrets()
    report = "\n\n".join(f"{'=' * 78}\n{title}\n{'=' * 78}\n{body}" for title, body in sections)
    target = ROOT / f"rexdr-diagnostics-{datetime.now():%Y%m%d-%H%M%S}.txt"
    target.write_text(clean(report, secrets) + "\n", encoding="utf-8")
    print(f"Wrote {target.name}: {len(services)} services, secrets removed. Read through it before you send it.")


if __name__ == "__main__":
    main()
