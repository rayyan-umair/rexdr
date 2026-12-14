#!/usr/bin/env python3
"""
rexdr - Tooling
bump_version.py - Sets a new REXDR version everywhere it is written

Author  : Rayyan Umair
Date    : 2026-12-13
Purpose : A release version appears in about twenty files: the platform's
          own version (which the fleet view compares across services), the
          image labels, the Python package, the console package and the Helm
          chart. Changing them by hand invites a release whose parts disagree.
          This script changes all of them, then turns CHANGELOG.md's
          "Unreleased" section into the new version's section with today's
          date, so the release workflow finds its notes.

          The internal base-image tag (rexdr-base:2.0.0) is a build detail,
          not the release version, and is left alone.

Usage   : python3 scripts/bump_version.py 2.0.1           # change files
          python3 scripts/bump_version.py 2.1.0 --check   # show, change nothing
Then    : review `git diff`, commit, merge, and tag v<version> (see the
          release guide).
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import datetime
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")


def current_version() -> str:
    text = (ROOT / "core-shared" / "rexdr_core" / "identity.py").read_text()
    return re.search(r'^VERSION = "([^"]+)"', text, re.M).group(1)


def edits(old: str, new: str) -> list[tuple[Path, str, str]]:
    """(file, pattern, replacement) for every place the release version lives."""
    o = re.escape(old)
    out = [
        (ROOT / "core-shared/rexdr_core/identity.py", rf'^VERSION = "{o}"', f'VERSION = "{new}"'),
        (ROOT / "core-shared/rexdr_core/settings.py", rf'default="{o}"', f'default="{new}"'),
        (ROOT / "core-shared/pyproject.toml", rf'^version = "{o}"', f'version = "{new}"'),
        (ROOT / "deploy/helm/rexdr/Chart.yaml", rf"^version: {o}$", f"version: {new}"),
        (ROOT / "deploy/helm/rexdr/Chart.yaml", rf'^appVersion: "{o}"', f'appVersion: "{new}"'),
        (ROOT / "deploy/helm/rexdr/values.yaml", rf'imageTag: "{o}"', f'imageTag: "{new}"'),
        (ROOT / "engines/sample_world/main.py", rf'version="{o}"', f'version="{new}"'),
    ]
    for dockerfile in sorted(ROOT.glob("engines/*/Dockerfile")) + [ROOT / "frontend/Dockerfile",
                                                                     ROOT / "core-shared/Dockerfile"]:
        out.append((dockerfile, rf'LABEL version="{o}"', f'LABEL version="{new}"'))
    return out


def bump_changelog(new: str, check: bool) -> str:
    path = ROOT / "CHANGELOG.md"
    text = path.read_text()
    if re.search(rf"^## \[{re.escape(new)}\]", text, re.M):
        return "CHANGELOG.md already has a section for this version"
    if "## [Unreleased]" not in text:
        return "CHANGELOG.md has no '## [Unreleased]' section: add the new section by hand"
    today = datetime.date.today().isoformat()
    text = text.replace("## [Unreleased]", f"## [Unreleased]\n\n## [{new}] - {today}", 1)
    if not check:
        path.write_text(text)
    return f"CHANGELOG.md: Unreleased notes now sit under [{new}] - {today}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Set a new REXDR version in every file that carries it.")
    parser.add_argument("version", help="New version, for example 2.0.1 or 2.1.0-rc.1 (no leading v)")
    parser.add_argument("--check", action="store_true", help="Show what would change; change nothing")
    args = parser.parse_args()

    new = args.version.removeprefix("v")
    if not SEMVER.match(new):
        print(f"'{args.version}' is not a version like 2.0.1 or 2.1.0-rc.1")
        return 2
    old = current_version()
    if new == old:
        print(f"Already at {old}.")
        return 0

    changed, missing = 0, []
    for path, pattern, replacement in edits(old, new):
        if not path.exists():
            continue
        text = path.read_text()
        updated, n = re.subn(pattern, replacement, text, flags=re.M)
        if n == 0:
            missing.append(f"{path.relative_to(ROOT)} ({pattern})")
            continue
        changed += n
        if not args.check:
            path.write_text(updated)

    pkg = ROOT / "frontend" / "package.json"
    data = json.loads(pkg.read_text())
    if data.get("version") == old:
        data["version"] = new
        changed += 1
        if not args.check:
            pkg.write_text(json.dumps(data, indent=2) + "\n")

    note = bump_changelog(new, args.check)
    print(f"{'Would change' if args.check else 'Changed'} {changed} places: {old} -> {new}")
    print(note)
    for m in missing:
        print(f"  not found, check by hand: {m}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
