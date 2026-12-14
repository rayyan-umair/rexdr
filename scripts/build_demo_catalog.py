"""
rexdr - Tooling
build_demo_catalog.py - Export the control catalog and setup registry for the demo workspace

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The demo workspace renders the real control library, so it is
          generated from the same YAML the assurance service loads rather
          than retyped. The setup wizard's fields come from the same registry
          the setup service serves. Run after changing either; CI checks both
          files are current.
Updated : 2026-12-13 - Also writes demo-setup.json (the setup registry).

Usage   : python scripts/build_demo_catalog.py
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"One source of truth, rendered twice."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import json
import os
import sys
from pathlib import Path

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("ENVIRONMENT", "development")
sys.path[:0] = [str(ROOT / "core-shared"), str(ROOT / "engines")]

from assurance.catalog import Catalog  # noqa: E402
from rexdr_core import site_settings  # noqa: E402


def main() -> None:
    catalog = Catalog(ROOT / "engines" / "assurance" / "catalog")
    out = {
        "frameworks": [{"id": f.id, "name": f.name, "version": f.version, "publisher": f.publisher,
                        "controls": [[c.ref, c.title, c.group, c.group_title] for c in f.controls]}
                       for f in catalog.frameworks.values()],
        "tests": [{"id": t.id, "name": t.name, "kind": t.kind, "controls": t.controls, "every_minutes": t.every_minutes,
                   "every_days": t.every_days, "owner_role": t.owner_role, "proof": t.proof}
                  for t in catalog.tests.values()],
        "detections": [d.__dict__ for d in catalog.detections.values()],
    }
    target = ROOT / "frontend" / "src" / "lib" / "demo-catalog.json"
    target.write_text(json.dumps(out, separators=(",", ":")))
    print(f"Wrote {target.relative_to(ROOT)} ({target.stat().st_size // 1024} KB)")
    target = ROOT / "frontend" / "src" / "lib" / "demo-setup.json"
    target.write_text(json.dumps(site_settings.registry(), separators=(",", ":")))
    print(f"Wrote {target.relative_to(ROOT)} ({target.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
