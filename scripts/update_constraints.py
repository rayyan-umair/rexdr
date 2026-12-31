"""
rexdr - Tooling
update_constraints.py - Resolve the exact library versions the images install

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : Reads what every service and rexdr_core asks for, resolves one set
          of versions that satisfies all of them on the images' Python and
          platform, and writes core-shared/constraints.txt.
Usage   : pip install uv && python scripts/update_constraints.py
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import subprocess
import tomllib
from pathlib import Path

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
CONSTRAINTS = ROOT / "core-shared" / "constraints.txt"


def wanted() -> str:
    """Every requirement in the repository, one per line."""
    lines = list(tomllib.loads((ROOT / "core-shared" / "pyproject.toml").read_text(encoding="utf-8"))
                 ["project"]["dependencies"])
    for file in sorted((ROOT / "engines").rglob("requirements.txt")):
        lines += file.read_text(encoding="utf-8").splitlines()
    return "\n".join(sorted({line.strip() for line in lines if line.strip() and not line.startswith("#")}))


def main() -> None:
    resolved = subprocess.run(
        ["uv", "pip", "compile", "-", "--upgrade", "--python-version", "3.11",
         "--python-platform", "x86_64-manylinux_2_28", "--no-header", "--no-annotate", "--quiet"],
        input=wanted(), capture_output=True, text=True, check=True).stdout
    header = [line for line in CONSTRAINTS.read_text(encoding="utf-8").splitlines() if line.startswith("#")]
    CONSTRAINTS.write_text("\n".join(header) + "\n" + resolved, encoding="utf-8", newline="\n")
    print(f"Wrote {CONSTRAINTS.relative_to(ROOT)}: {len(resolved.split())} libraries. Now run the tests.")


if __name__ == "__main__":
    main()
