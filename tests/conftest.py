"""
rexdr - Test Suite
conftest.py - Shared pytest configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Puts every engine package on the import path the same way the
          containers do (/app/<engine>), forces the testing environment so
          security secrets fall back to clearly-insecure test values, and
          gives each test an isolated data directory.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Untested is unfinished."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import os
import sys
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-not-for-production-use-0123456789")
os.environ.setdefault("INTERNAL_TOKEN", "test-internal-token-not-for-production")

for path in (ROOT / "core-shared", ROOT / "engines", ROOT / "engines" / "dns"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "data"
    d.mkdir()
    return d
