"""
rexdr - Test Suite
conftest.py - Shared pytest configuration

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-14 - DATA_DIR points at a temporary folder before any engine
          is imported (GitHub's runners cannot create /data).
Updated : 2026-12-31 - CASES_DIR too, which the response engine creates on import.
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
import tempfile
from pathlib import Path

# -- Third Party -------------------------------------------------------------
import pytest

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-not-for-production-use-0123456789")
os.environ.setdefault("INTERNAL_TOKEN", "test-internal-token-not-for-production")
# Engines open their database when imported. Point them at a throwaway folder
# before any import, so a test never touches a real /data (and works where
# /data cannot be created, such as GitHub's runners).
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="rexdr-tests-")
os.environ["TRUSTED_DOMAINS_PATH"] = str(ROOT / "engines" / "dns" / "intel" / "trusted_domains.txt")
os.environ["CASES_DIR"] = tempfile.mkdtemp(prefix="rexdr-cases-")

# The DNS image installs engines/dns/brain as the package "dns"
packages = Path(tempfile.mkdtemp(prefix="rexdr-packages-"))
(packages / "dns").symlink_to(ROOT / "engines" / "dns" / "brain", target_is_directory=True)

for path in (ROOT / "core-shared", ROOT / "engines", ROOT / "engines" / "dns", packages):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "data"
    d.mkdir()
    return d
