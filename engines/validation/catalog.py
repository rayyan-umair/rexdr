"""
rexdr - Detection Validation Runner
catalog.py - Signed emulation test catalog

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Loads validation tests from YAML and verifies each file's
          Ed25519 signature (<file>.sig, base64) against the operator's
          public key before any of its steps can run. Test content decides
          what REXDR does to a network, so tampered or unsigned content is
          refused outright rather than run with a warning.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import base64
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# ============================================================================

logger = logging.getLogger(__name__)

STEP_TYPES = {
    "tcp_sweep", "http_beacon", "data_transfer", "dns_queries", "winrm_command",
    "winrm_failed_logons", "wait", "operator_action", "sigma_replay",
}


@dataclass
class ValidationTest:
    id: str
    detection_code: str
    technique: str
    method: str                      # emulation | replay | operator
    description: str
    steps: list[dict]
    expect: dict[str, Any]
    cleanup: list[dict] = field(default_factory=list)
    source_file: str = ""
    signed: bool = False
    signature_error: str | None = None

    @property
    def touches_hosts(self) -> bool:
        return any(s["type"] not in ("wait", "sigma_replay") for s in self.steps + self.cleanup)


def verify_signature(path: Path, public_key: Path) -> tuple[bool, str | None]:
    sig_path = path.with_suffix(path.suffix + ".sig")
    if not public_key.exists():
        return False, "No signing public key is installed."
    if not sig_path.exists():
        return False, "File is not signed."
    try:
        key = serialization.load_pem_public_key(public_key.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            return False, "Signing key is not Ed25519."
        key.verify(base64.b64decode(sig_path.read_text().strip()), path.read_bytes())
        return True, None
    except (InvalidSignature, ValueError):
        return False, "Signature does not match the file contents."


def load_catalog(tests_dir: Path, public_key: Path) -> dict[str, ValidationTest]:
    tests: dict[str, ValidationTest] = {}
    for path in sorted(Path(tests_dir).glob("*.yaml")):
        signed, error = verify_signature(path, public_key)
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for t in data.get("tests", []):
            for step in t.get("steps", []) + t.get("cleanup", []):
                if step.get("type") not in STEP_TYPES:
                    raise ValueError(f"{t['id']}: unknown step type {step.get('type')}")
            tests[t["id"]] = ValidationTest(
                id=t["id"], detection_code=t["detection_code"], technique=t.get("technique", ""),
                method=t.get("method", "emulation"), description=t.get("description", ""),
                steps=t.get("steps", []), expect=t.get("expect", {}), cleanup=t.get("cleanup", []),
                source_file=path.name, signed=signed, signature_error=error,
            )
    logger.info("Validation catalog loaded - tests=%d signed=%d", len(tests), sum(t.signed for t in tests.values()))
    return tests
