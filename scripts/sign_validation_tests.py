"""
rexdr - Tooling
sign_validation_tests.py - Sign validation test content with Ed25519

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The validation runner only executes test files signed by the
          operator's key. `--init` creates a key pair (keep the private key
          OFF the REXDR host, e.g. on the security lead's workstation or in
          a vault); signing writes <file>.sig next to each test file.
          Re-sign after every reviewed change - an edited file stops running.

Usage   : python scripts/sign_validation_tests.py --init --key ~/rexdr-signing.pem
          python scripts/sign_validation_tests.py --key ~/rexdr-signing.pem
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import base64
import os
from pathlib import Path

# -- Third Party -------------------------------------------------------------
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "config" / "validation" / "tests"
PUBLIC = ROOT / "config" / "validation" / "signing_public.pem"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("Usage")[0])
    parser.add_argument("--key", required=True, type=Path, help="Path to the Ed25519 private key (PEM)")
    parser.add_argument("--init", action="store_true", help="Create a new key pair first")
    args = parser.parse_args()
    key_path = args.key.expanduser()

    if args.init:
        if key_path.exists():
            raise SystemExit(f"{key_path} already exists; refusing to overwrite a signing key.")
        key = Ed25519PrivateKey.generate()
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        PUBLIC.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"Created {key_path} (keep it off the REXDR host) and {PUBLIC.relative_to(ROOT)}")

    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    for path in sorted(TESTS.glob("*.yaml")):
        signature = base64.b64encode(key.sign(path.read_bytes())).decode()
        path.with_suffix(path.suffix + ".sig").write_text(signature + "\n")
        print(f"Signed {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
