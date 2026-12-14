"""
rexdr - Tooling
generate_secrets.py - Create the platform secrets and a TLS certificate

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Writes JWT_SECRET, INTERNAL_TOKEN and INTEGRATIONS_KEY into .env
          (creating it from .env.example if needed), never overwriting a
          secret that is already set - rotating a secret signs everyone out
          and makes stored channel secrets unreadable, so it must be a
          deliberate act (--rotate). Generates a self-signed TLS certificate
          for nginx if none exists. --k8s prints a Kubernetes Secret instead.

Usage   : python scripts/generate_secrets.py            # first install
          python scripts/generate_secrets.py --k8s      # Secret manifest
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A guessable secret makes every other control decorative."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
import base64
import datetime
import ipaddress
import os
import secrets
from pathlib import Path

# -- Third Party -------------------------------------------------------------
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# ============================================================================

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
CERTS = ROOT / "nginx" / "certs"


def new_values() -> dict[str, str]:
    return {"JWT_SECRET": secrets.token_urlsafe(48), "INTERNAL_TOKEN": secrets.token_urlsafe(48),
            "INTEGRATIONS_KEY": Fernet.generate_key().decode()}


def write_env(values: dict[str, str], rotate: bool) -> None:
    if not ENV.exists():
        ENV.write_text((ROOT / ".env.example").read_text())
    lines = ENV.read_text().splitlines()
    present = {l.split("=", 1)[0]: i for i, l in enumerate(lines) if "=" in l and not l.startswith("#")}
    for key, value in values.items():
        if key in present:
            current = lines[present[key]].split("=", 1)[1].strip()
            if current and not current.startswith("change-me") and not rotate:
                print(f"  kept     {key}")
                continue
            lines[present[key]] = f"{key}={value}"
        else:
            lines.append(f"{key}={value}")
        print(f"  wrote    {key}")
    ENV.write_text("\n".join(lines) + "\n")
    os.chmod(ENV, 0o600)


def write_cert(hostname: str) -> None:
    CERTS.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = CERTS / "rexdr.crt", CERTS / "rexdr.key"
    if cert_path.exists():
        print("  kept     TLS certificate")
        return
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "REXDR")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname), x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    os.chmod(key_path, 0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  wrote    self-signed TLS certificate for {hostname} (replace with a CA-issued one in production)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rotate", action="store_true", help="Replace existing secrets (signs everyone out)")
    parser.add_argument("--k8s", action="store_true", help="Print a Kubernetes Secret manifest instead")
    parser.add_argument("--hostname", default="rexdr.local")
    args = parser.parse_args()
    values = new_values()
    if args.k8s:
        print("apiVersion: v1\nkind: Secret\nmetadata:\n  name: rexdr-secrets\ntype: Opaque\ndata:")
        for k, v in values.items():
            print(f"  {k}: {base64.b64encode(v.encode()).decode()}")
        return
    print("REXDR secrets")
    write_env(values, args.rotate)
    write_cert(args.hostname)


if __name__ == "__main__":
    main()
