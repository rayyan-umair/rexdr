"""
rexdr - Evidence Vault
signer.py - Ed25519 checkpoint signing

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Owns the vault's signing key. Generates it once with owner-only
          permissions, signs checkpoint messages, and verifies signatures
          for any key id the vault has used. The public key is published
          so an auditor can verify checkpoints with standard tooling and
          without trusting REXDR itself.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A signature is a promise someone else can check."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import base64
import logging
import os
from pathlib import Path

# -- Third Party -------------------------------------------------------------
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import sha256_hex

# ============================================================================

logger = logging.getLogger(__name__)


class CheckpointSigner:
    """Loads (or creates) the vault key and signs checkpoint messages."""

    def __init__(self, key_path: Path) -> None:
        self.key_path = Path(key_path)
        self._private = self._load_or_create()
        self.public_key: Ed25519PublicKey = self._private.public_key()
        raw = self.public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = sha256_hex(raw)[:16]

    def _load_or_create(self) -> Ed25519PrivateKey:
        if self.key_path.exists():
            data = self.key_path.read_bytes()
            key = serialization.load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise RuntimeError(f"Vault key at {self.key_path} is not an Ed25519 key.")
            return key

        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Create with 0600 from the first byte - never world-readable, even briefly.
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        logger.warning("Generated new vault signing key - path=%s. Back it up offline.", self.key_path)
        return key

    @staticmethod
    def message(seq: int, record_hash: str, created_at: str) -> bytes:
        """The exact bytes signed for a checkpoint. Documented in docs/evidence-integrity.md."""
        return f"rexdr-vault-checkpoint|v1|{seq}|{record_hash}|{created_at}".encode("utf-8")

    def sign(self, seq: int, record_hash: str, created_at: str) -> str:
        return base64.b64encode(self._private.sign(self.message(seq, record_hash, created_at))).decode()

    def verify(self, seq: int, record_hash: str, created_at: str, signature_b64: str) -> bool:
        try:
            self.public_key.verify(base64.b64decode(signature_b64), self.message(seq, record_hash, created_at))
            return True
        except (InvalidSignature, ValueError):
            return False

    def public_pem(self) -> str:
        return self.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
