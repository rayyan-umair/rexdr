"""
rexdr - Identity and Access Gateway
credentials.py - Password hashing and TOTP second factor

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Password hashing with scrypt (memory-hard, standard library, no
          native build dependencies) and RFC 6238 time-based one-time
          passwords for MFA. Hashes are self-describing so parameters can
          be raised later without invalidating existing passwords.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Every door has one key, and every key is logged."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

# ============================================================================

SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_LEN = 2 ** 15, 8, 1, 32


def hash_password(password: str) -> str:
    """Return a self-describing scrypt hash: scrypt$N$r$p$salt$hash."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            dklen=SCRYPT_LEN, maxmem=128 * 1024 * 1024)
    return "$".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
                     base64.b64encode(salt).decode(), base64.b64encode(digest).decode()])


def verify_password(password: str, stored: str) -> bool:
    """Constant-time verification against a stored scrypt hash."""
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r),
                                p=int(p), dklen=len(expected), maxmem=128 * 1024 * 1024)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def password_problems(password: str, min_length: int) -> list[str]:
    """Explain why a password is unacceptable. Empty list means acceptable."""
    problems = []
    if len(password) < min_length:
        problems.append(f"at least {min_length} characters")
    classes = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                   any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if classes < 3:
        problems.append("at least three of: lowercase, uppercase, digit, symbol")
    return problems


def generate_password(length: int = 20) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if not password_problems(candidate, 12):
            return candidate


# ============================================================================
# TOTP (RFC 6238)
# ============================================================================

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(secret_b32: str, at: float | None = None, step: int = 30) -> str:
    return _hotp(secret_b32, int((at or time.time()) // step))


def totp_counter(secret_b32: str, code: str, window: int = 1, step: int = 30) -> int | None:
    """The time step a code belongs to (current, or one either side for clock drift), or None."""
    if not (code.isascii() and code.isdigit()):   # isdigit() alone accepts Arabic numerals, say
        return None
    counter = int(time.time() // step)
    for d in range(-window, window + 1):
        if hmac.compare_digest(_hotp(secret_b32, counter + d), code):
            return counter + d
    return None


def verify_totp(secret_b32: str, code: str, window: int = 1, step: int = 30) -> bool:
    """Accept the current code and one step either side, to absorb clock drift."""
    return totp_counter(secret_b32, code, window, step) is not None


def totp_uri(secret_b32: str, username: str, issuer: str = "REXDR") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}"
            f"?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30")
