"""
rexdr_core
accounts.py - One Windows account, written the way each protocol expects

Author  : Rayyan Umair
Date    : 2026-12-14
Updated : 2026-12-30 - normalize_username() moved here from the identity
          engine, so the Windows engine names an account the same way and
          the two can be correlated.
Purpose : An installer may type the service account as CORP\\svc-rexdr,
          svc-rexdr@corp.example or plain svc-rexdr. WinRM (NTLM) wants
          DOMAIN\\name; an LDAP simple bind against Active Directory wants
          name@domain. Every engine and the setup wizard's tests convert
          through here, so the same account works everywhere it is used.
          is_domain_controller() decides which targets are domain
          controllers the same way everywhere.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

BACKSLASH = "\\"


def directory_user(user: str, domain: str) -> str:
    """name@domain for an LDAP bind, however the account was typed."""
    user = (user or "").strip()
    if "@" in user or not domain:
        return user
    return f"{user.split(BACKSLASH)[-1]}@{domain.strip('.')}"


def winrm_user(user: str, domain: str) -> str:
    """DOMAIN\\name for WinRM, unless it was typed as name@domain (also accepted)."""
    user = (user or "").strip()
    if BACKSLASH in user or "@" in user or not domain:
        return user
    return f"{domain.strip('.')}{BACKSLASH}{user}"


def is_domain_controller(target: dict) -> bool:
    """A target is a domain controller when its role says so (the setup wizard writes
    role), or, in older target files without a role, when its name contains "DC"."""
    role = target.get("role")
    if role:
        return role == "domain_controller"
    return "DC" in str(target.get("name", "")).upper()


# Built-in Windows accounts that appear constantly in the Security log but
# never represent a real identity worth tracking, correlating on, or
# containing. Each was previously stored as a distinct entity and was
# eligible to form its own cross-engine attack chain.
BUILTIN_ACCOUNTS = {
    "system",
    "local system",
    "local service",
    "network service",
    "anonymous logon",
    "iusr",
    "guest",
}

# Per-session pseudo-accounts Windows creates and discards constantly.
BUILTIN_PREFIXES = ("umfd-", "dwm-", "font driver host")


def normalize_username(raw: str | None) -> str | None:
    """
    Reduce a Windows username to a single canonical entity id.

    The same account is reported several different ways depending on which
    event produced it - 'Administrator', 'administrator', and
    'Administrator@REXDRLAB.LOCAL' are one identity but were tracked as
    three separate entities, each able to form its own attack chain and
    generate its own case file.

    Returns None for anything that should not be tracked at all: machine
    accounts and built-in service accounts.
    """
    if not raw:
        return None

    name = raw.strip()
    if not name:
        return None

    # UPN realm suffix: Administrator@REXDRLAB.LOCAL -> Administrator
    if "@" in name:
        name = name.split("@", 1)[0]

    # NetBIOS prefix: REXDRLAB\Administrator -> Administrator
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]

    name = name.strip()
    if not name:
        return None

    # Machine accounts carry a trailing $ - but it sits before any realm
    # suffix, so this has to run after the suffix is stripped. Checking the
    # raw string misses LAB-DC01$@REXDRLAB.LOCAL entirely, which is exactly
    # how domain controllers ended up tracked as user entities.
    if name.endswith("$"):
        return None

    lowered = name.lower()

    if lowered in BUILTIN_ACCOUNTS:
        return None

    if any(lowered.startswith(prefix) for prefix in BUILTIN_PREFIXES):
        return None

    return lowered
