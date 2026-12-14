"""
rexdr_core
accounts.py - One Windows account, written the way each protocol expects

Author  : Rayyan Umair
Date    : 2026-12-14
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
