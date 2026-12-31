"""
rexdr - Active Directory Intelligence Engine
lockdown.py - The three changes REXDR can make to an account

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : Disable an account, enable it again, and reset its password so its
          Kerberos tickets stop working. Called only by the Response engine,
          after a person approved the action. Each change is confirmed:
          Active Directory answers a change it refuses (the service account
          lacks the right, say) without an error, and an unchecked answer
          would be recorded as a containment that never happened.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust, but verify the keys."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
import secrets
import string
from collections.abc import Callable

# -- Third Party -------------------------------------------------------------
from ldap3 import ALL, MODIFY_REPLACE, Connection, Server
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

# -- Internal ----------------------------------------------------------------
from identity.config import settings
from identity.domain_snapshot import LDAP_CONNECT_TIMEOUT, LDAP_RECEIVE_TIMEOUT
from rexdr_core.accounts import directory_user

# ============================================================================

logger = logging.getLogger(__name__)

ACCOUNTDISABLE = 0x2


class AccountNotFound(Exception):
    pass


class LockdownFailed(Exception):
    """The directory could not be reached, or refused the change."""


def connect(address: str, ldaps: bool) -> Connection:
    server = Server(address, port=636 if ldaps else settings.ldap_port, use_ssl=ldaps, get_info=ALL,
                    connect_timeout=LDAP_CONNECT_TIMEOUT)
    return Connection(server, user=directory_user(settings.winrm_username, settings.ldap_domain),
                      password=settings.winrm_password, auto_bind=True, auto_referrals=False,
                      receive_timeout=LDAP_RECEIVE_TIMEOUT)


def _change(controllers: list[str], username: str, ldaps: bool, change: Callable[[Connection, object], bool]) -> None:
    """Find the account on the first domain controller that answers, apply the change and check it was accepted."""
    conn, problem = None, "no domain controller is configured"
    for address in controllers:
        try:
            conn = connect(address, ldaps)
            break
        except (LDAPException, OSError) as e:
            problem = f"{address}: {e}"
            logger.warning("Domain controller did not answer - %s", problem)
    if conn is None:
        raise LockdownFailed(problem)

    try:
        # The name comes from an event log, so it is data: escaped, never part of the filter's syntax
        conn.search(settings.ldap_base_dn,
                    f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter_chars(username)}))",
                    attributes=["userAccountControl"])
        if len(conn.entries) != 1:
            raise AccountNotFound(username)
        if not change(conn, conn.entries[0]):
            result = conn.result or {}
            raise LockdownFailed(f"Active Directory refused the change: {result.get('description', 'unknown reason')}. "
                                 "Check that the service account may manage this account.")
    except LDAPException as e:
        raise LockdownFailed(str(e)) from e
    finally:
        conn.unbind()


def set_enabled(controllers: list[str], username: str, enabled: bool) -> None:
    def change(conn: Connection, entry) -> bool:
        flags = int(entry.userAccountControl.value)
        flags = flags & ~ACCOUNTDISABLE if enabled else flags | ACCOUNTDISABLE
        return conn.modify(entry.entry_dn, {"userAccountControl": [(MODIFY_REPLACE, [flags])]})
    _change(controllers, username, settings.ldap_use_ssl, change)
    logger.warning("AD account %s - username=%s", "enabled" if enabled else "disabled", username)


def reset_password(controllers: list[str], username: str) -> None:
    """A new random password ends the account's Kerberos tickets. Always LDAPS: AD refuses password changes without it."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    # one of each kind, so a domain's complexity policy never refuses it
    password = "aA1!" + "".join(secrets.choice(alphabet) for _ in range(24))
    _change(controllers, username, True,
            lambda conn, entry: conn.extend.microsoft.modify_password(entry.entry_dn, password))
    logger.warning("Kerberos tickets revoked by password reset - username=%s", username)
