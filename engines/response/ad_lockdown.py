"""
rexdr - Incident Response Orchestration Engine
ad_lockdown.py - Active Directory account lockdown integration

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-08 - REXDR v2: sends the internal service token, and adds
          enable_account() so an approved lockdown can be rolled back.
Purpose : HTTP client for calling back into the Identity engine to
          disable compromised AD accounts and revoke Kerberos tickets
          as part of automated containment playbook execution. This
          is the mechanism that makes coordinated cross-engine response
          possible - response orchestrates, identity executes the
          actual AD-level lockdown.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Verify the threat. Execute the isolation. Preserve the evidence."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from response.config import settings
from rexdr_core.security import internal_headers

# ============================================================================

logger = logging.getLogger(__name__)


class AdLockdownClient:
    """
    Client for the Identity engine's /lockdown endpoints. Each call returns
    once Active Directory confirmed the change, and raises RuntimeError with
    the reason otherwise - the reason ends up in the case and the evidence.
    """

    def __init__(self) -> None:
        self.base_url = settings.identity_engine_url

    async def disable_account(self, username: str) -> None:
        await self._call("disable", username)

    async def enable_account(self, username: str) -> None:
        """The rollback of disable_account."""
        await self._call("enable", username)

    async def revoke_tickets(self, username: str) -> None:
        """Reset the account's password, which ends its Kerberos tickets."""
        await self._call("revoke-tickets", username)

    async def _call(self, action: str, username: str) -> None:
        try:
            async with httpx.AsyncClient(timeout=90.0) as client:     # may try several domain controllers
                response = await client.post(f"{self.base_url}/lockdown/{action}", json={"username": username},
                                             headers=internal_headers("response"))
        except httpx.HTTPError as e:
            raise RuntimeError(f"The identity engine did not answer: {str(e) or type(e).__name__}") from e
        if response.is_error:
            try:
                reason = response.json()["detail"]
            except (ValueError, KeyError, TypeError):
                reason = f"HTTP {response.status_code}"
            logger.error("AD lockdown failed - action=%s username=%s reason=%s", action, username, reason)
            raise RuntimeError(str(reason))
        logger.info("AD lockdown done - action=%s username=%s", action, username)
