"""
rexdr - Incident Response Orchestration Engine
orchestrator.py - Response orchestration pipeline

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-08 - REXDR v2. Containment is approval-gated: a matched
          playbook runs its non-destructive actions (alerting, logging)
          immediately and turns every containment action into a pending
          approval request. A responder approves or rejects it; only then
          does the action execute, and a reversible action can be rolled
          back the same way. Cases open with an SLA, and every case,
          request, decision, execution and rollback is written to the
          evidence vault so "who authorised this?" always has an answer.
Purpose : For every active, uncontained attack chain from SIEM, find the
          matching playbook, request or execute its actions, and generate
          the case file - guaranteeing every chain results in a documented
          outcome.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Verify the threat. Execute the isolation. Preserve the evidence."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ipaddress
import logging
import uuid

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from response.ad_lockdown import AdLockdownClient
from response.config import settings
from response.database import ResponseDatabase
from response.forensic_triage import ForensicTriage
from response.governance import REVERSIBLE, GovernanceStore
from response.playbook_engine import PlaybookEngine
from rexdr_core.schemas import EntityType
from rexdr_core.security import internal_headers
from rexdr_core.vault_client import EvidenceKind, VaultClient

# ============================================================================

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CASE_CONTROLS = ["CSF:RS.MA-02", "CSF:RS.AN-06", "ISO27001:A.5.26", "ISO27001:A.5.28", "NIST80053:IR-4"]
ACTION_CONTROLS = ["CSF:RS.MI-01", "ISO27001:A.5.26", "NIST80053:IR-4", "SOC2:CC7.4"]


class ResponseOrchestrator:
    """
    Central orchestration pipeline. For every active, uncontained attack
    chain from SIEM, this finds the matching playbook, requests approval
    for containment, and generates the case file - guaranteeing every
    chain results in a documented outcome.
    """

    def __init__(
        self,
        db: ResponseDatabase,
        playbook_engine: PlaybookEngine,
        forensic_triage: ForensicTriage,
        ad_lockdown: AdLockdownClient,
        governance: GovernanceStore,
        vault: VaultClient,
    ) -> None:
        self.db = db
        self.playbook_engine = playbook_engine
        self.forensic_triage = forensic_triage
        self.ad_lockdown = ad_lockdown
        self.governance = governance
        self.vault = vault

    async def run_orchestration_pass(self) -> list[dict]:
        """
        Run a full orchestration pass: expire undecided requests, fetch
        active chains from SIEM, and process any not yet responded to.
        Returns the case summaries created during this pass.
        """
        self.playbook_engine.maybe_reload()
        for expired in self.governance.expire_overdue():
            await self._record_approval(expired, "expired")

        chains = await self._fetch_active_chains()
        new_cases = []
        for chain in chains:
            if self.db.has_responded(chain.get("chain_id")):
                continue
            case_summary = await self._process_chain(chain)
            if case_summary:
                new_cases.append(case_summary)

        if new_cases:
            logger.info("Orchestration pass complete - new_cases=%d", len(new_cases))
        await self.vault.flush()
        return new_cases

    # -------------------------------------------------------------------------
    # Chain processing
    # -------------------------------------------------------------------------

    async def _fetch_active_chains(self) -> list[dict]:
        """Fetch active attack chains from the SIEM engine API."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(f"{settings.siem_engine_url}/chains", params={"active_only": True},
                                            headers=internal_headers("response"))
                response.raise_for_status()
                return response.json().get("chains", [])
        except Exception as e:
            logger.error("Failed to fetch active chains from SIEM - error=%s", str(e))
            return []

    async def _process_chain(self, chain: dict) -> dict | None:
        """
        Match a playbook, run safe actions, request approval for containment,
        and generate the case file. A case file is created whatever happens.
        """
        chain_id = chain.get("chain_id")
        entity_id = chain.get("entity_id")
        severity = chain.get("severity", "medium")
        playbook = self.playbook_engine.find_matching_playbook(chain)
        gated = SEVERITY_RANK.get(severity, 2) >= SEVERITY_RANK.get(settings.approval_min_severity, 3)

        actions_taken: list[str] = []
        to_request: list[dict] = []
        if playbook:
            for action_def in playbook.actions:
                action_type = action_def.get("type")
                if action_type in settings.safe_actions:
                    actions_taken.append(await self._run_logged(action_type, action_def, entity_id, chain_id,
                                                                playbook.playbook_id))
                elif gated:
                    to_request.append(action_def)
                    actions_taken.append(f"Approval requested: {action_type.replace('_', ' ')} for '{entity_id}'.")
                else:
                    actions_taken.append(f"'{action_type}' not requested: chain severity '{severity}' is below "
                                         f"the approval threshold '{settings.approval_min_severity}'.")
        else:
            actions_taken.append("No matching playbook found for this chain. Case file generated for manual investigation.")

        case, file_path = self.forensic_triage.create_case(chain, actions_taken)
        case_id = str(case.case_id)
        self.db.insert_case_file(case, file_path)
        self.db.mark_chain_responded(chain_id, case_id)
        self.governance.open_case(case_id, severity, settings.case_sla_hours)
        await self.vault.record(EvidenceKind.CASE_FILE, subject=case_id, control_ids=CASE_CONTROLS, payload={
            "case_id": case_id, "chain_id": chain_id, "entity_id": entity_id, "severity": severity,
            "title": case.title, "chain_hash": case.chain_hash, "evidence_hashes": case.evidence_hashes,
            "playbook": playbook.playbook_id if playbook else None, "actions": actions_taken,
        })

        for action_def in to_request:
            approval = self.governance.request(
                entity_id=entity_id, action_type=action_def["type"], action_def=action_def,
                requested_by=f"playbook:{playbook.playbook_id}", ttl_hours=settings.approval_ttl_hours,
                chain_id=chain_id, case_id=case_id, playbook_id=playbook.playbook_id,
                reason=f"Matched playbook '{playbook.name}' on {severity} chain {chain_id}",
            )
            await self._record_approval(approval, "requested")
            await self._notify("approval.requested", severity, {
                "approval_id": approval["approval_id"], "action": approval["action_type"],
                "entity": entity_id, "case_id": case_id, "expires_at": approval["expires_at"].isoformat()})

        await self._link_case_to_chain(chain_id, case_id)
        self.db.upsert_entity_observation(entity_id=entity_id, entity_type=EntityType.USER_ACCOUNT, is_contained=False)
        return {"case_id": case_id, "chain_id": chain_id, "entity_id": entity_id, "severity": severity,
                "playbook": playbook.name if playbook else None, "actions": actions_taken,
                "pending_approvals": len(to_request), "file_path": file_path}

    # -------------------------------------------------------------------------
    # Approval-gated execution
    # -------------------------------------------------------------------------

    async def execute_approved(self, approval: dict) -> dict:
        """Execute an approved request and record the outcome. Called by the API after a decision."""
        try:
            result = await self._execute_action(approval["action_type"], approval["action_def"], approval["entity_id"])
            succeeded = True
        except Exception as e:
            result, succeeded = f"Action '{approval['action_type']}' failed: {e}", False
        self.db.insert_action(
            action_id=approval["approval_id"], case_id=approval.get("case_id"), chain_id=approval.get("chain_id") or "",
            entity_id=approval["entity_id"], action_type=approval["action_type"],
            playbook_id=approval.get("playbook_id") or "manual", status="success" if succeeded else "failed",
            details=f"{result} Approved by {approval.get('decided_by')}.",
        )
        updated = self.governance.record_execution(approval["approval_id"], succeeded, result)
        if succeeded and approval["action_type"] == "disable_ad_account":
            self.db.upsert_entity_observation(entity_id=approval["entity_id"],
                                              entity_type=EntityType.USER_ACCOUNT, is_contained=True)
        await self.vault.record(EvidenceKind.RESPONSE_ACTION, subject=approval["approval_id"],
                                control_ids=ACTION_CONTROLS, actor=approval.get("decided_by"), payload={
                                    "approval_id": approval["approval_id"], "action": approval["action_type"],
                                    "entity": approval["entity_id"], "case_id": approval.get("case_id"),
                                    "succeeded": succeeded, "result": result,
                                    "requested_by": approval["requested_by"], "approved_by": approval.get("decided_by")})
        return updated

    async def rollback(self, approval: dict, actor: str) -> dict:
        """Reverse an executed, reversible action. The rollback is itself recorded as an action."""
        inverse = REVERSIBLE.get(approval["action_type"])
        if not inverse or approval["status"] != "executed":
            raise ValueError("Only executed, reversible actions can be rolled back.")
        try:
            result = await self._execute_action(inverse, {"type": inverse}, approval["entity_id"])
            succeeded = True
        except Exception as e:
            result, succeeded = f"Rollback failed: {e}", False
        if succeeded:
            self.governance.mark_rolled_back(approval["approval_id"], actor)
            self.db.upsert_entity_observation(entity_id=approval["entity_id"],
                                              entity_type=EntityType.USER_ACCOUNT, is_contained=False)
        if approval.get("case_id"):
            self.governance.timeline(approval["case_id"], actor, "action_rolled_back" if succeeded else "rollback_failed",
                                     result)
        await self.vault.record(EvidenceKind.RESPONSE_ACTION, subject=approval["approval_id"],
                                control_ids=ACTION_CONTROLS, actor=actor, payload={
                                    "approval_id": approval["approval_id"], "action": inverse, "rollback": True,
                                    "entity": approval["entity_id"], "succeeded": succeeded, "result": result})
        return {"rolled_back": succeeded, "result": result}

    async def _record_approval(self, approval: dict, event: str) -> None:
        await self.vault.record(EvidenceKind.APPROVAL, subject=approval["approval_id"], control_ids=ACTION_CONTROLS,
                                actor=approval.get("decided_by") or approval["requested_by"], payload={
                                    "event": event, **{k: (v.isoformat() if hasattr(v, "isoformat") else v)
                                                       for k, v in approval.items()}})

    async def _run_logged(self, action_type: str, action_def: dict, entity_id: str, chain_id: str,
                          playbook_id: str) -> str:
        try:
            result, status = await self._execute_action(action_type, action_def, entity_id), "success"
        except Exception as e:
            result, status = f"Action '{action_type}' failed: {e}", "failed"
        self.db.insert_action(action_id=str(uuid.uuid4()), case_id=None, chain_id=chain_id, entity_id=entity_id,
                              action_type=action_type, playbook_id=playbook_id, status=status, details=result)
        return result

    async def _notify(self, event: str, severity: str, data: dict) -> None:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{settings.integrations_url}/dispatch",
                                  json={"event": event, "severity": severity, "data": data},
                                  headers=internal_headers("response"))
        except httpx.HTTPError:
            logger.debug("Integrations hub unreachable - event=%s", event)

    async def _link_case_to_chain(self, chain_id: str, case_id: str) -> None:
        """Best-effort back-reference from the SIEM chain to its case file."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(f"{settings.siem_engine_url}/chains/{chain_id}/case",
                                             json={"case_file_id": case_id},
                                             headers=internal_headers("response"))
                response.raise_for_status()
        except Exception as e:
            logger.warning("Failed to link case file to chain - chain_id=%s case_id=%s error=%s",
                           chain_id, case_id, str(e))

    async def _execute_action(self, action_type: str, action_def: dict, entity_id: str) -> str:
        """Dispatch a single action to its handler."""
        ad_actions = ("disable_ad_account", "enable_ad_account", "revoke_kerberos_tickets")
        # Chains keyed on an IP cannot have AD actions applied - the entity id
        # would be treated as a username and the call would fail every time.
        if action_type in ad_actions and self._is_ip_entity(entity_id):
            return (f"Skipped '{action_type}' - entity '{entity_id}' is an IP address, not an AD account. "
                    f"This action requires an identity-keyed chain.")
        if action_type == "disable_ad_account":
            if await self.ad_lockdown.disable_account(entity_id):
                return f"AD account '{entity_id}' disabled via Identity engine."
            raise RuntimeError("AD lockdown call did not succeed.")
        if action_type == "enable_ad_account":
            if await self.ad_lockdown.enable_account(entity_id):
                return f"AD account '{entity_id}' re-enabled via Identity engine."
            raise RuntimeError("AD enable call did not succeed.")
        if action_type == "revoke_kerberos_tickets":
            if await self.ad_lockdown.revoke_tickets(entity_id):
                return f"Kerberos tickets revoked for '{entity_id}'."
            raise RuntimeError("Kerberos ticket revocation did not succeed.")
        if action_type == "alert_administrator":
            return f"Administrator alert sent: {action_def.get('message', 'Critical incident detected.')}"
        if action_type == "log_only":
            return f"Logged incident for entity '{entity_id}' - no automated containment configured."
        raise ValueError(f"Unknown action type: {action_type}")

    @staticmethod
    def _is_ip_entity(entity_id: str) -> bool:
        try:
            ipaddress.ip_address(entity_id)
            return True
        except ValueError:
            return False
