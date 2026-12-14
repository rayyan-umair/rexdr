"""
rexdr - Cloud and Identity Sources
collectors.py - Entra ID, CloudTrail, Zeek and Suricata collectors

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Pull-based collectors with persisted cursors, so a restart never
          re-reads or skips data. Each collector returns raw records for
          detections plus posture facts for control tests (MFA registration
          coverage, CloudTrail multi-region logging). Every call is
          read-only; the credentials REXDR is given never need write scope.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The perimeter moved. The evidence has to follow it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from cloud_sources.config import settings

# ============================================================================

logger = logging.getLogger(__name__)
GRAPH = "https://graph.microsoft.com/v1.0"


class EntraCollector:
    """Microsoft Graph sign-in logs and MFA registration details (client-credentials flow)."""

    name = "entra_id"

    def configured(self) -> bool:
        return bool(settings.entra_tenant_id and settings.entra_client_id and settings.entra_client_secret)

    async def _token(self, client: httpx.AsyncClient) -> str:
        response = await client.post(
            f"https://login.microsoftonline.com/{settings.entra_tenant_id}/oauth2/v2.0/token",
            data={"grant_type": "client_credentials", "client_id": settings.entra_client_id,
                  "client_secret": settings.entra_client_secret, "scope": "https://graph.microsoft.com/.default"})
        response.raise_for_status()
        return response.json()["access_token"]

    async def _paged(self, client: httpx.AsyncClient, url: str, headers: dict, cap: int = 5000) -> list[dict]:
        items: list[dict] = []
        while url and len(items) < cap:
            response = await client.get(url, headers=headers)
            if response.status_code == 429:
                await asyncio.sleep(int(response.headers.get("Retry-After", "5")))
                continue
            response.raise_for_status()
            data = response.json()
            items += data.get("value", [])
            url = data.get("@odata.nextLink")
        return items

    async def collect(self, cursor: str | None) -> tuple[list[dict], dict[str, Any], str]:
        since = cursor or (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        async with httpx.AsyncClient(timeout=30.0) as client:
            headers = {"Authorization": f"Bearer {await self._token(client)}"}
            signins = await self._paged(client, f"{GRAPH}/auditLogs/signIns?$filter=createdDateTime ge {since}"
                                                f"&$orderby=createdDateTime asc&$top=500", headers)
            registrations = await self._paged(client, f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails"
                                                      f"?$top=999", headers, cap=50000)
        members = [r for r in registrations if r.get("userType", "member") == "member"]
        posture = {"entra_users": len(members),
                   "entra_mfa_registered_pct": round(100 * sum(1 for r in members if r.get("isMfaRegistered"))
                                                     / max(len(members), 1), 1) if members else None}
        new_cursor = max((s["createdDateTime"] for s in signins), default=since)
        return signins, posture, new_cursor


class CloudTrailCollector:
    """CloudTrail management events (LookupEvents) and trail status across configured regions."""

    name = "aws_cloudtrail"

    def configured(self) -> bool:
        return settings.aws_enabled

    def _collect_sync(self, cursor: str | None) -> tuple[list[dict], dict[str, Any], str]:
        import boto3  # imported lazily: only needed when AWS is enabled
        start = datetime.fromisoformat(cursor) if cursor else datetime.now(timezone.utc) - timedelta(hours=1)
        events: list[dict] = []
        multi_region_logging = False
        for region in settings.aws_regions:
            client = boto3.client("cloudtrail", region_name=region)
            paginator = client.get_paginator("lookup_events")
            for page in paginator.paginate(StartTime=start, PaginationConfig={"MaxItems": 5000}):
                events += [json.loads(e["CloudTrailEvent"]) for e in page.get("Events", [])]
            for trail in client.describe_trails(includeShadowTrails=True).get("trailList", []):
                if trail.get("IsMultiRegionTrail"):
                    status = client.get_trail_status(Name=trail["TrailARN"])
                    multi_region_logging = multi_region_logging or bool(status.get("IsLogging"))
        newest = max((e.get("eventTime") for e in events), default=start.isoformat())
        return events, {"cloudtrail_multi_region_logging": multi_region_logging}, newest

    async def collect(self, cursor: str | None):
        return await asyncio.to_thread(self._collect_sync, cursor)


class FileTail:
    """Reads JSON lines appended to a file since the last offset (Suricata eve.json, Zeek JSON logs)."""

    def __init__(self, name: str, path: Path) -> None:
        self.name = name
        self.path = path

    def configured(self) -> bool:
        return self.path.exists()

    async def collect(self, cursor: str | None) -> tuple[list[dict], dict[str, Any], str]:
        # Up to 50,000 lines per pass - read on a worker thread so a large
        # backlog never stalls the service's event loop.
        return await asyncio.to_thread(self._collect_sync, cursor)

    def _collect_sync(self, cursor: str | None) -> tuple[list[dict], dict[str, Any], str]:
        offset = int(cursor or 0)
        size = self.path.stat().st_size
        if size < offset:      # file rotated
            offset = 0
        records = []
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            for _ in range(50_000):
                line = f.readline()
                if not line:
                    break
                try:
                    records.append(json.loads(line))
                except ValueError:
                    continue
            offset = f.tell()
        return records, {}, str(offset)
