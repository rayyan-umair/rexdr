"""
rexdr - Threat Intelligence
feeds.py - MISP, OpenCTI and abuse.ch feed clients

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Pulls network indicators (IP addresses, domains, URLs) from the
          sources a SOC actually uses and normalises them into one shape:
          value, type, source, confidence, tags. Indicators carry an expiry
          so stale intelligence ages out instead of firing forever.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Yesterday's logs, today's knowledge."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

# -- Third Party -------------------------------------------------------------
import httpx

# ============================================================================

STIX_RX = re.compile(r"\[(ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*'([^']+)'\]")


@dataclass
class Indicator:
    value: str
    type: str          # ip | domain | url
    source: str
    confidence: int
    tags: list[str]


def classify(value: str) -> str | None:
    value = value.strip()
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if value.startswith(("http://", "https://")):
        return "url"
    if re.fullmatch(r"(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}", value.lower()):
        return "domain"
    return None


async def abusech_feodo(client: httpx.AsyncClient, auth_key: str | None) -> list[Indicator]:
    """Feodo Tracker botnet C2 IP blocklist."""
    response = await client.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                                headers={"Auth-Key": auth_key} if auth_key else {})
    response.raise_for_status()
    return [Indicator(e["ip_address"], "ip", "abuse.ch Feodo Tracker", 90,
                      [t for t in (e.get("malware"), "botnet-c2") if t]) for e in response.json()]


async def abusech_urlhaus(client: httpx.AsyncClient, auth_key: str | None) -> list[Indicator]:
    """URLhaus recent malware distribution URLs; their hosts become domain indicators too."""
    response = await client.get("https://urlhaus.abuse.ch/downloads/text_recent/",
                                headers={"Auth-Key": auth_key} if auth_key else {})
    response.raise_for_status()
    out = []
    for line in response.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(Indicator(line, "url", "abuse.ch URLhaus", 80, ["malware-distribution"]))
        host = urlparse(line).hostname or ""
        kind = classify(host)
        if kind:
            out.append(Indicator(host, kind, "abuse.ch URLhaus", 70, ["malware-distribution"]))
    return out


async def misp(client: httpx.AsyncClient, url: str, api_key: str, days: int = 7) -> list[Indicator]:
    response = await client.post(f"{url.rstrip('/')}/attributes/restSearch", headers={
        "Authorization": api_key, "Accept": "application/json", "Content-Type": "application/json"},
        json={"returnFormat": "json", "last": f"{days}d", "to_ids": True,
              "type": ["ip-dst", "ip-src", "domain", "hostname", "url"]})
    response.raise_for_status()
    out = []
    for a in (response.json().get("response") or {}).get("Attribute", []):
        kind = classify(a.get("value", ""))
        if kind:
            out.append(Indicator(a["value"], kind, "MISP", 75, [t["name"] for t in a.get("Tag", [])][:10]))
    return out


async def opencti(client: httpx.AsyncClient, url: str, token: str, limit: int = 2000) -> list[Indicator]:
    query = """query($first:Int){indicators(first:$first, orderBy: created_at, orderMode: desc,
               filters:{mode:and, filters:[{key:"pattern_type", values:["stix"]}], filterGroups:[]})
               {edges{node{pattern confidence objectLabel{value}}}}}"""
    response = await client.post(f"{url.rstrip('/')}/graphql", headers={"Authorization": f"Bearer {token}"},
                                 json={"query": query, "variables": {"first": limit}})
    response.raise_for_status()
    out = []
    for edge in ((response.json().get("data") or {}).get("indicators") or {}).get("edges", []):
        node = edge["node"]
        for kind, value in STIX_RX.findall(node.get("pattern") or ""):
            mapped = {"ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "domain", "url": "url"}[kind]
            out.append(Indicator(value, mapped, "OpenCTI", int(node.get("confidence") or 50),
                                 [l["value"] for l in node.get("objectLabel") or []][:10]))
    return out
