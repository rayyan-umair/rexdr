"""
rexdr - Detection Validation Runner
steps.py - Safe emulation step executors

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Each step type produces the observable behaviour of an ATT&CK
          technique - the network pattern, the log events - without the
          harmful payload. Every network step resolves its target through
          the lab allowlist and refuses anything outside it; every step is
          bounded in count, size and duration. Steps return a short log
          line for the run record.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import ipaddress
import os
import random
import socket
import string
import struct
from dataclasses import dataclass
from typing import Any

# -- Third Party -------------------------------------------------------------
import httpx

# -- Internal ----------------------------------------------------------------
from rexdr_core.security import internal_headers
from validation.config import settings

# ============================================================================

MAX_PORTS, MAX_BEACONS, MAX_TRANSFER_MB, MAX_DNS, MAX_LOGONS, MAX_WAIT_S = 2048, 120, 512, 2000, 50, 3600


class LabViolation(PermissionError):
    """Raised when a step would touch anything outside the lab allowlist."""


@dataclass
class Lab:
    hosts: dict[str, dict[str, Any]]
    allowed: list[ipaddress.IPv4Network | ipaddress.IPv6Network]

    def address(self, role: str) -> str:
        host = self.hosts.get(role)
        if not host:
            raise LabViolation(f"No lab host is defined for role '{role}'.")
        addr = str(host["address"])
        if not any(ipaddress.ip_address(addr) in net for net in self.allowed):
            raise LabViolation(f"Lab host '{role}' ({addr}) is outside the allowed lab ranges.")
        return addr

    def host(self, role: str) -> dict[str, Any]:
        self.address(role)
        return self.hosts[role]


def _bounded(value: int, ceiling: int, name: str) -> int:
    if value < 0 or value > ceiling:
        raise ValueError(f"{name} must be between 0 and {ceiling}.")
    return value


# ============================================================================
# Network behaviour
# ============================================================================

async def tcp_sweep(lab: Lab, step: dict) -> str:
    """Connect attempts across a port range - the footprint of T1046 network service discovery."""
    target = lab.address(step["target"])
    start, end = step.get("ports", [1, 1024])
    ports = list(range(int(start), int(end) + 1))
    _bounded(len(ports), MAX_PORTS, "port count")
    sem = asyncio.Semaphore(64)
    open_ports: list[int] = []

    async def probe(port: int) -> None:
        async with sem:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=0.6)
                open_ports.append(port)
                writer.close()
            except (OSError, asyncio.TimeoutError):
                pass
    await asyncio.gather(*(probe(p) for p in ports))
    return f"Swept {len(ports)} ports on {target}; {len(open_ports)} open."


async def http_beacon(lab: Lab, step: dict) -> str:
    """Fixed-interval HTTP callbacks to the lab sink - the timing signature of C2 beaconing."""
    host = lab.host(step.get("target", "sink"))
    url = f"http://{lab.address(step.get('target', 'sink'))}:{host.get('http_port', 8080)}{step.get('path', '/rexdr-beacon')}"
    count = _bounded(int(step.get("count", 20)), MAX_BEACONS, "beacon count")
    interval = float(step.get("interval_s", 30))
    jitter = float(step.get("jitter_pct", 0)) / 100
    sent = 0
    async with httpx.AsyncClient(timeout=5.0) as client:
        for _ in range(count):
            try:
                await client.get(url, headers={"User-Agent": "rexdr-validation"})
                sent += 1
            except httpx.HTTPError:
                pass
            await asyncio.sleep(interval * (1 + random.uniform(-jitter, jitter)))
    return f"Sent {sent}/{count} beacons to {url} every {interval:.0f}s."


async def data_transfer(lab: Lab, step: dict) -> str:
    """Large outbound upload to the lab sink - the volume signature of exfiltration (T1041)."""
    host = lab.host(step.get("target", "sink"))
    url = f"http://{lab.address(step.get('target', 'sink'))}:{host.get('http_port', 8080)}/rexdr-upload"
    megabytes = _bounded(int(step.get("megabytes", 200)), MAX_TRANSFER_MB, "transfer size (MB)")
    chunk = os.urandom(1024 * 1024)

    async def body():
        for _ in range(megabytes):
            yield chunk
    async with httpx.AsyncClient(timeout=600.0) as client:
        try:
            await client.post(url, content=body())
        except httpx.HTTPError as e:
            return f"Upload to {url} ended early: {e}"
    return f"Uploaded {megabytes} MB of random data to {url}."


def _dns_packet(name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"
    return header + question + struct.pack(">HH", qtype, 1)


async def dns_queries(lab: Lab, step: dict) -> str:
    """DNS query patterns: high-entropy labels, NXDOMAIN storms, rare TLDs, record-type spikes, DNS beacons."""
    resolver = lab.address(step.get("target", "resolver"))
    count = _bounded(int(step.get("count", 100)), MAX_DNS, "query count")
    pattern = step.get("pattern", "high_entropy")
    domain = step.get("domain", "rexdr-validation.test")
    qtype = {"A": 1, "TXT": 16, "MX": 15, "AAAA": 28, "NULL": 10}.get(step.get("record_type", "A"), 1)
    interval = float(step.get("interval_s", 0.05))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        for i in range(count):
            if pattern == "high_entropy":
                label = "".join(random.choices(string.ascii_lowercase + string.digits, k=40))
                name = f"{label}.{domain}"
            elif pattern == "nxdomain":
                name = f"nx-{random.getrandbits(48):x}.{domain}"
            elif pattern == "rare_tld":
                name = f"update.{step.get('tld', 'zip')}"
            else:  # beacon: same name on a fixed cadence
                name = f"cdn-sync.{domain}"
            sock.sendto(_dns_packet(name, qtype), (resolver, 53))
            await asyncio.sleep(interval)
    finally:
        sock.close()
    return f"Sent {count} '{pattern}' DNS queries (type {step.get('record_type', 'A')}) to {resolver}."


# ============================================================================
# Windows behaviour (WinRM, lab accounts only)
# ============================================================================

def _winrm_session(address: str, username: str, password: str):
    import winrm  # imported lazily: only emulation needs it
    return winrm.Session(f"http://{address}:5985/wsman", auth=(username, password),
                         transport=settings.winrm_transport)


async def winrm_command(lab: Lab, step: dict) -> str:
    """Run a fixed PowerShell command on a lab host, e.g. create then delete a test service."""
    address = lab.address(step["target"])
    if not settings.winrm_username:
        raise LabViolation("No lab WinRM account is configured (VALIDATION_WINRM_USERNAME).")
    command = step["powershell"]

    def run() -> str:
        result = _winrm_session(address, settings.winrm_username, settings.winrm_password).run_ps(command)
        out = (result.std_out or b"").decode(errors="replace").strip()[:500]
        if result.status_code != 0 and not step.get("allow_failure"):
            raise RuntimeError(f"Command exited {result.status_code}: {(result.std_err or b'').decode(errors='replace')[:300]}")
        return out
    output = await asyncio.to_thread(run)
    return f"Ran on {address}: {step.get('label', command[:60])} -> {output or 'ok'}"


async def winrm_failed_logons(lab: Lab, step: dict) -> str:
    """Repeated failed authentications against a lab host - event 4625 bursts (T1110)."""
    address = lab.address(step["target"])
    count = _bounded(int(step.get("count", 15)), MAX_LOGONS, "failed logon count")
    user = step.get("username", "rexdr-validation-nonexistent")

    def attempt() -> None:
        try:
            _winrm_session(address, user, "Not-The-Password-" + os.urandom(4).hex()).run_cmd("hostname")
        except Exception:
            pass
    for _ in range(count):
        await asyncio.to_thread(attempt)
        await asyncio.sleep(float(step.get("interval_s", 1)))
    return f"Generated {count} failed logons for '{user}' on {address}."


# ============================================================================
# Control steps
# ============================================================================

async def wait(lab: Lab, step: dict) -> str:
    seconds = _bounded(int(step.get("seconds", 30)), MAX_WAIT_S, "wait")
    await asyncio.sleep(seconds)
    return f"Waited {seconds}s."


async def operator_action(lab: Lab, step: dict) -> str:
    """A step a person performs in the lab (for techniques REXDR will not automate). The run waits for the detection."""
    return f"Operator instruction: {step['instruction']}"


async def sigma_replay(lab: Lab, step: dict) -> str:
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(f"{settings.siem_url}/replay/events", json=step["events"],
                                     headers=internal_headers("validation"))
        response.raise_for_status()
        data = response.json()
    step["_result"] = data
    return f"Replayed {data['events_processed']} event(s); {data['total_matches']} rule match(es)."


EXECUTORS = {fn.__name__: fn for fn in (tcp_sweep, http_beacon, data_transfer, dns_queries, winrm_command,
                                        winrm_failed_logons, wait, operator_action, sigma_replay)}
