"""
rexdr - Network Flow Intelligence Engine
capture.py - Packet capture layer

Author  : Rayyan Umair
Date    : 2026-06-17
Updated : 2026-12-30 - Replies count towards the flow they answer; the flow
          table is locked (the expiry thread could die on a busy network).
Purpose : Captures live network traffic or replays from a PCAP file,
          aggregates packets into flow records, and yields completed
          flows for inspection. Uses scapy for packet parsing. Tracks
          active flows in memory and closes them after flow_timeout_seconds
          of inactivity. This is the only module that touches raw packets.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Silence the noise, strike the signal."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import ipaddress
import logging
import threading
import time
import uuid
from datetime import datetime, timezone

# -- Third Party -------------------------------------------------------------
from scapy.all import sniff, rdpcap, IP, TCP, UDP, Packet

# -- Internal ----------------------------------------------------------------
from network_flow.config import settings

# ============================================================================

logger = logging.getLogger(__name__)


def is_external_ip(ip: str) -> bool:
    """
    True for an address on the internet. Loopback, link-local, multicast and
    broadcast addresses are not: every PC announces itself to
    239.255.255.250 at a fixed interval, which would read as beaconing.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


class FlowKey:
    """Names a flow from the side that opened it. Replies are matched to it by PacketCapture."""

    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str):
        self.src_ip   = src_ip
        self.dst_ip   = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

    def key(self) -> str:
        return f"{self.src_ip}:{self.src_port}-{self.dst_ip}:{self.dst_port}-{self.protocol}"


class ActiveFlow:
    """Tracks an in-progress flow's accumulated state."""

    def __init__(self, flow_key: FlowKey):
        self.flow_id        = str(uuid.uuid4())
        self.flow_key       = flow_key
        self.start_time     = datetime.now(timezone.utc)
        self.last_seen      = time.time()
        self.packet_count   = 0
        self.bytes_sent     = 0
        self.bytes_received = 0
        self.flags: set[str] = set()

    def to_dict(self) -> dict:
        is_external = is_external_ip(self.flow_key.dst_ip)
        return {
            "flow_id":        self.flow_id,
            "src_ip":         self.flow_key.src_ip,
            "dst_ip":         self.flow_key.dst_ip,
            "src_port":       self.flow_key.src_port,
            "dst_port":       self.flow_key.dst_port,
            "protocol":       self.flow_key.protocol,
            "start_time":     self.start_time,
            "end_time":       datetime.now(timezone.utc),
            "packet_count":   self.packet_count,
            "bytes_sent":     self.bytes_sent,
            "bytes_received": self.bytes_received,
            "flags":          ",".join(sorted(self.flags)),
            "is_external":    is_external,
        }


class PacketCapture:
    """
    Live or replay packet capture with flow aggregation.

    Usage:
        capture = PacketCapture()
        capture.run(on_flow)      # calls on_flow(dict) for every finished flow
    """

    def __init__(self) -> None:
        self.active_flows: dict[str, ActiveFlow] = {}
        # The sniffer adds flows while the expiry thread walks them
        self._lock = threading.Lock()
        self._stopped = threading.Event()

    def run(self, flow_callback) -> None:
        """
        Starts capture and calls flow_callback(flow_dict) for every
        completed flow. Runs in live capture mode unless
        pcap_replay_path is configured. This is no longer a generator -
        sniff() blocks indefinitely in live mode, so completed flows
        must be pushed out via callback from a parallel timer thread
        rather than yielded after sniff() returns, since sniff() with
        no count/timeout never returns on its own.
        """
        if settings.pcap_replay_path and settings.pcap_replay_path.exists():
            self._run_replay(flow_callback)
        else:
            self._run_live(flow_callback)

    # -------------------------------------------------------------------------
    # Live capture
    # -------------------------------------------------------------------------

    def _run_live(self, flow_callback) -> None:
        logger.info(
            "Starting live capture - interface=%s filter=%s",
            settings.capture_interface,
            settings.capture_filter or "(none)",
        )

        def handle_packet(pkt: Packet):
            self._process_packet(pkt)

        expiry_thread = threading.Thread(
            target=self._expiry_loop,
            args=(flow_callback,),
            daemon=True,
        )
        expiry_thread.start()

        try:
            sniff(
                iface  = settings.capture_interface,
                filter = settings.capture_filter or None,
                prn    = handle_packet,
                store  = False,
            )
        finally:
            self._stopped.set()       # ends the expiry thread; a new capture starts its own

    def _expiry_loop(self, flow_callback) -> None:
        """
        Runs continuously on its own thread while sniff() blocks on the
        main capture thread. Checks for expired flows every few seconds
        and pushes each one out via flow_callback as it expires.
        """
        while not self._stopped.wait(5):
            for flow in self._drain_expired_flows():
                flow_callback(flow)

    # -------------------------------------------------------------------------
    # Replay mode
    # -------------------------------------------------------------------------

    def _run_replay(self, flow_callback) -> None:
        logger.info(
            "Starting PCAP replay - path=%s",
            settings.pcap_replay_path,
        )

        packets = rdpcap(str(settings.pcap_replay_path))
        for pkt in packets:
            self._process_packet(pkt)

        # Flush all flows at end of replay
        for flow in self.active_flows.values():
            flow_callback(flow.to_dict())
        self.active_flows.clear()

    # -------------------------------------------------------------------------
    # Packet processing
    # -------------------------------------------------------------------------

    def _process_packet(self, pkt: Packet) -> None:
        if IP not in pkt:
            return

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        size   = len(pkt)

        protocol = "OTHER"
        src_port = 0
        dst_port = 0
        flags    = ""

        if TCP in pkt:
            protocol = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags    = str(pkt[TCP].flags)
        elif UDP in pkt:
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        forward = FlowKey(src_ip, dst_ip, src_port, dst_port, protocol)
        reverse = FlowKey(dst_ip, src_ip, dst_port, src_port, protocol)

        with self._lock:
            # A reply belongs to the flow its request opened. Counted as a flow
            # of its own, a busy server answering many clients would look like
            # a port scan of theirs, and bytes_received would always be zero.
            flow, is_reply = self.active_flows.get(forward.key()), False
            if flow is None:
                flow, is_reply = self.active_flows.get(reverse.key()), True
            if flow is None:
                # Joined mid-conversation: a well-known port talking to a high one is the server
                is_reply = 0 < src_port < 1024 <= dst_port and flags != "S"
                opener = reverse if is_reply else forward
                flow = self.active_flows[opener.key()] = ActiveFlow(opener)

            flow.packet_count += 1
            if is_reply:
                flow.bytes_received += size
            else:
                flow.bytes_sent += size
            flow.last_seen = time.time()
            if flags:
                flow.flags.add(flags)

    def _drain_expired_flows(self) -> list[dict]:
        """Remove and return flows that have exceeded the idle timeout."""
        now = time.time()
        with self._lock:
            expired_keys = [
                k for k, f in self.active_flows.items()
                if now - f.last_seen > settings.flow_timeout_seconds
            ]
            return [self.active_flows.pop(k).to_dict() for k in expired_keys]
