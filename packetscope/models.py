"""Data models shared by PacketScope analysis and reporting modules."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

PROTOCOL_NAMES = ("TCP", "UDP", "ICMP", "Other")


@dataclass
class HostTraffic:
    """Packet and IPv4-byte totals associated with one host."""

    packets: int = 0
    bytes: int = 0

    def add_packet(self, packet_size: int) -> None:
        """Add one packet and its IPv4-layer size to the totals."""
        self.packets += 1
        self.bytes += packet_size


@dataclass(frozen=True, order=True)
class FlowKey:
    """Directional TCP or UDP 5-tuple identifying a flow."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str


@dataclass
class FlowStats:
    """Traffic and timing statistics for one directional flow."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_count: int = 0
    byte_count: int = 0
    first_seen: float | None = None
    last_seen: float | None = None

    @property
    def duration(self) -> float:
        """Return elapsed seconds between the first and last packet."""
        if self.first_seen is None or self.last_seen is None:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)

    def add_packet(self, packet_size: int, timestamp: float) -> None:
        """Add a packet's IPv4 size and timestamp to the flow."""
        self.packet_count += 1
        self.byte_count += packet_size
        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
        if self.last_seen is None or timestamp > self.last_seen:
            self.last_seen = timestamp


@dataclass(frozen=True)
class HeuristicFinding:
    """A conservative heuristic match that may merit human review."""

    type: str
    severity: str
    source_host: str | None
    evidence: dict[str, object]
    explanation: str


@dataclass
class AnalysisResult:
    """Aggregated statistics produced from a capture."""

    total_packets: int = 0
    ipv4_packets: int = 0
    protocol_counts: Counter[str] = field(
        default_factory=lambda: Counter({name: 0 for name in PROTOCOL_NAMES})
    )
    unique_hosts: set[str] = field(default_factory=set)
    source_traffic: dict[str, HostTraffic] = field(default_factory=dict)
    destination_traffic: dict[str, HostTraffic] = field(default_factory=dict)
    destination_ports: Counter[tuple[str, int]] = field(default_factory=Counter)
    flows: dict[FlowKey, FlowStats] = field(default_factory=dict)
    findings: list[HeuristicFinding] = field(default_factory=list)

    # Internal observations allow heuristic evaluation after one packet pass.
    source_destinations: dict[str, set[str]] = field(default_factory=dict, repr=False)
    syn_attempts: Counter[str] = field(default_factory=Counter, repr=False)
    syn_destination_ports: dict[str, set[int]] = field(
        default_factory=dict, repr=False
    )
    syn_destination_hosts: dict[str, set[str]] = field(
        default_factory=dict, repr=False
    )
    dns_query_timestamps: dict[str, list[float]] = field(
        default_factory=dict, repr=False
    )
