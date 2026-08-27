"""IPv4 traffic analysis for loaded packet captures."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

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


def analyze_packets(packets: Iterable[Packet]) -> AnalysisResult:
    """Analyze IPv4 packets and return aggregate traffic statistics.

    Non-IPv4 packets contribute only to ``total_packets``. Traffic byte totals
    measure IPv4 datagram sizes, not Ethernet frame sizes.
    """
    result = AnalysisResult()

    for packet in packets:
        result.total_packets += 1
        if IP not in packet:
            continue

        ip_layer = packet[IP]
        source = str(ip_layer.src)
        destination = str(ip_layer.dst)
        packet_size = _ipv4_size(ip_layer)
        protocol = _protocol_name(int(ip_layer.proto))

        result.ipv4_packets += 1
        result.protocol_counts[protocol] += 1
        result.unique_hosts.update((source, destination))
        result.source_traffic.setdefault(source, HostTraffic()).add_packet(packet_size)
        result.destination_traffic.setdefault(destination, HostTraffic()).add_packet(
            packet_size
        )

        if protocol == "TCP" and isinstance(ip_layer.payload, TCP):
            result.destination_ports[(protocol, int(ip_layer.payload.dport))] += 1
        elif protocol == "UDP" and isinstance(ip_layer.payload, UDP):
            result.destination_ports[(protocol, int(ip_layer.payload.dport))] += 1

    return result


def _ipv4_size(ip_layer: IP) -> int:
    """Return the declared IPv4 size, falling back to serialized length."""
    if ip_layer.len is not None:
        return max(0, int(ip_layer.len))
    return len(bytes(ip_layer))


def _protocol_name(protocol_number: int) -> str:
    """Map an IPv4 protocol number to a report category."""
    if protocol_number == 6:
        return "TCP"
    if protocol_number == 17:
        return "UDP"
    if protocol_number == 1:
        return "ICMP"
    return "Other"
