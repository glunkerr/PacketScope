"""IPv4 traffic and directional flow analysis for packet captures."""

from __future__ import annotations

from typing import Iterable

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet

from packetscope.heuristics import evaluate_heuristics
from packetscope.models import (
    AnalysisResult,
    FlowKey,
    FlowStats,
    HostTraffic,
    PROTOCOL_NAMES,
)

__all__ = [
    "AnalysisResult",
    "FlowKey",
    "FlowStats",
    "HostTraffic",
    "PROTOCOL_NAMES",
    "analyze_packets",
]


def analyze_packets(packets: Iterable[Packet]) -> AnalysisResult:
    """Analyze IPv4 packets and return aggregate traffic statistics.

    Non-IPv4 packets contribute only to ``total_packets``. Traffic byte totals
    measure IPv4 datagram sizes, not Ethernet frame sizes. TCP and UDP flows are
    directional and keyed by their full 5-tuple.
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
        timestamp = _packet_timestamp(packet)

        result.ipv4_packets += 1
        result.protocol_counts[protocol] += 1
        result.unique_hosts.update((source, destination))
        result.source_destinations.setdefault(source, set()).add(destination)
        result.source_traffic.setdefault(source, HostTraffic()).add_packet(packet_size)
        result.destination_traffic.setdefault(destination, HostTraffic()).add_packet(
            packet_size
        )

        transport = ip_layer.payload
        if protocol == "TCP" and isinstance(transport, TCP):
            _record_transport_packet(
                result, source, destination, "TCP", transport, packet_size, timestamp
            )
            _record_tcp_syn_attempt(result, source, destination, transport)
        elif protocol == "UDP" and isinstance(transport, UDP):
            _record_transport_packet(
                result, source, destination, "UDP", transport, packet_size, timestamp
            )

        if (
            protocol in {"TCP", "UDP"}
            and isinstance(transport, (TCP, UDP))
            and int(transport.dport) == 53
            and DNS in transport
            and int(transport[DNS].qr) == 0
        ):
            result.dns_query_timestamps.setdefault(source, []).append(timestamp)

    result.findings = evaluate_heuristics(result)
    return result


def _record_transport_packet(
    result: AnalysisResult,
    source: str,
    destination: str,
    protocol: str,
    transport: TCP | UDP,
    packet_size: int,
    timestamp: float,
) -> None:
    """Update destination-port and directional flow statistics."""
    source_port = int(transport.sport)
    destination_port = int(transport.dport)
    result.destination_ports[(protocol, destination_port)] += 1

    key = FlowKey(
        source_ip=source,
        destination_ip=destination,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
    )
    flow = result.flows.setdefault(
        key,
        FlowStats(
            source_ip=source,
            destination_ip=destination,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
        ),
    )
    flow.add_packet(packet_size, timestamp)


def _record_tcp_syn_attempt(
    result: AnalysisResult, source: str, destination: str, tcp_layer: TCP
) -> None:
    """Record an initial SYN packet (SYN set and ACK not set)."""
    flags = int(tcp_layer.flags)
    if not flags & 0x02 or flags & 0x10:
        return
    result.syn_attempts[source] += 1
    result.syn_destination_ports.setdefault(source, set()).add(int(tcp_layer.dport))
    result.syn_destination_hosts.setdefault(source, set()).add(destination)


def _ipv4_size(ip_layer: IP) -> int:
    """Return the declared IPv4 size, falling back to serialized length."""
    if ip_layer.len is not None:
        return max(0, int(ip_layer.len))
    return len(bytes(ip_layer))


def _packet_timestamp(packet: Packet) -> float:
    """Return a packet timestamp as seconds since the Unix epoch."""
    try:
        return float(packet.time)
    except (AttributeError, TypeError, ValueError):
        return 0.0


def _protocol_name(protocol_number: int) -> str:
    """Map an IPv4 protocol number to a report category."""
    if protocol_number == 6:
        return "TCP"
    if protocol_number == 17:
        return "UDP"
    if protocol_number == 1:
        return "ICMP"
    return "Other"
