"""Tests for directional TCP/UDP flow reconstruction."""

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from packetscope.analyzer import FlowKey, analyze_packets


def _at_time(packet, timestamp: float):
    packet.time = timestamp
    return packet


def test_analyze_packets_aggregates_directional_five_tuple_flows() -> None:
    first = _at_time(
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=51000, dport=443, flags="A")
        / Raw(b"first"),
        10.0,
    )
    second = _at_time(
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=51000, dport=443, flags="A")
        / Raw(b"second"),
        13.25,
    )
    reverse = _at_time(
        IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=443, dport=51000, flags="A"),
        11.0,
    )
    udp = _at_time(
        IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=53000, dport=53),
        12.0,
    )

    result = analyze_packets([first, second, reverse, udp])

    assert len(result.flows) == 3
    key = FlowKey("10.0.0.1", "10.0.0.2", 51000, 443, "TCP")
    flow = result.flows[key]
    assert flow.packet_count == 2
    assert flow.byte_count == len(bytes(first)) + len(bytes(second))
    assert flow.first_seen == 10.0
    assert flow.last_seen == 13.25
    assert flow.duration == 3.25


def test_tcp_and_udp_with_the_same_endpoints_are_separate_flows() -> None:
    packets = [
        IP(src="192.0.2.1", dst="198.51.100.1") / TCP(sport=1234, dport=80),
        IP(src="192.0.2.1", dst="198.51.100.1") / UDP(sport=1234, dport=80),
    ]

    result = analyze_packets(packets)

    assert len(result.flows) == 2
    assert {flow.protocol for flow in result.flows.values()} == {"TCP", "UDP"}
