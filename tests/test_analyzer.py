"""Tests for IPv4 packet analysis."""

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from packetscope.analyzer import analyze_packets


def test_analyze_packets_aggregates_ipv4_statistics() -> None:
    packets = [
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=443) / Raw(b"a"),
        IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=50001, dport=53) / Raw(b"bb"),
        IP(src="10.0.0.3", dst="10.0.0.1") / UDP(sport=53, dport=53),
        IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(),
        IP(src="10.0.0.4", dst="10.0.0.1", proto=47) / Raw(b"gre"),
        Ether() / ARP(psrc="10.0.0.5", pdst="10.0.0.1"),
    ]

    result = analyze_packets(packets)

    assert result.total_packets == 6
    assert result.ipv4_packets == 5
    assert result.protocol_counts == {
        "TCP": 1,
        "UDP": 2,
        "ICMP": 1,
        "Other": 1,
    }
    assert result.unique_hosts == {
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
        "10.0.0.4",
    }
    assert result.source_traffic["10.0.0.1"].packets == 2
    assert result.source_traffic["10.0.0.1"].bytes == sum(
        len(bytes(packet)) for packet in packets[:2]
    )
    assert result.destination_traffic["10.0.0.1"].packets == 3
    assert result.destination_ports == {("TCP", 443): 1, ("UDP", 53): 2}


def test_analyze_packets_handles_an_empty_capture() -> None:
    result = analyze_packets([])

    assert result.total_packets == 0
    assert result.ipv4_packets == 0
    assert not result.unique_hosts
    assert not result.destination_ports
