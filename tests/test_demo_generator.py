"""Tests for the safe synthetic demo capture generator."""

from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest
from scapy.layers.inet import IP

from examples.generate_demo_capture import build_demo_packets, main
from packetscope.analyzer import analyze_packets
from packetscope.parser import load_capture


def test_demo_packets_are_documentation_traffic_and_exercise_features() -> None:
    packets = build_demo_packets()
    documentation_networks = (
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.0/24"),
        ip_network("203.0.113.0/24"),
    )

    for packet in packets:
        assert IP in packet
        assert any(ip_address(packet[IP].src) in network for network in documentation_networks)
        assert any(ip_address(packet[IP].dst) in network for network in documentation_networks)

    result = analyze_packets(packets)

    assert result.total_packets == 74
    assert result.protocol_counts == {"TCP": 14, "UDP": 55, "ICMP": 4, "Other": 1}
    assert len(result.unique_hosts) == 13
    assert len(result.flows) == 10
    assert {finding.type for finding in result.findings} == {"dns_query_burst"}


def test_demo_generator_writes_pcap_and_requires_force(tmp_path: Path) -> None:
    output = tmp_path / "demo.pcap"

    assert main(["--output", str(output)]) == 0
    assert len(load_capture(output)) == 74

    with pytest.raises(SystemExit):
        main(["--output", str(output)])

    assert main(["--output", str(output), "--force"]) == 0
