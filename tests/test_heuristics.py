"""Tests for conservative anomaly heuristics."""

from scapy.layers.inet import IP, TCP

from packetscope.analyzer import analyze_packets
from packetscope.heuristics import DEFAULT_THRESHOLDS, evaluate_heuristics
from packetscope.models import AnalysisResult, FlowKey, FlowStats


def test_syn_attempts_across_many_ports_match_two_related_heuristics() -> None:
    source = "192.0.2.25"
    packets = []
    for port in range(1, DEFAULT_THRESHOLDS.destination_port_diversity + 1):
        packet = IP(src=source, dst="198.51.100.10") / TCP(
            sport=50000, dport=port, flags="S"
        )
        packet.time = 100.0 + port / 100
        packets.append(packet)

    result = analyze_packets(packets)
    findings = {finding.type: finding for finding in result.findings}

    assert "destination_port_diversity" in findings
    assert "tcp_syn_port_diversity" in findings
    assert findings["tcp_syn_port_diversity"].source_host == source
    assert findings["tcp_syn_port_diversity"].severity == "medium"
    assert (
        findings["tcp_syn_port_diversity"].evidence[
            "unique_destination_ports"
        ]
        == DEFAULT_THRESHOLDS.destination_port_diversity
    )
    assert "malicious" not in findings["tcp_syn_port_diversity"].explanation.lower()


def test_fan_out_dns_burst_and_short_flow_rules_use_default_thresholds() -> None:
    result = AnalysisResult()
    source = "192.0.2.50"
    result.source_destinations[source] = {
        f"198.51.{index // 254}.{index % 254 + 1}"
        for index in range(DEFAULT_THRESHOLDS.destination_host_fan_out)
    }
    result.dns_query_timestamps[source] = [
        index * 0.1 for index in range(DEFAULT_THRESHOLDS.dns_queries)
    ]
    key = FlowKey(source, "203.0.113.5", 40000, 443, "TCP")
    result.flows[key] = FlowStats(
        source_ip=key.source_ip,
        destination_ip=key.destination_ip,
        source_port=key.source_port,
        destination_port=key.destination_port,
        protocol=key.protocol,
        packet_count=DEFAULT_THRESHOLDS.short_flow_packets,
        byte_count=50_000,
        first_seen=10.0,
        last_seen=10.5,
    )

    finding_types = {finding.type for finding in evaluate_heuristics(result)}

    assert "destination_host_fan_out" in finding_types
    assert "dns_query_burst" in finding_types
    assert "short_high_volume_flow" in finding_types
