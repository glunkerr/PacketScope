"""Conservative, transparent anomaly heuristics for analyzed traffic."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from packetscope.models import AnalysisResult, HeuristicFinding


@dataclass(frozen=True)
class HeuristicThresholds:
    """Thresholds used by PacketScope's initial heuristic rules."""

    destination_port_diversity: int = 100
    tcp_syn_attempts: int = 50
    tcp_syn_port_diversity: int = 50
    destination_host_fan_out: int = 100
    dns_queries: int = 50
    dns_window_seconds: float = 10.0
    short_flow_seconds: float = 1.0
    short_flow_bytes: int = 1_000_000
    short_flow_packets: int = 1_000


DEFAULT_THRESHOLDS = HeuristicThresholds()


def evaluate_heuristics(
    result: AnalysisResult,
    thresholds: HeuristicThresholds = DEFAULT_THRESHOLDS,
) -> list[HeuristicFinding]:
    """Return heuristic matches without assigning malicious intent."""
    findings: list[HeuristicFinding] = []
    findings.extend(_port_diversity_findings(result, thresholds))
    findings.extend(_tcp_syn_findings(result, thresholds))
    findings.extend(_host_fan_out_findings(result, thresholds))
    findings.extend(_dns_burst_findings(result, thresholds))
    findings.extend(_short_flow_findings(result, thresholds))
    return sorted(findings, key=lambda item: (item.type, item.source_host or ""))


def _port_diversity_findings(
    result: AnalysisResult, thresholds: HeuristicThresholds
) -> list[HeuristicFinding]:
    ports_by_source: dict[str, set[int]] = defaultdict(set)
    for flow in result.flows.values():
        ports_by_source[flow.source_ip].add(flow.destination_port)

    findings = []
    for source, ports in ports_by_source.items():
        if len(ports) < thresholds.destination_port_diversity:
            continue
        findings.append(
            HeuristicFinding(
                type="destination_port_diversity",
                severity="medium",
                source_host=source,
                evidence={
                    "unique_destination_ports": len(ports),
                    "threshold": thresholds.destination_port_diversity,
                },
                explanation=(
                    "This source contacted an unusually broad set of TCP/UDP "
                    "destination ports; this is behavior worth reviewing in context."
                ),
            )
        )
    return findings


def _tcp_syn_findings(
    result: AnalysisResult, thresholds: HeuristicThresholds
) -> list[HeuristicFinding]:
    findings = []
    for source, attempts in result.syn_attempts.items():
        ports = result.syn_destination_ports.get(source, set())
        if (
            attempts < thresholds.tcp_syn_attempts
            or len(ports) < thresholds.tcp_syn_port_diversity
        ):
            continue
        findings.append(
            HeuristicFinding(
                type="tcp_syn_port_diversity",
                severity="medium",
                source_host=source,
                evidence={
                    "syn_attempts": attempts,
                    "unique_destination_ports": len(ports),
                    "destination_hosts": len(
                        result.syn_destination_hosts.get(source, set())
                    ),
                    "attempt_threshold": thresholds.tcp_syn_attempts,
                    "port_threshold": thresholds.tcp_syn_port_diversity,
                },
                explanation=(
                    "This source sent repeated initial TCP SYN packets across many "
                    "destination ports, producing a heuristic match worth reviewing."
                ),
            )
        )
    return findings


def _host_fan_out_findings(
    result: AnalysisResult, thresholds: HeuristicThresholds
) -> list[HeuristicFinding]:
    findings = []
    for source, destinations in result.source_destinations.items():
        if len(destinations) < thresholds.destination_host_fan_out:
            continue
        findings.append(
            HeuristicFinding(
                type="destination_host_fan_out",
                severity="medium",
                source_host=source,
                evidence={
                    "unique_destination_hosts": len(destinations),
                    "threshold": thresholds.destination_host_fan_out,
                },
                explanation=(
                    "This source reached an unusually broad set of destination hosts; "
                    "the communication pattern is worth reviewing in context."
                ),
            )
        )
    return findings


def _dns_burst_findings(
    result: AnalysisResult, thresholds: HeuristicThresholds
) -> list[HeuristicFinding]:
    findings = []
    for source, timestamps in result.dns_query_timestamps.items():
        count, start, end = _largest_window(timestamps, thresholds.dns_window_seconds)
        if count < thresholds.dns_queries:
            continue
        findings.append(
            HeuristicFinding(
                type="dns_query_burst",
                severity="low",
                source_host=source,
                evidence={
                    "queries_in_window": count,
                    "window_seconds": thresholds.dns_window_seconds,
                    "first_query": start,
                    "last_query": end,
                    "threshold": thresholds.dns_queries,
                },
                explanation=(
                    "A concentrated burst of DNS queries produced a heuristic match; "
                    "bursty application or resolver activity may be a valid cause."
                ),
            )
        )
    return findings


def _short_flow_findings(
    result: AnalysisResult, thresholds: HeuristicThresholds
) -> list[HeuristicFinding]:
    findings = []
    for flow in result.flows.values():
        high_volume = (
            flow.byte_count >= thresholds.short_flow_bytes
            or flow.packet_count >= thresholds.short_flow_packets
        )
        if not high_volume or flow.duration > thresholds.short_flow_seconds:
            continue
        findings.append(
            HeuristicFinding(
                type="short_high_volume_flow",
                severity="medium",
                source_host=flow.source_ip,
                evidence={
                    "destination_host": flow.destination_ip,
                    "source_port": flow.source_port,
                    "destination_port": flow.destination_port,
                    "protocol": flow.protocol,
                    "packets": flow.packet_count,
                    "bytes": flow.byte_count,
                    "duration_seconds": round(flow.duration, 6),
                    "maximum_duration_seconds": thresholds.short_flow_seconds,
                },
                explanation=(
                    "This directional flow transferred unusually high volume over a "
                    "very short interval, a potential anomaly worth reviewing."
                ),
            )
        )
    return findings


def _largest_window(
    timestamps: list[float], window_seconds: float
) -> tuple[int, float | None, float | None]:
    """Return the largest number of timestamps within a sliding time window."""
    if not timestamps:
        return 0, None, None

    ordered = sorted(timestamps)
    left = 0
    best_left = 0
    best_right = 0
    for right, timestamp in enumerate(ordered):
        while timestamp - ordered[left] > window_seconds:
            left += 1
        if right - left > best_right - best_left:
            best_left, best_right = left, right
    return best_right - best_left + 1, ordered[best_left], ordered[best_right]
