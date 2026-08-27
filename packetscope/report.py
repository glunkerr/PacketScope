"""Rich terminal reporting for PacketScope analysis results."""

from ipaddress import ip_address
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from packetscope.models import AnalysisResult, FlowStats, HostTraffic, PROTOCOL_NAMES


def render_report(
    result: AnalysisResult,
    capture_path: str | Path,
    console: Console | None = None,
) -> None:
    """Render an analysis result as readable terminal tables."""
    output = console or Console()
    output.rule(f"[bold cyan]PacketScope[/bold cyan] - {escape(Path(capture_path).name)}")

    overview = Table(title="Capture overview", show_header=False)
    overview.add_column("Metric", style="bold")
    overview.add_column("Value", justify="right")
    overview.add_row("Captured packets", f"{result.total_packets:,}")
    overview.add_row("IPv4 packets analyzed", f"{result.ipv4_packets:,}")
    overview.add_row("Unique IPv4 hosts", f"{len(result.unique_hosts):,}")
    overview.add_row("Directional TCP/UDP flows", f"{len(result.flows):,}")
    overview.add_row("Heuristic findings", f"{len(result.findings):,}")
    output.print(overview)

    protocols = Table(title="IPv4 protocols")
    protocols.add_column("Protocol")
    protocols.add_column("Packets", justify="right")
    protocols.add_column("Share", justify="right")
    for protocol in PROTOCOL_NAMES:
        count = result.protocol_counts[protocol]
        share = count / result.ipv4_packets * 100 if result.ipv4_packets else 0
        protocols.add_row(protocol, f"{count:,}", f"{share:.1f}%")
    output.print(protocols)

    hosts = Table(title="Unique IPv4 hosts")
    hosts.add_column("Address")
    if result.unique_hosts:
        for host in sorted(result.unique_hosts, key=ip_address):
            hosts.add_row(host)
    else:
        hosts.add_row("No IPv4 hosts found")
    output.print(hosts)

    output.print(_traffic_table("Source traffic", result.source_traffic))
    output.print(_traffic_table("Destination traffic", result.destination_traffic))
    output.print(_port_table(result))
    output.print(_flow_table(result))
    output.print(_finding_table(result))


def _traffic_table(title: str, traffic: dict[str, HostTraffic]) -> Table:
    """Build a host traffic table sorted by byte volume."""
    table = Table(title=title)
    table.add_column("Host")
    table.add_column("Packets", justify="right")
    table.add_column("IPv4 bytes", justify="right")

    if not traffic:
        table.add_row("No IPv4 traffic found", "0", "0")
        return table

    ranked_hosts = sorted(
        traffic.items(), key=lambda item: (-item[1].bytes, ip_address(item[0]))
    )
    for host, totals in ranked_hosts:
        table.add_row(host, f"{totals.packets:,}", f"{totals.bytes:,}")
    return table


def _port_table(result: AnalysisResult) -> Table:
    table = Table(title="Destination ports")
    table.add_column("Transport")
    table.add_column("Port", justify="right")
    table.add_column("Packets", justify="right")
    if not result.destination_ports:
        table.add_row("N/A", "N/A", "0")
        return table

    ranked_ports = sorted(
        result.destination_ports.items(),
        key=lambda item: (-item[1], item[0][0], item[0][1]),
    )
    for (transport, port), count in ranked_ports:
        table.add_row(transport, str(port), f"{count:,}")
    return table


def _flow_table(result: AnalysisResult) -> Table:
    table = Table(title="Top directional flows by IPv4 bytes")
    table.add_column("Proto")
    table.add_column("Source IP")
    table.add_column("SPort", justify="right")
    table.add_column("Destination IP")
    table.add_column("DPort", justify="right")
    table.add_column("Pkts", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("Duration", justify="right")
    if not result.flows:
        table.add_row("N/A", "N/A", "N/A", "N/A", "N/A", "0", "0", "0.000s")
        return table

    for flow in _ranked_flows(result)[:10]:
        table.add_row(
            flow.protocol,
            flow.source_ip,
            str(flow.source_port),
            flow.destination_ip,
            str(flow.destination_port),
            f"{flow.packet_count:,}",
            f"{flow.byte_count:,}",
            f"{flow.duration:.3f}s",
        )
    return table


def _finding_table(result: AnalysisResult) -> Table:
    table = Table(title="Potential anomalies - heuristic matches")
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("Source")
    table.add_column("Evidence", overflow="fold")
    table.add_column("Explanation", overflow="fold")
    if not result.findings:
        table.add_row("N/A", "No heuristic matches", "N/A", "N/A", "N/A")
        return table

    for finding in result.findings:
        evidence = ", ".join(
            f"{key}={value}" for key, value in finding.evidence.items()
        )
        table.add_row(
            finding.severity,
            finding.type,
            finding.source_host or "N/A",
            escape(evidence),
            escape(finding.explanation),
        )
    return table


def _ranked_flows(result: AnalysisResult) -> list[FlowStats]:
    return sorted(
        result.flows.values(),
        key=lambda flow: (
            -flow.byte_count,
            -flow.packet_count,
            flow.protocol,
            ip_address(flow.source_ip),
            ip_address(flow.destination_ip),
            flow.source_port,
            flow.destination_port,
        ),
    )
