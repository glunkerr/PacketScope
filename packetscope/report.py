"""Rich terminal reporting for PacketScope analysis results."""

from ipaddress import ip_address
from pathlib import Path

from rich.console import Console
from rich.table import Table

from packetscope.analyzer import AnalysisResult, HostTraffic, PROTOCOL_NAMES


def render_report(
    result: AnalysisResult,
    capture_path: str | Path,
    console: Console | None = None,
) -> None:
    """Render an analysis result as readable terminal tables."""
    output = console or Console()
    output.rule(f"[bold cyan]PacketScope[/bold cyan] - {Path(capture_path).name}")

    overview = Table(title="Capture overview", show_header=False)
    overview.add_column("Metric", style="bold")
    overview.add_column("Value", justify="right")
    overview.add_row("Captured packets", f"{result.total_packets:,}")
    overview.add_row("IPv4 packets analyzed", f"{result.ipv4_packets:,}")
    overview.add_row("Unique IPv4 hosts", f"{len(result.unique_hosts):,}")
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

    ports = Table(title="Destination ports")
    ports.add_column("Transport")
    ports.add_column("Port", justify="right")
    ports.add_column("Packets", justify="right")
    if result.destination_ports:
        ranked_ports = sorted(
            result.destination_ports.items(),
            key=lambda item: (-item[1], item[0][0], item[0][1]),
        )
        for (transport, port), count in ranked_ports:
            ports.add_row(transport, str(port), f"{count:,}")
    else:
        ports.add_row("N/A", "N/A", "0")
    output.print(ports)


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
        traffic.items(),
        key=lambda item: (-item[1].bytes, ip_address(item[0])),
    )
    for host, totals in ranked_hosts:
        table.add_row(host, f"{totals.packets:,}", f"{totals.bytes:,}")
    return table
