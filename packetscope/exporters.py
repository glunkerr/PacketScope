"""JSON and standalone HTML report exporters."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from html import escape
from ipaddress import ip_address
from pathlib import Path
from typing import Iterable

from packetscope.models import AnalysisResult, FlowStats, HostTraffic, PROTOCOL_NAMES


class ExportError(Exception):
    """Raised when a report cannot be written safely."""


def write_json_report(
    result: AnalysisResult,
    capture_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Write a complete analysis report as UTF-8 JSON."""
    destination = _validated_destination(capture_path, output_path)
    try:
        destination.write_text(
            json.dumps(build_report_data(result, capture_path), indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ExportError(f"Could not write JSON report: {destination}") from exc
    return destination


def write_html_report(
    result: AnalysisResult,
    capture_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Write a self-contained HTML analysis report."""
    destination = _validated_destination(capture_path, output_path)
    try:
        destination.write_text(
            _build_html(result, capture_path), encoding="utf-8"
        )
    except OSError as exc:
        raise ExportError(f"Could not write HTML report: {destination}") from exc
    return destination


def build_report_data(
    result: AnalysisResult, capture_path: str | Path
) -> dict[str, object]:
    """Convert an analysis result to a JSON-serializable report structure."""
    return {
        "capture": {
            "file": Path(capture_path).name,
            "total_packets": result.total_packets,
            "ipv4_packets": result.ipv4_packets,
            "unique_ipv4_hosts": len(result.unique_hosts),
            "directional_flows": len(result.flows),
            "heuristic_findings": len(result.findings),
        },
        "protocol_distribution": {
            protocol: result.protocol_counts[protocol]
            for protocol in PROTOCOL_NAMES
        },
        "unique_hosts": sorted(result.unique_hosts, key=ip_address),
        "source_traffic": _traffic_records(result.source_traffic),
        "destination_traffic": _traffic_records(result.destination_traffic),
        "destination_ports": [
            {"protocol": protocol, "port": port, "packets": packets}
            for (protocol, port), packets in _ranked_ports(result)
        ],
        "flows": [_flow_record(flow) for flow in _ranked_flows(result)],
        "heuristic_findings": [
            {
                "type": finding.type,
                "severity": finding.severity,
                "source_host": finding.source_host,
                "evidence": finding.evidence,
                "explanation": finding.explanation,
            }
            for finding in result.findings
        ],
    }


def _validated_destination(
    capture_path: str | Path, output_path: str | Path
) -> Path:
    """Return an output path after preventing capture-file overwrite."""
    capture = Path(capture_path).expanduser().resolve()
    destination = Path(output_path).expanduser()
    if destination.resolve() == capture:
        raise ExportError("Report output path cannot overwrite the capture file")
    if not destination.parent.exists():
        raise ExportError(f"Report directory not found: {destination.parent}")
    if destination.exists() and not destination.is_file():
        raise ExportError(f"Report output path is not a file: {destination}")
    return destination


def _traffic_records(traffic: dict[str, HostTraffic]) -> list[dict[str, object]]:
    return [
        {"host": host, "packets": totals.packets, "ipv4_bytes": totals.bytes}
        for host, totals in _ranked_traffic(traffic)
    ]


def _flow_record(flow: FlowStats) -> dict[str, object]:
    return {
        "source_ip": flow.source_ip,
        "destination_ip": flow.destination_ip,
        "source_port": flow.source_port,
        "destination_port": flow.destination_port,
        "protocol": flow.protocol,
        "packet_count": flow.packet_count,
        "byte_count": flow.byte_count,
        "first_seen": flow.first_seen,
        "last_seen": flow.last_seen,
        "duration": round(flow.duration, 6),
    }


def _ranked_traffic(
    traffic: dict[str, HostTraffic],
) -> list[tuple[str, HostTraffic]]:
    return sorted(
        traffic.items(), key=lambda item: (-item[1].bytes, ip_address(item[0]))
    )


def _ranked_ports(
    result: AnalysisResult,
) -> list[tuple[tuple[str, int], int]]:
    return sorted(
        result.destination_ports.items(),
        key=lambda item: (-item[1], item[0][0], item[0][1]),
    )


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


def _build_html(result: AnalysisResult, capture_path: str | Path) -> str:
    capture_name = escape(Path(capture_path).name)
    protocol_rows = []
    for protocol in PROTOCOL_NAMES:
        count = result.protocol_counts[protocol]
        share = count / result.ipv4_packets * 100 if result.ipv4_packets else 0.0
        protocol_rows.append(
            (
                protocol,
                f"{count:,}",
                f'<div class="bar-track"><span style="width:{share:.2f}%"></span></div>',
                f"{share:.1f}%",
            )
        )

    source_rows = [
        (host, f"{totals.packets:,}", f"{totals.bytes:,}")
        for host, totals in _ranked_traffic(result.source_traffic)[:10]
    ]
    destination_rows = [
        (host, f"{totals.packets:,}", f"{totals.bytes:,}")
        for host, totals in _ranked_traffic(result.destination_traffic)[:10]
    ]
    port_rows = [
        (protocol, str(port), f"{packets:,}")
        for (protocol, port), packets in _ranked_ports(result)[:10]
    ]
    flow_rows = [
        (
            flow.protocol,
            f"{flow.source_ip}:{flow.source_port}",
            f"{flow.destination_ip}:{flow.destination_port}",
            f"{flow.packet_count:,}",
            f"{flow.byte_count:,}",
            _format_timestamp(flow.first_seen),
            _format_timestamp(flow.last_seen),
            f"{flow.duration:.6f}",
        )
        for flow in _ranked_flows(result)[:20]
    ]
    finding_rows = [
        (
            f'<span class="severity {escape(finding.severity)}">'
            f"{escape(finding.severity)}</span>",
            finding.type,
            finding.source_host or "N/A",
            _format_evidence(finding.evidence),
            finding.explanation,
        )
        for finding in result.findings
    ]

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PacketScope report - {capture_name}</title>
  <style>{_HTML_CSS}</style>
</head>
<body>
  <header>
    <div class="wrap">
      <p class="eyebrow">PACKETSCOPE / IPV4 TRAFFIC ANALYSIS</p>
      <h1>Capture report</h1>
      <p class="capture">{capture_name}</p>
      <p class="notice">Heuristic matches identify behavior worth reviewing; they do not classify traffic as malicious.</p>
    </div>
  </header>
  <main class="wrap">
    <section class="cards" aria-label="Capture summary">
      {_summary_card("Captured packets", result.total_packets)}
      {_summary_card("IPv4 analyzed", result.ipv4_packets)}
      {_summary_card("Unique hosts", len(result.unique_hosts))}
      {_summary_card("Directional flows", len(result.flows))}
      {_summary_card("Heuristic findings", len(result.findings))}
    </section>

    <section><h2>Protocol distribution</h2>
      {_html_table(("Protocol", "Packets", "Distribution", "Share"), protocol_rows, raw_columns={2})}
    </section>

    <div class="two-column">
      <section><h2>Top source hosts</h2>
        {_html_table(("Host", "Packets", "IPv4 bytes"), source_rows)}
      </section>
      <section><h2>Top destination hosts</h2>
        {_html_table(("Host", "Packets", "IPv4 bytes"), destination_rows)}
      </section>
    </div>

    <section><h2>Top destination ports</h2>
      {_html_table(("Transport", "Port", "Packets"), port_rows)}
    </section>

    <section><h2>Top directional flows</h2>
      {_html_table(("Protocol", "Source", "Destination", "Packets", "IPv4 bytes", "First seen (UTC)", "Last seen (UTC)", "Duration (s)"), flow_rows)}
    </section>

    <section><h2>Heuristic findings</h2>
      {_html_table(("Severity", "Type", "Source", "Evidence", "Explanation"), finding_rows, raw_columns={0})}
    </section>
  </main>
  <footer class="wrap">Generated by PacketScope. Analyze findings in the context of the network and capture scope.</footer>
</body>
</html>
"""


def _summary_card(label: str, value: int) -> str:
    return (
        '<article class="card"><span>'
        + escape(label)
        + "</span><strong>"
        + f"{value:,}"
        + "</strong></article>"
    )


def _html_table(
    headers: tuple[str, ...],
    rows: Iterable[tuple[object, ...]],
    raw_columns: set[int] | None = None,
) -> str:
    raw = raw_columns or set()
    body_rows = list(rows)
    if not body_rows:
        body = f'<tr><td colspan="{len(headers)}" class="empty">No data</td></tr>'
    else:
        rendered_rows = []
        for row in body_rows:
            cells = []
            for index, value in enumerate(row):
                rendered = str(value) if index in raw else escape(str(value))
                cells.append(f"<td>{rendered}</td>")
            rendered_rows.append("<tr>" + "".join(cells) + "</tr>")
        body = "".join(rendered_rows)
    head = "".join(f"<th>{escape(header)}</th>" for header in headers)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _format_timestamp(timestamp: float | None) -> str:
    if timestamp is None:
        return "N/A"
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _format_evidence(evidence: dict[str, object]) -> str:
    return ", ".join(
        f"{key}={json.dumps(value, ensure_ascii=False)}"
        for key, value in evidence.items()
    )


_HTML_CSS = """
:root { color-scheme: dark; --bg:#09111f; --panel:#111d2f; --line:#26364d; --text:#e8eef8; --muted:#91a1b7; --cyan:#48cae4; --blue:#3a86ff; --amber:#ffb703; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.55 Inter,Segoe UI,Arial,sans-serif; }
.wrap { width:min(1180px, calc(100% - 32px)); margin-inline:auto; }
header { padding:58px 0 40px; border-bottom:1px solid var(--line); background:radial-gradient(circle at 80% 0,#17345d 0,transparent 38%),linear-gradient(145deg,#0c1728,#09111f); }
.eyebrow { color:var(--cyan); letter-spacing:.16em; font-size:12px; font-weight:700; }
h1 { margin:.15em 0 0; font-size:clamp(34px,6vw,60px); line-height:1; letter-spacing:-.04em; }
.capture { color:#c7d5e8; font-family:Consolas,monospace; font-size:16px; }
.notice { max-width:760px; color:var(--muted); }
main { padding-block:32px 52px; }
section { margin:0 0 32px; }
h2 { margin:0 0 12px; font-size:18px; letter-spacing:.01em; }
.cards { display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:12px; }
.card { padding:18px; background:linear-gradient(160deg,#15243a,#0f1a2a); border:1px solid var(--line); border-radius:12px; box-shadow:0 10px 26px #0004; }
.card span { display:block; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; }
.card strong { display:block; margin-top:7px; font-size:26px; }
.two-column { display:grid; grid-template-columns:1fr 1fr; gap:20px; }
.table-wrap { overflow-x:auto; border:1px solid var(--line); border-radius:12px; background:var(--panel); }
table { width:100%; border-collapse:collapse; }
th,td { padding:11px 13px; text-align:left; border-bottom:1px solid var(--line); white-space:nowrap; }
th { color:#aebed1; background:#162338; font-size:11px; text-transform:uppercase; letter-spacing:.07em; }
tbody tr:last-child td { border-bottom:0; }
tbody tr:hover { background:#17263a; }
.bar-track { width:150px; height:7px; overflow:hidden; border-radius:8px; background:#26364d; }
.bar-track span { display:block; height:100%; border-radius:8px; background:linear-gradient(90deg,var(--blue),var(--cyan)); }
.severity { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; text-transform:uppercase; }
.severity.low { color:#bde0fe; background:#1d4e8944; }
.severity.medium { color:#ffe7a3; background:#9b690044; }
.empty { color:var(--muted); text-align:center; padding:24px; }
footer { padding:0 0 38px; color:var(--muted); font-size:12px; }
@media (max-width:850px) { .cards { grid-template-columns:repeat(2,1fr); } .two-column { grid-template-columns:1fr; } }
@media (max-width:480px) { .cards { grid-template-columns:1fr; } }
"""
