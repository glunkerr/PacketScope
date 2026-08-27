"""Tests for JSON and standalone HTML report exports."""

import json
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP

from packetscope.analyzer import analyze_packets
from packetscope.exporters import ExportError, write_html_report, write_json_report


def _sample_result():
    first = IP(src="192.0.2.1", dst="198.51.100.1") / TCP(
        sport=50000, dport=443, flags="A"
    )
    second = IP(src="192.0.2.1", dst="198.51.100.1") / TCP(
        sport=50000, dport=443, flags="A"
    )
    first.time = 1_700_000_000.0
    second.time = 1_700_000_002.5
    return analyze_packets([first, second])


def test_json_export_contains_summary_and_flow_fields(tmp_path: Path) -> None:
    output = tmp_path / "report.json"

    written = write_json_report(_sample_result(), "capture.pcap", output)
    data = json.loads(output.read_text(encoding="utf-8"))

    assert written == output
    assert data["capture"]["file"] == "capture.pcap"
    assert data["capture"]["directional_flows"] == 1
    assert data["protocol_distribution"]["TCP"] == 2
    assert data["flows"][0] == {
        "source_ip": "192.0.2.1",
        "destination_ip": "198.51.100.1",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_count": 2,
        "byte_count": 80,
        "first_seen": 1_700_000_000.0,
        "last_seen": 1_700_000_002.5,
        "duration": 2.5,
    }


def test_html_export_is_standalone_and_escapes_capture_name(tmp_path: Path) -> None:
    output = tmp_path / "report.html"

    written = write_html_report(_sample_result(), "capture&demo.pcap", output)
    html = output.read_text(encoding="utf-8")

    assert written == output
    assert html.startswith("<!doctype html>")
    assert "capture&amp;demo.pcap" in html
    assert "Protocol distribution" in html
    assert "Top directional flows" in html
    assert "Heuristic findings" in html
    assert "192.0.2.1:50000" in html
    assert "<style>" in html


def test_export_refuses_to_overwrite_the_capture(tmp_path: Path) -> None:
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"capture placeholder")

    with pytest.raises(ExportError, match="cannot overwrite"):
        write_json_report(_sample_result(), capture, capture)
