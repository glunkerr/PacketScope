"""Tests for PacketScope command-line behavior."""

from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

from main import main


def test_main_reports_a_missing_capture(capsys, tmp_path: Path) -> None:
    exit_code = main([str(tmp_path / "missing.pcap")])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Capture file not found" in captured.err


def test_main_writes_requested_json_and_html_reports(tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcap"
    json_report = tmp_path / "analysis.json"
    html_report = tmp_path / "analysis.html"
    wrpcap(str(capture), [IP(src="192.0.2.1", dst="198.51.100.1") / UDP(dport=53)])

    exit_code = main(
        [
            str(capture),
            "--json",
            str(json_report),
            "--html",
            str(html_report),
        ]
    )

    assert exit_code == 0
    assert json_report.is_file()
    assert html_report.is_file()
