"""Tests for PacketScope command-line behavior."""

from pathlib import Path

from main import main


def test_main_reports_a_missing_capture(capsys, tmp_path: Path) -> None:
    exit_code = main([str(tmp_path / "missing.pcap")])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Capture file not found" in captured.err
