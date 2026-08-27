"""Tests for capture-file loading."""

from pathlib import Path

import pytest
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapNgWriter, wrpcap

from packetscope.parser import CaptureLoadError, load_capture


def test_load_capture_reads_pcap(tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcap"
    wrpcap(str(capture), [IP(src="192.0.2.1", dst="198.51.100.1") / UDP()])

    packets = load_capture(capture)

    assert len(packets) == 1
    assert packets[0][IP].src == "192.0.2.1"


def test_load_capture_reads_pcapng(tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcapng"
    writer = PcapNgWriter(str(capture))
    writer.write(IP(src="192.0.2.2", dst="198.51.100.2") / UDP())
    writer.close()

    packets = load_capture(capture)

    assert len(packets) == 1
    assert packets[0][IP].src == "192.0.2.2"


def test_load_capture_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureLoadError, match="not found"):
        load_capture(tmp_path / "missing.pcap")


def test_load_capture_rejects_invalid_file(tmp_path: Path) -> None:
    capture = tmp_path / "invalid.pcap"
    capture.write_text("this is not a packet capture", encoding="utf-8")

    with pytest.raises(CaptureLoadError, match="Could not read"):
        load_capture(capture)
