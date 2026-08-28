"""Generate a deterministic, entirely synthetic PacketScope demo capture.

This script writes packets to a PCAP file only. It does not sniff traffic,
transmit packets, or contact any network. All IPv4 addresses use RFC 5737
documentation ranges, MAC addresses are locally administered, and DNS names use
the reserved ``.test`` namespace.
"""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

# Offline PCAP generation does not require a libpcap provider.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

BASE_TIMESTAMP = 1_768_454_400.0  # 2026-01-15 00:00:00 UTC
DEFAULT_OUTPUT = Path(__file__).with_name("demo-traffic.pcap")

CLIENT_MAC = "02:00:00:00:00:10"
SERVICE_MAC = "02:00:00:00:00:20"
INFRA_MAC = "02:00:00:00:00:30"


def build_demo_packets() -> list[Packet]:
    """Build deterministic synthetic packets covering PacketScope features."""
    packets: list[Packet] = []

    def add(packet: Packet, offset: float) -> None:
        packet.time = BASE_TIMESTAMP + offset
        packets.append(packet)

    # A small HTTPS exchange between a documentation client and service.
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.10", "198.51.100.20")
        / TCP(sport=49152, dport=443, flags="S", seq=1000),
        0.00,
    )
    add(
        _frame(SERVICE_MAC, CLIENT_MAC, "198.51.100.20", "192.0.2.10")
        / TCP(sport=443, dport=49152, flags="SA", seq=2000, ack=1001),
        0.05,
    )
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.10", "198.51.100.20")
        / TCP(sport=49152, dport=443, flags="A", seq=1001, ack=2001),
        0.10,
    )
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.10", "198.51.100.20")
        / TCP(sport=49152, dport=443, flags="PA", seq=1001, ack=2001)
        / Raw(b"synthetic-tls-client-data"),
        0.20,
    )
    add(
        _frame(SERVICE_MAC, CLIENT_MAC, "198.51.100.20", "192.0.2.10")
        / TCP(sport=443, dport=49152, flags="PA", seq=2001, ack=1026)
        / Raw(b"synthetic-tls-server-data"),
        0.25,
    )
    add(
        _frame(SERVICE_MAC, CLIENT_MAC, "198.51.100.20", "192.0.2.10")
        / TCP(sport=443, dport=49152, flags="FA", seq=2026, ack=1026),
        0.30,
    )

    # A separate SSH flow from an administrative documentation host.
    add(
        _frame(CLIENT_MAC, INFRA_MAC, "192.0.2.25", "203.0.113.22")
        / TCP(sport=49222, dport=22, flags="S", seq=3000),
        1.00,
    )
    add(
        _frame(INFRA_MAC, CLIENT_MAC, "203.0.113.22", "192.0.2.25")
        / TCP(sport=22, dport=49222, flags="SA", seq=4000, ack=3001),
        1.05,
    )
    add(
        _frame(CLIENT_MAC, INFRA_MAC, "192.0.2.25", "203.0.113.22")
        / TCP(sport=49222, dport=22, flags="A", seq=3001, ack=4001),
        1.10,
    )
    add(
        _frame(INFRA_MAC, CLIENT_MAC, "203.0.113.22", "192.0.2.25")
        / TCP(sport=22, dport=49222, flags="PA", seq=4001, ack=3001)
        / Raw(b"SSH-2.0-SyntheticDemo"),
        1.20,
    )

    # A compact HTTP request/response creates another destination-port example.
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.10", "198.51.100.80")
        / TCP(sport=49300, dport=80, flags="S", seq=5000),
        2.00,
    )
    add(
        _frame(SERVICE_MAC, CLIENT_MAC, "198.51.100.80", "192.0.2.10")
        / TCP(sport=80, dport=49300, flags="SA", seq=6000, ack=5001),
        2.05,
    )
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.10", "198.51.100.80")
        / TCP(sport=49300, dport=80, flags="PA", seq=5001, ack=6001)
        / Raw(b"GET /synthetic-demo HTTP/1.1\r\nHost: demo.test\r\n\r\n"),
        2.10,
    )
    add(
        _frame(SERVICE_MAC, CLIENT_MAC, "198.51.100.80", "192.0.2.10")
        / TCP(sport=80, dport=49300, flags="PA", seq=6001, ack=5051)
        / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndemo"),
        2.20,
    )

    # Fifty parsed queries inside five seconds intentionally exercise the
    # conservative DNS-burst heuristic without implying malicious activity.
    for index in range(50):
        add(
            _frame(CLIENT_MAC, INFRA_MAC, "192.0.2.53", "198.51.100.53")
            / UDP(sport=53000, dport=53)
            / DNS(
                id=10_000 + index,
                rd=1,
                qd=DNSQR(qname=f"demo-{index:02d}.example.test"),
            ),
            5.00 + index * 0.10,
        )

    # Additional UDP flows resemble NTP and application telemetry.
    add(
        _frame(CLIENT_MAC, INFRA_MAC, "192.0.2.10", "203.0.113.123")
        / UDP(sport=50001, dport=123)
        / Raw(bytes(48)),
        12.00,
    )
    add(
        _frame(INFRA_MAC, CLIENT_MAC, "203.0.113.123", "192.0.2.10")
        / UDP(sport=123, dport=50001)
        / Raw(bytes(48)),
        12.05,
    )
    for index, payload in enumerate((b"metric=17", b"metric=18", b"metric=19")):
        add(
            _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.30", "198.51.100.40")
            / UDP(sport=51000, dport=5000)
            / Raw(payload),
            13.00 + index * 0.20,
        )

    # Two echo request/reply pairs exercise ICMP analysis.
    for sequence in range(2):
        add(
            _frame(CLIENT_MAC, INFRA_MAC, "192.0.2.10", "203.0.113.10")
            / ICMP(type="echo-request", id=7, seq=sequence)
            / Raw(b"synthetic-ping"),
            14.00 + sequence * 0.20,
        )
        add(
            _frame(INFRA_MAC, CLIENT_MAC, "203.0.113.10", "192.0.2.10")
            / ICMP(type="echo-reply", id=7, seq=sequence)
            / Raw(b"synthetic-ping"),
            14.05 + sequence * 0.20,
        )

    # An unclassified IPv4 protocol number exercises the "Other" category.
    add(
        _frame(CLIENT_MAC, SERVICE_MAC, "192.0.2.99", "198.51.100.99", proto=47)
        / Raw(b"synthetic-other-protocol-payload"),
        15.00,
    )

    return sorted(packets, key=lambda packet: float(packet.time))


def _frame(
    source_mac: str,
    destination_mac: str,
    source_ip: str,
    destination_ip: str,
    proto: int | None = None,
) -> Packet:
    """Create an Ethernet/IPv4 prefix for a synthetic packet."""
    ip_layer = IP(src=source_ip, dst=destination_ip)
    if proto is not None:
        ip_layer.proto = proto
    return Ether(src=source_mac, dst=destination_mac) / ip_layer


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the demo generator's command-line parser."""
    parser = argparse.ArgumentParser(
        description="Generate an offline, synthetic PacketScope demo PCAP."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output PCAP path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--force", action="store_true", help="replace an existing output file"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Write the synthetic demo capture and return a process exit code."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    output = args.output.expanduser()

    if output.suffix.lower() != ".pcap":
        parser.error("the demo output must use the .pcap extension")
    if not output.parent.is_dir():
        parser.error(f"output directory does not exist: {output.parent}")
    if output.exists() and not args.force:
        parser.error(f"output already exists: {output} (use --force to replace it)")

    packets = build_demo_packets()
    wrpcap(str(output), packets)
    print(f"Wrote {len(packets)} entirely synthetic packets to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
