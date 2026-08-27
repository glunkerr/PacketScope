"""Command-line entry point for PacketScope."""

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console

# Offline capture reading does not require a libpcap provider. Suppress Scapy's
# unrelated startup warning on systems where one is not installed.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from packetscope.analyzer import analyze_packets
from packetscope.exporters import ExportError, write_html_report, write_json_report
from packetscope.parser import CaptureLoadError, load_capture
from packetscope.report import render_report


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the PacketScope command-line parser."""
    parser = argparse.ArgumentParser(
        prog="packetscope",
        description="Summarize IPv4 traffic in a PCAP or PCAPNG capture.",
    )
    parser.add_argument("capture", type=Path, help="path to a PCAP or PCAPNG file")
    parser.add_argument(
        "--json",
        dest="json_path",
        type=Path,
        metavar="PATH",
        help="write the complete analysis report as JSON",
    )
    parser.add_argument(
        "--html",
        dest="html_path",
        type=Path,
        metavar="PATH",
        help="write a standalone HTML report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the PacketScope command-line application."""
    args = build_argument_parser().parse_args(argv)
    console = Console()

    try:
        packets = load_capture(args.capture)
    except CaptureLoadError as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 1

    result = analyze_packets(packets)
    render_report(result, args.capture, console)

    try:
        if args.json_path is not None:
            destination = write_json_report(result, args.capture, args.json_path)
            console.print("[green]JSON report written:[/green]", destination)
        if args.html_path is not None:
            destination = write_html_report(result, args.capture, args.html_path)
            console.print("[green]HTML report written:[/green]", destination)
    except ExportError as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
