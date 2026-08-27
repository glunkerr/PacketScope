"""Capture-file loading utilities."""

from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.plist import PacketList
from scapy.utils import rdpcap


class CaptureLoadError(Exception):
    """Raised when a packet capture cannot be loaded."""


def load_capture(capture_path: str | Path) -> PacketList:
    """Load packets from a PCAP or PCAPNG file.

    Args:
        capture_path: Path to a capture file supported by Scapy.

    Returns:
        The packets read by Scapy.

    Raises:
        CaptureLoadError: If the path is missing, inaccessible, or not a valid
            capture file.
    """
    path = Path(capture_path).expanduser()

    if not path.exists():
        raise CaptureLoadError(f"Capture file not found: {path}")
    if not path.is_file():
        raise CaptureLoadError(f"Capture path is not a file: {path}")

    try:
        return rdpcap(str(path))
    except PermissionError as exc:
        raise CaptureLoadError(f"Permission denied while reading: {path}") from exc
    except (Scapy_Exception, OSError, EOFError) as exc:
        raise CaptureLoadError(f"Could not read capture file: {path}") from exc
