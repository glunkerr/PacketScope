"""PacketScope capture-analysis package."""

from packetscope.analyzer import AnalysisResult, HostTraffic, analyze_packets
from packetscope.parser import CaptureLoadError, load_capture

__all__ = [
    "AnalysisResult",
    "CaptureLoadError",
    "HostTraffic",
    "analyze_packets",
    "load_capture",
]

__version__ = "0.1.0"
