"""PacketScope capture-analysis package."""

from packetscope.analyzer import analyze_packets
from packetscope.models import AnalysisResult, FlowKey, FlowStats, HostTraffic
from packetscope.parser import CaptureLoadError, load_capture

__all__ = [
    "AnalysisResult",
    "CaptureLoadError",
    "FlowKey",
    "FlowStats",
    "HostTraffic",
    "analyze_packets",
    "load_capture",
]

__version__ = "0.2.0"
