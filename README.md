# PacketScope

PacketScope is a small Python command-line tool for inspecting packet-capture
files and summarizing their IPv4 traffic. It is intended as a readable
foundation for learning and extending network traffic analysis; it is not an
intrusion detection system (IDS).

## Current functionality

- Loads PCAP and PCAPNG files with Scapy.
- Counts all captured packets and analyzes IPv4 packets.
- Reports TCP, UDP, ICMP, and Other IPv4 protocol counts.
- Identifies unique IPv4 source and destination hosts.
- Aggregates packet counts and IPv4 byte volume by source and destination.
- Counts TCP and UDP destination ports separately.
- Produces formatted terminal tables with Rich.
- Reports missing, inaccessible, and invalid capture files without a traceback.

PacketScope does not inspect IPv6 traffic in this version. Non-IPv4 packets are
included in the total capture count but not in the traffic analysis.

## Requirements

- Python 3.10 or newer

Create a virtual environment and install the dependencies:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS or Linux, activate the environment with:

```bash
source .venv/bin/activate
```

## Usage

Analyze a capture by passing its path:

```powershell
python main.py path\to\capture.pcap
```

PCAPNG files are accepted in the same way:

```powershell
python main.py path\to\capture.pcapng
```

The report contains only statistics calculated from the supplied capture. No
capture files are included in this repository.

## Tests

```powershell
python -m pytest
```

The test suite creates temporary synthetic captures; it does not require or add
real capture data.

## Project structure

```text
PacketScope/
├── packetscope/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── parser.py
│   └── report.py
├── tests/
│   ├── test_analyzer.py
│   ├── test_cli.py
│   └── test_parser.py
├── .gitignore
├── main.py
├── README.md
└── requirements.txt
```

## Planned work

Possible future additions include IPv6 analysis, streaming large captures,
per-conversation statistics, configurable output formats, and additional tests.
These features are not implemented yet.
