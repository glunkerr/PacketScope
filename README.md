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
- Reconstructs directional TCP and UDP flows by source IP, destination IP,
  source port, destination port, and protocol.
- Records each flow's packet count, IPv4 byte count, first and last timestamps,
  and duration.
- Evaluates conservative, transparent anomaly heuristics.
- Produces formatted terminal output and optional JSON or standalone HTML
  reports.
- Reports missing, inaccessible, and invalid captures or report destinations
  without a traceback.

PacketScope does not classify traffic as malicious. A heuristic match means
only that the observed behavior may be worth reviewing in the context of the
network and capture scope.

## Heuristics

The initial rules use fixed, intentionally conservative thresholds:

- At least 100 distinct TCP/UDP destination ports from one source.
- At least 50 initial TCP SYN packets spanning at least 50 destination ports.
- At least 100 destination hosts reached by one IPv4 source.
- At least 50 parsed DNS queries from one source within 10 seconds.
- A directional flow lasting at most one second with at least 1,000,000 IPv4
  bytes or 1,000 packets.

These rules are context-free indicators, not detections or verdicts. Normal
administration, discovery, resolver, backup, and application behavior may
produce matches.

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

Print a terminal report:

```powershell
python main.py path\to\capture.pcap
```

Write JSON or HTML in addition to the terminal report:

```powershell
python main.py path\to\capture.pcap --json report.json
python main.py path\to\capture.pcap --html report.html
python main.py path\to\capture.pcapng --json reports\analysis.json --html reports\analysis.html
```

The destination directory must already exist. PacketScope refuses to overwrite
the input capture with a report. The HTML file has embedded styling and does not
need external assets.

JSON timestamps are Unix epoch seconds. HTML timestamps are formatted in UTC.
Flow byte counts and host traffic volumes use IPv4 datagram sizes rather than
Ethernet frame sizes.

## Tests

```powershell
python -m pytest
```

The test suite creates temporary synthetic captures and reports; it does not
require or add real capture data.

## Project structure

```text
PacketScope/
├── packetscope/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── exporters.py
│   ├── heuristics.py
│   ├── models.py
│   ├── parser.py
│   └── report.py
├── tests/
│   ├── test_analyzer.py
│   ├── test_cli.py
│   ├── test_exporters.py
│   ├── test_flows.py
│   ├── test_heuristics.py
│   └── test_parser.py
├── .gitignore
├── LICENSE
├── main.py
├── README.md
└── requirements.txt
```

## Known limitations

- Only IPv4 is analyzed. Non-IPv4 packets count toward the capture total but
  are excluded from host, flow, and heuristic analysis.
- Flows are directional 5-tuples rather than bidirectional conversations.
- A 5-tuple is aggregated across the entire capture; TCP connection reuse and
  separate sessions are not split by idle timeout or connection state.
- The entire capture is loaded into memory before analysis.
- Transport flow reconstruction requires a directly parsed TCP or UDP header;
  non-initial IP fragments cannot be assigned to a flow.
- DNS burst analysis requires Scapy to parse a DNS query sent to destination
  port 53. Encrypted DNS and unparsed DNS payloads are not counted.
- Heuristic thresholds are fixed and do not adapt to network baselines.
- Retransmitted initial SYN packets count as additional SYN attempts.
- Packet loss, truncated captures, asymmetric capture points, and timestamp
  quality can affect flow and heuristic results.
