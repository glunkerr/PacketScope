## Repository note

This repository is a sanitized public version of an earlier project. Personal data, private captures, environment-specific details, and other sensitive information were removed before publication. As a result, the GitHub commit history reflects the cleanup and public-release process rather than the full original development timeline.

# PacketScope

PacketScope is a Python command-line application for inspecting PCAP and
PCAPNG files and turning IPv4 packet data into readable traffic summaries. It
helps answer practical capture-analysis questions: which hosts communicated,
which protocols and destination ports were most active, what directional flows
were present, and whether any simple traffic patterns may be worth reviewing.

The project is designed as an understandable, extensible portfolio example. It
is not an intrusion detection system (IDS), and its heuristic findings are not
malicious-traffic verdicts.

## Features

- PCAP and PCAPNG loading with Scapy.
- IPv4 statistics for TCP, UDP, ICMP, and Other protocols.
- Unique-host discovery and source/destination traffic-volume aggregation.
- TCP and UDP destination-port frequency analysis.
- Directional 5-tuple flow reconstruction with packet counts, IPv4 byte counts,
  first/last timestamps, and duration.
- Conservative heuristics for port diversity, repeated TCP SYN attempts,
  destination-host fan-out, DNS query bursts, and short high-volume flows.
- Rich terminal tables plus complete JSON and standalone HTML exports.
- Clear errors for missing, invalid, or inaccessible captures and report paths.
- A deterministic, offline synthetic demo capture generator.

## Screenshots

All screenshots below were produced from PacketScope's entirely synthetic demo
traffic. The demo uses documentation/test address space and contains no live or
personal network data.

### Main HTML capture report

![PacketScope HTML capture report dashboard](docs/images/html-report.png)

*The standalone HTML dashboard summarizes capture size, protocol distribution,
unique hosts, directional flow count, heuristic matches, and the leading source
and destination hosts.*

### HTML flow and heuristic detail

![PacketScope HTML destination ports, flows, and heuristic findings](docs/images/html-report2.png)

*The lower report section presents ranked destination ports, directional
5-tuple flows with timing and volume statistics, and evidence for conservative
heuristic matches that may be worth reviewing.*

### Rich terminal report

![PacketScope Rich CLI terminal report](docs/images/terminal-report.png)

*The CLI provides the same core capture, host, port, flow, and heuristic context
directly in the terminal for a quick analysis workflow.*

## Analysis Pipeline

PacketScope separates capture loading, statistical analysis, flow
reconstruction, heuristic evaluation, and output formatting so each stage can
be tested and extended independently.

```mermaid
flowchart LR
    A[PCAP / PCAPNG] --> B[Parser]
    B --> C[Analyzer]
    C --> D[Flow Reconstruction]
    D --> E[Heuristics]
    E --> F[Rich Terminal]
    E --> G[JSON]
    E --> H[Standalone HTML]
```

## Installation

PacketScope requires Python 3.10 or newer. Create a virtual environment and
install the dependencies:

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
the input capture with a report. The HTML report embeds its styling and requires
no external assets.

JSON timestamps are Unix epoch seconds; HTML timestamps are formatted in UTC.
Flow and host byte totals measure IPv4 datagram sizes rather than Ethernet frame
sizes.

## Synthetic Demo and Example Output

The repository includes a deterministic demo generator. It writes packets to a
local PCAP file only—it does not sniff traffic, open network connections, or
transmit packets. The scenario uses:

- RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, and
  `203.0.113.0/24`);
- locally administered synthetic MAC addresses; and
- DNS names beneath the reserved `.test` namespace.

Generate and analyze the demo:

```powershell
python examples\generate_demo_capture.py
python main.py examples\demo-traffic.pcap
python main.py examples\demo-traffic.pcap --json demo-report.json --html demo-report.html
```

The generated PCAP and reports are ignored by Git. Replacing an existing demo
capture requires an explicit opt-in:

```powershell
python examples\generate_demo_capture.py --force
```

The current synthetic scenario produces these measured results:

| Metric | Result |
| --- | ---: |
| Captured packets | 74 |
| IPv4 packets analyzed | 74 |
| Unique IPv4 hosts | 13 |
| Directional TCP/UDP flows | 10 |
| Heuristic findings | 1 |

Its protocol distribution is 14 TCP packets, 55 UDP packets, 4 ICMP packets,
and 1 packet in the Other category. The leading directional flow is synthetic
DNS query traffic from `192.0.2.53:53000` to `198.51.100.53:53`: 50 packets,
3,300 IPv4 bytes, and a 4.900-second duration.

That deliberately concentrated query activity produces one low-severity
`dns_query_burst` heuristic match with evidence of 50 queries inside the
10-second window. It demonstrates the reporting path without representing a
malicious-traffic classification.

## Heuristics

The initial rules use fixed, intentionally conservative thresholds:

- At least 100 distinct TCP/UDP destination ports from one source.
- At least 50 initial TCP SYN packets spanning at least 50 destination ports.
- At least 100 destination hosts reached by one IPv4 source.
- At least 50 parsed DNS queries from one source within 10 seconds.
- A directional flow lasting at most one second with at least 1,000,000 IPv4
  bytes or 1,000 packets.

Each finding includes a type, severity, applicable source host, supporting
evidence, and a short explanation. These context-free rules identify behavior
worth reviewing; normal administration, discovery, resolver, backup, and
application activity may produce matches.

## Tests

```powershell
python -m pytest
```

The test suite creates temporary synthetic captures and reports. It does not
require or add real capture data.

## Project Structure

```text
PacketScope/
├── docs/
│   └── images/
│       ├── html-report.png
│       ├── html-report2.png
│       └── terminal-report.png
├── examples/
│   └── generate_demo_capture.py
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
│   ├── test_demo_generator.py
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

## Current Limitations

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
