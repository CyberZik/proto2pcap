# proto2pcap

**Protocol-aware synthetic TCP conversation and PCAP generator.** Compose an application-layer exchange in a purpose-built dark interface and export a deterministic Ethernet/IPv4/TCP capture that Wireshark can dissect.

> Version 0.2 generates packets offline. It never opens a raw socket or transmits traffic.

## Protocols

| Protocol | Implemented scope | Default port |
|---|---|---:|
| RTSP | RTSP/1.0 and 2.0; single exchanges or DESCRIBE → SETUP → PLAY → TEARDOWN | 554 |
| SIP | SIP/2.0 over TCP; individual transactions or an INVITE call flow with SDP | 5060 |
| HTTP/2 | Cleartext HTTP/2 (`h2c`) preface, SETTINGS, HPACK headers, and DATA frames | 80 |
| DNS | Length-prefixed A and AAAA queries and matching responses over TCP | 53 |
| MQTT | MQTT 3.1.1 CONNECT, CONNACK, QoS 0/1 PUBLISH, PUBACK, and DISCONNECT | 1883 |

The former HTTP/1.1 builder remains available through the Python API for backward compatibility, but it is intentionally omitted from the UI and CLI.

## Quick start

Python 3.10 or newer is required.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
proto2pcap-ui
```

Open `http://127.0.0.1:8080`. The compatibility launcher `python app.py` starts the same application.

For a uv-managed setup:

```powershell
uv run --with pytest pytest -q
uv run proto2pcap-ui
```

On Windows, `./run-ui.ps1` provides a self-contained uv launcher that keeps the downloaded runtime and cache inside the project directory.

## Interface

The custom frontend is served by FastAPI and uses buildless HTML, CSS, and JavaScript. It provides:

- Protocol-specific composers rather than a generic form.
- A live conversation blueprint and endpoint summary.
- Configurable TCP handshake, teardown, timestamps, MSS, and segmentation.
- Direct PCAP generation and download.
- A documented generation endpoint at `/api/docs`.

## CLI

```powershell
proto2pcap rtsp -o rtsp-session.pcap
proto2pcap sip -o sip.pcap --server-port 5060
proto2pcap http2 -o h2.pcap --method POST --host api.example.com --path /events
proto2pcap dns -o dns.pcap --name sensor.example.com --record-type A --answer 192.0.2.25
proto2pcap mqtt -o mqtt.pcap --topic lab/telemetry --qos 1
```

## Python API

```python
from proto2pcap.models import TCPConfig
from proto2pcap.protocols import build_http2
from proto2pcap.tcp import write_pcap

conversation = build_http2(method="POST", path="/events", request_body='{"event":"test"}')
capture = write_pcap(conversation, TCPConfig(server_port=80))

with open("http2.pcap", "wb") as output:
    output.write(capture)
```

## Architecture

```text
Custom web UI / CLI / Python API
                 |
Protocol builders (RTSP / SIP / HTTP2 / DNS / MQTT)
                 |
Conversation model (ordered client/server messages)
                 |
TCP engine (handshake, seq/ack, segmentation, ACK, FIN)
                 |
Scapy PCAP writer (offline)
```

Protocol builders return a `Conversation`; the TCP engine contains no protocol-specific logic.

## Protocol notes

- **HTTP/2:** Generates cleartext HTTP/2 frames for deterministic inspection. It does not wrap the stream in TLS or implement the full HPACK dynamic table.
- **DNS:** Supports A and AAAA questions with one matching answer. DNSSEC, EDNS, and zone transfers are outside the current scope.
- **MQTT:** Implements MQTT 3.1.1 with QoS 0 and QoS 1 publish flows. Authentication, subscriptions, retained messages, and MQTT 5 properties are not yet modeled.
- **RTSP:** Session templates model control traffic, not RTP/RTCP media. Digest values remain literal test data.
- **SIP:** Cleartext TCP only. The call flow is a synthetic baseline rather than a complete RFC 3261 transaction state machine.
- **TCP:** Sequence and acknowledgement values are internally consistent, but the output does not emulate a specific operating system, congestion-control algorithm, or retransmission timer.

## Tests

```powershell
pip install -e . pytest
pytest -q
```

## Intended use

Authorized protocol analysis, IDS/IPS validation, parser testing, training, and reproducible lab captures.

## License

MIT. See `LICENSE`.
