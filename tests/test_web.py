from io import BytesIO

import pytest

scapy = pytest.importorskip("scapy.all")

from proto2pcap.web import generate_capture


@pytest.mark.parametrize(
    ("protocol", "expected_port"),
    [("rtsp", 554), ("sip", 5060), ("http2", 80), ("dns", 53), ("mqtt", 1883)],
)
def test_api_uses_protocol_default_server_port(protocol, expected_port):
    response = generate_capture({"protocol": protocol, "options": {}, "network": {}})
    packets = scapy.rdpcap(BytesIO(response.body))
    assert packets[0][scapy.TCP].dport == expected_port
    assert response.headers["x-protocol"]


def test_api_returns_pcap_download_metadata():
    response = generate_capture(
        {
            "protocol": "http2",
            "options": {"method": "POST", "request_body": "hello"},
            "network": {"server_port": 8080},
        }
    )
    assert response.media_type == "application/vnd.tcpdump.pcap"
    assert response.headers["content-disposition"].endswith('"proto2pcap-http2.pcap"')
    assert int(response.headers["x-application-messages"]) == 7
    assert response.body[:4] == b"\xd4\xc3\xb2\xa1"
