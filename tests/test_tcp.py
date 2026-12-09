import pytest
scapy = pytest.importorskip("scapy.all")
from proto2pcap.models import Conversation, TCPConfig
from proto2pcap.tcp import build_packets, write_pcap


def test_tcp_handshake_sequence_and_teardown():
    c = Conversation("test")
    c.add("client", b"GET / HTTP/1.1\r\n\r\n")
    c.add("server", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    packets = build_packets(c, TCPConfig())
    flags = [str(p[scapy.TCP].flags) for p in packets]
    assert flags[:3] == ["S", "SA", "A"]
    assert any("F" in flag for flag in flags)
    assert packets[1][scapy.TCP].ack == packets[0][scapy.TCP].seq + 1
    assert len(write_pcap(c, TCPConfig())) > 24


def test_payload_is_segmented_at_configured_size():
    c = Conversation("test")
    c.add("client", b"A" * 2500)
    packets = build_packets(c, TCPConfig(segment_size=1000, include_teardown=False))
    payload_lengths = [len(bytes(p[scapy.Raw].load)) for p in packets if p.haslayer(scapy.Raw)]
    assert payload_lengths == [1000, 1000, 500]
