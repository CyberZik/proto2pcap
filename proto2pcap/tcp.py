from __future__ import annotations
from io import BytesIO
from scapy.all import Ether, IP, TCP, Raw, PcapWriter
from .models import Conversation, TCPConfig


def build_packets(conversation: Conversation, config: TCPConfig | None = None):
    """Build a deterministic, offline Ethernet/IPv4/TCP conversation."""
    cfg = config or TCPConfig()
    if cfg.segment_size < 1 or cfg.segment_size > 65535:
        raise ValueError("segment_size must be between 1 and 65535")
    if cfg.mss < 1 or cfg.mss > 65535:
        raise ValueError("mss must be between 1 and 65535")
    if not 1 <= cfg.client_port <= 65535 or not 1 <= cfg.server_port <= 65535:
        raise ValueError("TCP ports must be between 1 and 65535")
    if not 1 <= cfg.ttl <= 255:
        raise ValueError("ttl must be between 1 and 255")
    if not 0 <= cfg.window <= 65535:
        raise ValueError("window must be between 0 and 65535")
    cseq, sseq = cfg.initial_client_seq, cfg.initial_server_seq
    client_next, server_next = cseq, sseq
    now = cfg.start_time
    packets = []
    established = False
    ts_client, ts_server = 1000, 2000
    last_ts_client, last_ts_server = 0, 0

    def packet(direction: str, flags: str, seq: int, ack: int, payload: bytes = b"", options=None):
        nonlocal now, ts_client, ts_server, last_ts_client, last_ts_server
        if direction == "client":
            src_mac, dst_mac, src_ip, dst_ip = cfg.client_mac, cfg.server_mac, cfg.client_ip, cfg.server_ip
            sport, dport = cfg.client_port, cfg.server_port
        else:
            src_mac, dst_mac, src_ip, dst_ip = cfg.server_mac, cfg.client_mac, cfg.server_ip, cfg.client_ip
            sport, dport = cfg.server_port, cfg.client_port
        if options is None and cfg.tcp_options and established:
            if direction == "client":
                options = [("Timestamp", (ts_client, last_ts_server))]
                last_ts_client = ts_client
                ts_client += 1
            else:
                options = [("Timestamp", (ts_server, last_ts_client))]
                last_ts_server = ts_server
                ts_server += 1
        p = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip, ttl=cfg.ttl, id=len(packets) & 0xffff) / TCP(sport=sport, dport=dport, seq=seq & 0xffffffff, ack=ack & 0xffffffff, flags=flags, window=cfg.window, options=options or [])
        if payload:
            p = p / Raw(load=payload)
        p.time = now
        packets.append(p)

    if cfg.include_handshake:
        syn_opts = [("MSS", cfg.mss), ("SAckOK", b""), ("Timestamp", (1000, 0)), ("WScale", 7)] if cfg.tcp_options else []
        packet("client", "S", client_next, 0, options=syn_opts)
        client_next += 1
        now += 0.01
        if cfg.tcp_options:
            last_ts_client, ts_client = 1000, 1001
        synack_opts = [("MSS", cfg.mss), ("SAckOK", b""), ("Timestamp", (2000, 1000)), ("WScale", 7)] if cfg.tcp_options else []
        packet("server", "SA", server_next, client_next, options=synack_opts)
        server_next += 1
        now += 0.01
        if cfg.tcp_options:
            last_ts_server, ts_server = 2000, 2001
        established = True
        packet("client", "A", client_next, server_next)
        now += 0.01

    for msg in conversation.messages:
        if not msg.payload:
            now += max(msg.delay, 0)
            continue
        offset = 0
        chunk_size = min(cfg.segment_size, cfg.mss)
        segment_count = max(1, (len(msg.payload) + chunk_size - 1) // chunk_size)
        while offset < len(msg.payload):
            chunk = msg.payload[offset:offset + chunk_size]
            if msg.direction == "client":
                packet("client", "PA", client_next, server_next, chunk)
                client_next += len(chunk)
            else:
                packet("server", "PA", server_next, client_next, chunk)
                server_next += len(chunk)
            offset += len(chunk)
            now += max(msg.delay / segment_count, 0.001)
        if msg.direction == "client":
            packet("server", "A", server_next, client_next)
        else:
            packet("client", "A", client_next, server_next)
        now += cfg.inter_message_delay

    if cfg.include_teardown:
        packet("client", "FA", client_next, server_next)
        client_next += 1
        now += 0.01
        packet("server", "A", server_next, client_next)
        now += 0.01
        packet("server", "FA", server_next, client_next)
        server_next += 1
        now += 0.01
        packet("client", "A", client_next, server_next)
    return packets


def write_pcap(conversation: Conversation, config: TCPConfig | None = None) -> bytes:
    buffer = BytesIO()
    writer = PcapWriter(buffer, linktype=1, sync=True)
    for pkt in build_packets(conversation, config):
        writer.write(pkt)
    # PcapWriter.close() closes the caller-owned BytesIO too. Flush the
    # completed capture and copy its bytes before the buffer is released.
    writer.flush()
    return buffer.getvalue()
