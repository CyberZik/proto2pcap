"""DNS-over-TCP query and response builder."""

from __future__ import annotations

import ipaddress
import struct

from ..models import Conversation


RECORD_TYPES = {"A": 1, "AAAA": 28}


def _encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        raise ValueError("DNS name must contain non-empty labels")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("idna")
        if len(raw) > 63:
            raise ValueError("DNS labels cannot exceed 63 bytes")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError("Encoded DNS name cannot exceed 255 bytes")
    return bytes(encoded)


def _tcp_frame(message: bytes) -> bytes:
    if len(message) > 65535:
        raise ValueError("DNS-over-TCP message is too large")
    return len(message).to_bytes(2, "big") + message


def build_dns(
    name: str = "sensor.example.com",
    record_type: str = "A",
    answer: str = "192.0.2.25",
    transaction_id: int = 0x2A10,
    ttl: int = 300,
) -> Conversation:
    """Build one DNS query and authoritative-looking response over TCP."""
    record_type = record_type.upper()
    if record_type not in RECORD_TYPES:
        raise ValueError("DNS record type must be A or AAAA")
    if not 0 <= transaction_id <= 0xFFFF:
        raise ValueError("DNS transaction ID must be between 0 and 65535")
    if not 0 <= ttl <= 0xFFFFFFFF:
        raise ValueError("DNS TTL must be between 0 and 4294967295")

    qtype = RECORD_TYPES[record_type]
    qname = _encode_name(name)
    question = qname + struct.pack("!HH", qtype, 1)
    query = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0) + question

    address = ipaddress.ip_address(answer)
    expected_version = 4 if record_type == "A" else 6
    if address.version != expected_version:
        raise ValueError(f"{record_type} answers require an IPv{expected_version} address")
    resource_record = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", qtype, 1, ttl, len(address.packed))
        + address.packed
    )
    response = (
        struct.pack("!HHHHHH", transaction_id, 0x8180, 1, 1, 0, 0)
        + question
        + resource_record
    )

    conversation = Conversation("DNS over TCP")
    conversation.add("client", _tcp_frame(query), f"DNS {record_type} query")
    conversation.add("server", _tcp_frame(response), f"DNS {record_type} response")
    return conversation
