"""MQTT 3.1.1 conversation builder."""

from __future__ import annotations

from ..models import Conversation


def _utf8(value: str) -> bytes:
    encoded = value.encode("utf-8")
    if len(encoded) > 65535:
        raise ValueError("MQTT UTF-8 fields cannot exceed 65535 bytes")
    return len(encoded).to_bytes(2, "big") + encoded


def _remaining_length(value: int) -> bytes:
    if not 0 <= value <= 268435455:
        raise ValueError("Invalid MQTT remaining length")
    output = bytearray()
    while True:
        digit = value % 128
        value //= 128
        if value:
            digit |= 0x80
        output.append(digit)
        if not value:
            return bytes(output)


def _packet(packet_type_and_flags: int, payload: bytes = b"") -> bytes:
    return bytes([packet_type_and_flags]) + _remaining_length(len(payload)) + payload


def build_mqtt(
    client_id: str = "proto2pcap-client",
    topic: str = "lab/telemetry",
    payload: str = '{"temperature":24.6}',
    qos: int = 1,
    keepalive: int = 60,
    clean_session: bool = True,
    include_disconnect: bool = True,
) -> Conversation:
    """Build CONNECT/CONNACK, PUBLISH, optional PUBACK, and DISCONNECT."""
    if qos not in {0, 1}:
        raise ValueError("MQTT prototype supports QoS 0 or 1")
    if not 0 <= keepalive <= 65535:
        raise ValueError("MQTT keepalive must be between 0 and 65535")

    connect_flags = 0x02 if clean_session else 0x00
    variable_header = _utf8("MQTT") + b"\x04" + bytes([connect_flags]) + keepalive.to_bytes(2, "big")
    connect = _packet(0x10, variable_header + _utf8(client_id))

    application_payload = payload.encode("utf-8")
    packet_id = b"\x00\x01" if qos == 1 else b""
    publish_variable = _utf8(topic) + packet_id
    publish_flags = 0x30 | (qos << 1)
    publish = _packet(publish_flags, publish_variable + application_payload)

    conversation = Conversation("MQTT 3.1.1")
    conversation.add("client", connect, "MQTT CONNECT")
    conversation.add("server", b"\x20\x02\x00\x00", "MQTT CONNACK")
    conversation.add("client", publish, f"MQTT PUBLISH QoS {qos}")
    if qos == 1:
        conversation.add("server", b"\x40\x02\x00\x01", "MQTT PUBACK")
    if include_disconnect:
        conversation.add("client", b"\xe0\x00", "MQTT DISCONNECT")
    return conversation
