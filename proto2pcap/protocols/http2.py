"""Minimal, standards-shaped HTTP/2 cleartext (h2c) conversations."""

from __future__ import annotations

from ..models import Conversation


CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _encode_integer(value: int, prefix_bits: int, first_byte: int = 0) -> bytes:
    prefix_max = (1 << prefix_bits) - 1
    if value < prefix_max:
        return bytes([first_byte | value])
    output = bytearray([first_byte | prefix_max])
    value -= prefix_max
    while value >= 128:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def _hpack_string(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return _encode_integer(len(encoded), 7) + encoded


def _literal_header(name: str, value: str) -> bytes:
    # HPACK literal header field without indexing, using a literal name.
    return b"\x00" + _hpack_string(name.lower()) + _hpack_string(value)


def _header_block(headers: list[tuple[str, str]]) -> bytes:
    return b"".join(_literal_header(name, value) for name, value in headers)


def _frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    if len(payload) > 0xFFFFFF:
        raise ValueError("HTTP/2 frame payload is too large")
    return (
        len(payload).to_bytes(3, "big")
        + bytes([frame_type, flags])
        + (stream_id & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


def build_http2(
    method: str = "GET",
    authority: str = "api.example.com",
    path: str = "/v1/telemetry",
    scheme: str = "http",
    status: str = "200",
    request_body: str = "",
    response_body: str = '{"status":"ok","source":"proto2pcap"}\n',
    content_type: str = "application/json",
) -> Conversation:
    """Build an HTTP/2 h2c exchange with SETTINGS, HEADERS, and DATA frames."""
    method = method.upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError(f"Unsupported HTTP/2 method: {method}")
    if scheme not in {"http", "https"}:
        raise ValueError("HTTP/2 scheme must be http or https")
    if not path.startswith("/"):
        raise ValueError("HTTP/2 path must begin with '/'")

    request_data = request_body.encode("utf-8")
    if status in {"204", "304"}:
        response_body = ""
    response_data = response_body.encode("utf-8")

    conversation = Conversation("HTTP/2 h2c")
    client_settings = (0x2).to_bytes(2, "big") + (0).to_bytes(4, "big")
    server_settings = (0x4).to_bytes(2, "big") + (65535).to_bytes(4, "big")
    conversation.add(
        "client",
        CLIENT_PREFACE + _frame(0x4, 0x0, 0, client_settings),
        "HTTP/2 client preface + SETTINGS",
    )
    conversation.add("server", _frame(0x4, 0x0, 0, server_settings), "HTTP/2 server SETTINGS")
    conversation.add("client", _frame(0x4, 0x1, 0), "HTTP/2 SETTINGS acknowledgement")

    request_headers = [
        (":method", method),
        (":scheme", scheme),
        (":authority", authority),
        (":path", path),
        ("user-agent", "proto2pcap/0.2"),
        ("accept", "*/*"),
    ]
    if request_data:
        request_headers.extend(
            [("content-type", content_type), ("content-length", str(len(request_data)))]
        )
    request_flags = 0x4 | (0x1 if not request_data else 0)
    conversation.add(
        "client",
        _frame(0x1, request_flags, 1, _header_block(request_headers)),
        f"HTTP/2 {method} HEADERS",
    )
    if request_data:
        conversation.add("client", _frame(0x0, 0x1, 1, request_data), "HTTP/2 request DATA")

    response_headers = [(":status", status), ("server", "proto2pcap")]
    if response_data:
        response_headers.extend(
            [("content-type", content_type), ("content-length", str(len(response_data)))]
        )
    response_flags = 0x4 | (0x1 if not response_data else 0)
    conversation.add(
        "server",
        _frame(0x1, response_flags, 1, _header_block(response_headers)),
        f"HTTP/2 {status} HEADERS",
    )
    if response_data:
        conversation.add("server", _frame(0x0, 0x1, 1, response_data), "HTTP/2 response DATA")
    return conversation
