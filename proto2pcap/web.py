"""FastAPI application for the proto2pcap custom web interface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from .models import TCPConfig
from .protocols import build_dns, build_http2, build_mqtt, build_rtsp, build_sip
from .tcp import write_pcap


STATIC_DIR = Path(__file__).with_name("static")
DEFAULT_PORTS = {"rtsp": 554, "sip": 5060, "http2": 80, "dns": 53, "mqtt": 1883}

app = FastAPI(
    title="proto2pcap",
    version="0.2.0",
    description="Protocol-aware offline TCP capture generator",
    docs_url="/api/docs",
    redoc_url=None,
)
app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")


def _integer(source: dict[str, Any], key: str, default: int) -> int:
    try:
        return int(source.get(key, default))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer") from exc


def _boolean(source: dict[str, Any], key: str, default: bool) -> bool:
    value = source.get(key, default)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _build_conversation(protocol: str, options: dict[str, Any]):
    if protocol == "rtsp":
        return build_rtsp(
            method=str(options.get("method", "DESCRIBE")),
            uri=str(options.get("uri", "rtsp://camera.example:554/live/stream")),
            version=str(options.get("version", "1.0")),
            cseq=_integer(options, "cseq", 1),
            session=str(options.get("session", "12345678")),
            transport=str(options.get("transport", "RTP/AVP/TCP;unicast;interleaved=0-1")),
            full_session=_boolean(options, "full_session", False),
        )
    if protocol == "sip":
        return build_sip(
            method=str(options.get("method", "OPTIONS")),
            domain=str(options.get("domain", "pbx.example.com")),
            caller=str(options.get("caller", "alice")),
            callee=str(options.get("callee", "bob")),
            client_ip=str(options.get("client_ip", "192.0.2.10")),
            server_ip=str(options.get("server_ip", "192.0.2.25")),
            client_port=_integer(options, "client_port", 5060),
            server_port=_integer(options, "server_port", 5060),
            call_id=str(options.get("call_id", "call-001@client.example")),
            cseq=_integer(options, "cseq", 1),
            body=str(options.get("body", "")),
            full_call=_boolean(options, "full_call", False),
        )
    if protocol == "http2":
        return build_http2(
            method=str(options.get("method", "GET")),
            authority=str(options.get("authority", "api.example.com")),
            path=str(options.get("path", "/v1/telemetry")),
            scheme=str(options.get("scheme", "http")),
            status=str(options.get("status", "200")),
            request_body=str(options.get("request_body", "")),
            response_body=str(options.get("response_body", '{"status":"ok"}\n')),
            content_type=str(options.get("content_type", "application/json")),
        )
    if protocol == "dns":
        return build_dns(
            name=str(options.get("name", "sensor.example.com")),
            record_type=str(options.get("record_type", "A")),
            answer=str(options.get("answer", "192.0.2.25")),
            transaction_id=_integer(options, "transaction_id", 0x2A10),
            ttl=_integer(options, "ttl", 300),
        )
    if protocol == "mqtt":
        return build_mqtt(
            client_id=str(options.get("client_id", "proto2pcap-client")),
            topic=str(options.get("topic", "lab/telemetry")),
            payload=str(options.get("payload", '{"temperature":24.6}')),
            qos=_integer(options, "qos", 1),
            keepalive=_integer(options, "keepalive", 60),
            clean_session=_boolean(options, "clean_session", True),
            include_disconnect=_boolean(options, "include_disconnect", True),
        )
    raise ValueError(f"Unsupported protocol: {protocol}")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ready", "version": "0.2.0", "protocols": 5}


@app.post("/api/generate")
def generate_capture(payload: dict[str, Any]) -> Response:
    protocol = str(payload.get("protocol", "rtsp")).lower()
    default_server_port = DEFAULT_PORTS.get(protocol, 554)
    options = payload.get("options") or {}
    network = payload.get("network") or {}
    if not isinstance(options, dict) or not isinstance(network, dict):
        raise HTTPException(status_code=400, detail="options and network must be objects")

    # SIP builders need the same endpoints that are written into the TCP capture.
    options = dict(options)
    options.setdefault("client_ip", network.get("client_ip", "192.0.2.10"))
    options.setdefault("server_ip", network.get("server_ip", "192.0.2.25"))
    options.setdefault("client_port", network.get("client_port", 49152))
    options.setdefault("server_port", network.get("server_port", default_server_port))

    try:
        conversation = _build_conversation(protocol, options)
        config = TCPConfig(
            client_ip=str(network.get("client_ip", "192.0.2.10")),
            server_ip=str(network.get("server_ip", "192.0.2.25")),
            client_mac=str(network.get("client_mac", "02:00:00:00:00:10")),
            server_mac=str(network.get("server_mac", "02:00:00:00:00:25")),
            client_port=_integer(network, "client_port", 49152),
            server_port=_integer(network, "server_port", default_server_port),
            ttl=_integer(network, "ttl", 64),
            window=_integer(network, "window", 64240),
            mss=_integer(network, "mss", 1460),
            segment_size=_integer(network, "segment_size", 1460),
            include_handshake=_boolean(network, "include_handshake", True),
            include_teardown=_boolean(network, "include_teardown", True),
            tcp_options=_boolean(network, "tcp_options", True),
        )
        capture = write_pcap(conversation, config)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    filename = f"proto2pcap-{protocol}.pcap"
    return Response(
        content=capture,
        media_type="application/vnd.tcpdump.pcap",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Application-Messages": str(len(conversation.messages)),
            "X-PCAP-Bytes": str(len(capture)),
            "X-Protocol": conversation.protocol,
        },
    )


def main() -> None:
    import uvicorn

    uvicorn.run("proto2pcap.web:app", host="127.0.0.1", port=8080, reload=False)


if __name__ == "__main__":
    main()
