import argparse
from pathlib import Path
from .models import TCPConfig
from .protocols import build_dns, build_http2, build_mqtt, build_rtsp, build_sip
from .tcp import write_pcap


def main():
    parser = argparse.ArgumentParser(description="Generate protocol-aware TCP PCAP files offline")
    parser.add_argument("protocol", choices=["rtsp", "sip", "http2", "dns", "mqtt"])
    parser.add_argument("-o", "--output", default="conversation.pcap")
    parser.add_argument("--client-ip", default="192.0.2.10")
    parser.add_argument("--server-ip", default="192.0.2.25")
    parser.add_argument("--client-port", type=int, default=49152)
    parser.add_argument("--server-port", type=int)
    parser.add_argument("--segment-size", type=int, default=1460)
    parser.add_argument("--method")
    parser.add_argument("--host", default="api.example.com")
    parser.add_argument("--path", default="/v1/telemetry")
    parser.add_argument("--name", default="sensor.example.com")
    parser.add_argument("--record-type", choices=["A", "AAAA"], default="A")
    parser.add_argument("--answer", default="192.0.2.25")
    parser.add_argument("--topic", default="lab/telemetry")
    parser.add_argument("--payload", default='{"temperature":24.6}')
    parser.add_argument("--qos", type=int, choices=[0, 1], default=1)
    args = parser.parse_args()
    defaults = {"rtsp": 554, "sip": 5060, "http2": 80, "dns": 53, "mqtt": 1883}
    cfg = TCPConfig(client_ip=args.client_ip, server_ip=args.server_ip, client_port=args.client_port, server_port=args.server_port or defaults[args.protocol], segment_size=args.segment_size)
    if args.protocol == "rtsp":
        conversation = build_rtsp(method=args.method or "TEARDOWN")
    elif args.protocol == "sip":
        conversation = build_sip(
            method=args.method or "OPTIONS",
            client_ip=args.client_ip,
            server_ip=args.server_ip,
            client_port=args.client_port,
            server_port=cfg.server_port,
        )
    elif args.protocol == "http2":
        http2_method = (args.method or "GET").upper()
        conversation = build_http2(method=http2_method, authority=args.host, path=args.path, request_body=args.payload if http2_method in {"POST", "PUT", "PATCH"} else "")
    elif args.protocol == "dns":
        conversation = build_dns(name=args.name, record_type=args.record_type, answer=args.answer)
    else:
        conversation = build_mqtt(topic=args.topic, payload=args.payload, qos=args.qos)
    Path(args.output).write_bytes(write_pcap(conversation, cfg))
    print(f"Wrote {args.output} ({len(conversation.messages)} application messages)")


if __name__ == "__main__":
    main()
