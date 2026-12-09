import argparse
from pathlib import Path
from .models import TCPConfig
from .protocols import build_rtsp, build_sip, build_http
from .tcp import write_pcap


def main():
    parser = argparse.ArgumentParser(description="Generate protocol-aware TCP PCAP files offline")
    parser.add_argument("protocol", choices=["rtsp", "sip", "http"])
    parser.add_argument("-o", "--output", default="conversation.pcap")
    parser.add_argument("--client-ip", default="192.0.2.10")
    parser.add_argument("--server-ip", default="192.0.2.25")
    parser.add_argument("--client-port", type=int, default=49152)
    parser.add_argument("--server-port", type=int)
    parser.add_argument("--segment-size", type=int, default=1460)
    args = parser.parse_args()
    defaults = {"rtsp": 554, "sip": 5060, "http": 80}
    cfg = TCPConfig(client_ip=args.client_ip, server_ip=args.server_ip, client_port=args.client_port, server_port=args.server_port or defaults[args.protocol], segment_size=args.segment_size)
    builders = {"rtsp": build_rtsp, "sip": build_sip, "http": build_http}
    conversation = builders[args.protocol]()
    Path(args.output).write_bytes(write_pcap(conversation, cfg))
    print(f"Wrote {args.output} ({len(conversation.messages)} application messages)")


if __name__ == "__main__":
    main()
