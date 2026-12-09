from .common import serialize_message
from ..models import Conversation

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

def build_http(method: str = "GET", host: str = "www.example.com", path: str = "/", version: str = "1.1", user_agent: str = "proto2pcap/0.1", status: str = "200", reason: str = "OK", body: str = "", content_type: str = "text/plain") -> Conversation:
    method = method.upper()
    if method not in METHODS:
        raise ValueError(f"Unsupported HTTP method: {method}")
    if version != "1.1":
        raise ValueError("Prototype currently supports HTTP/1.1")
    c = Conversation("HTTP/1.1")
    req_body = body.encode() if method in {"POST", "PUT", "PATCH"} else b""
    req_headers = [("Host", host), ("User-Agent", user_agent), ("Accept", "*/*"), ("Connection", "keep-alive")]
    if req_body:
        req_headers.append(("Content-Type", content_type))
    c.add("client", serialize_message(f"{method} {path} HTTP/{version}", req_headers, req_body), f"HTTP {method}")
    response_body = b"Synthetic response from proto2pcap\n" if method not in {"HEAD"} and status not in {"204", "304"} else b""
    response_headers = [("Date", "Tue, 01 Jan 2030 00:00:00 GMT"), ("Server", "proto2pcap"), ("Connection", "keep-alive")]
    if response_body:
        response_headers.append(("Content-Type", "text/plain; charset=utf-8"))
    c.add("server", serialize_message(f"HTTP/{version} {status} {reason}", response_headers, response_body), f"HTTP {status}")
    return c
