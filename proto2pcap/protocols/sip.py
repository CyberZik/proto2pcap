from .common import serialize_message
from ..models import Conversation

METHODS = ["OPTIONS", "REGISTER", "INVITE", "ACK", "BYE", "CANCEL", "MESSAGE", "INFO", "UPDATE", "PRACK", "SUBSCRIBE", "NOTIFY", "REFER"]

def build_sip(method: str = "OPTIONS", domain: str = "pbx.example.com", caller: str = "alice", callee: str = "bob", client_ip: str = "192.0.2.10", server_ip: str = "192.0.2.25", client_port: int = 5060, server_port: int = 5060, call_id: str = "call-001@client.example", cseq: int = 1, transport: str = "TCP", body: str = "", full_call: bool = False) -> Conversation:
    method = method.upper()
    transport = transport.upper()
    if method not in METHODS:
        raise ValueError(f"Unsupported SIP method: {method}")
    if transport != "TCP":
        raise ValueError("This prototype currently generates cleartext SIP over TCP only")
    c = Conversation("SIP")
    branch = "z9hG4bK-proto2pcap-001"
    from_tag = "a1b2c3"
    to_uri = f"sip:{callee}@{domain}"
    from_uri = f"sip:{caller}@{domain}"

    def request(m: str, number: int, with_sdp: bool = False, in_dialog: bool = False) -> bytes:
        payload = body.encode() if body else (b"v=0\r\no=proto2pcap 1 1 IN IP4 " + client_ip.encode() + b"\r\ns=Prototype call\r\nc=IN IP4 " + client_ip.encode() + b"\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n" if with_sdp else b"")
        via_branch = branch + (f"-{m.lower()}" if in_dialog else "")
        to_value = f"<{to_uri}>;tag=server42" if in_dialog else f"<{to_uri}>"
        headers = [("Via", f"SIP/2.0/{transport} {client_ip}:{client_port};branch={via_branch}"), ("Max-Forwards", "70"), ("From", f"<{from_uri}>;tag={from_tag}"), ("To", to_value), ("Call-ID", call_id), ("CSeq", f"{number} {m}"), ("Contact", f"<{from_uri}>")]
        if payload:
            headers.append(("Content-Type", "application/sdp" if with_sdp else "text/plain; charset=utf-8"))
        headers.append(("Content-Length", str(len(payload))))
        return serialize_message(f"{m} {to_uri} SIP/2.0", headers, payload)

    def response(status: str, number: int, m: str, include_sdp: bool = False, in_dialog: bool = False) -> bytes:
        payload = (b"v=0\r\no=proto2pcap 2 2 IN IP4 " + server_ip.encode() + b"\r\ns=Prototype call\r\nc=IN IP4 " + server_ip.encode() + b"\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n") if include_sdp else b""
        to_value = f"<{to_uri}>" if status == "100 Trying" else f"<{to_uri}>;tag=server42"
        via_branch = branch + (f"-{m.lower()}" if in_dialog else "")
        headers = [("Via", f"SIP/2.0/{transport} {client_ip}:{client_port};branch={via_branch}"), ("From", f"<{from_uri}>;tag={from_tag}"), ("To", to_value), ("Call-ID", call_id), ("CSeq", f"{number} {m}")]
        if include_sdp:
            headers.append(("Content-Type", "application/sdp"))
        headers.append(("Content-Length", str(len(payload))))
        return serialize_message(f"SIP/2.0 {status}", headers, payload)

    if full_call:
        c.add("client", request("INVITE", cseq, True), "SIP INVITE")
        c.add("server", response("100 Trying", cseq, "INVITE"), "SIP 100 Trying")
        c.add("server", response("180 Ringing", cseq, "INVITE"), "SIP 180 Ringing")
        c.add("server", response("200 OK", cseq, "INVITE", True), "SIP 200 OK")
        c.add("client", request("ACK", cseq, in_dialog=True), "SIP ACK")
        c.add("client", request("BYE", cseq + 1, in_dialog=True), "SIP BYE")
        c.add("server", response("200 OK", cseq + 1, "BYE", in_dialog=True), "SIP BYE response")
    else:
        with_sdp = method == "INVITE"
        c.add("client", request(method, cseq, with_sdp), f"SIP {method}")
        if method == "INVITE":
            c.add("server", response("100 Trying", cseq, method), "SIP 100 Trying")
            c.add("server", response("180 Ringing", cseq, method), "SIP 180 Ringing")
            c.add("server", response("200 OK", cseq, method, include_sdp=True), "SIP 200 OK")
        elif method != "ACK":
            c.add("server", response("200 OK", cseq, method), "SIP 200 OK")
    return c
