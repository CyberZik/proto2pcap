from .common import serialize_message
from ..models import Conversation

METHODS = ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "PAUSE", "TEARDOWN", "GET_PARAMETER", "SET_PARAMETER", "ANNOUNCE", "RECORD"]

def build_rtsp(method: str = "TEARDOWN", uri: str = "rtsp://camera.example:554/live/stream", version: str = "1.0", cseq: int = 1, session: str = "12345678", username: str = "camera", realm: str = "camera", nonce: str = "n", response: str = "z", transport: str = "RTP/AVP/TCP;unicast;interleaved=0-1", include_auth: bool = False, full_session: bool = False) -> Conversation:
    method = method.upper()
    if method not in METHODS:
        raise ValueError(f"Unsupported RTSP method: {method}")
    if version not in {"1.0", "2.0"}:
        raise ValueError("RTSP version must be 1.0 or 2.0")
    c = Conversation("RTSP")
    if full_session:
        seq = cseq
        c.add("client", serialize_message(f"DESCRIBE {uri} RTSP/{version}", [("CSeq", str(seq)), ("Accept", "application/sdp")]), "RTSP DESCRIBE")
        sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.25\r\ns=Synthetic RTSP Session\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=control:trackID=0\r\n"
        c.add("server", serialize_message(f"RTSP/{version} 200 OK", [("CSeq", str(seq)), ("Content-Type", "application/sdp")], sdp), "RTSP DESCRIBE response")
        seq += 1
        c.add("client", serialize_message(f"SETUP {uri}/trackID=0 RTSP/{version}", [("CSeq", str(seq)), ("Transport", transport)]), "RTSP SETUP")
        c.add("server", serialize_message(f"RTSP/{version} 200 OK", [("CSeq", str(seq)), ("Session", session), ("Transport", transport)]), "RTSP SETUP response")
        seq += 1
        c.add("client", serialize_message(f"PLAY {uri} RTSP/{version}", [("CSeq", str(seq)), ("Session", session), ("Range", "npt=0-")]), "RTSP PLAY")
        c.add("server", serialize_message(f"RTSP/{version} 200 OK", [("CSeq", str(seq)), ("Session", session), ("Range", "npt=0-")]), "RTSP PLAY response")
        seq += 1
        c.add("client", serialize_message(f"TEARDOWN {uri} RTSP/{version}", [("CSeq", str(seq)), ("Session", session)]), "RTSP TEARDOWN")
        c.add("server", serialize_message(f"RTSP/{version} 200 OK", [("CSeq", str(seq))]), "RTSP TEARDOWN response")
        return c
    headers = [("CSeq", str(cseq))]
    if method == "DESCRIBE":
        headers.append(("Accept", "application/sdp"))
    if method == "SETUP":
        headers.append(("Transport", transport))
    if method in {"PLAY", "PAUSE", "TEARDOWN", "GET_PARAMETER", "SET_PARAMETER"} and session:
        headers.append(("Session", session))
    if include_auth:
        headers.append(("Authorization", f'Digest username="{username}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{response}"'))
    c.add("client", serialize_message(f"{method} {uri} RTSP/{version}", headers), f"RTSP {method}")
    response_headers = [("CSeq", str(cseq))]
    if method == "SETUP":
        response_headers += [("Session", session), ("Transport", transport)]
    elif method in {"PLAY", "PAUSE"} and session:
        response_headers.append(("Session", session))
    if method == "OPTIONS":
        response_headers.append(("Public", ", ".join(METHODS)))
    body = b""
    if method == "DESCRIBE":
        body = b"v=0\r\no=- 1 1 IN IP4 192.0.2.25\r\ns=Synthetic RTSP Session\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n"
        response_headers.append(("Content-Type", "application/sdp"))
    c.add("server", serialize_message(f"RTSP/{version} 200 OK", response_headers, body), f"RTSP {method} response")
    return c
