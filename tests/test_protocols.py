from proto2pcap.protocols import build_rtsp, build_sip, build_http


def test_rtsp_single_request_response():
    c = build_rtsp(method="TEARDOWN", session="12345678")
    assert len(c.messages) == 2
    assert b"TEARDOWN rtsp://" in c.messages[0].payload
    assert b"Session: 12345678\r\n" in c.messages[0].payload
    assert b"CSeq: 1\r\n" in c.messages[1].payload


def test_rtsp_full_session_has_expected_order():
    c = build_rtsp(full_session=True)
    stream = b"".join(m.payload for m in c.messages)
    assert [m.label for m in c.messages] == ["RTSP DESCRIBE", "RTSP DESCRIBE response", "RTSP SETUP", "RTSP SETUP response", "RTSP PLAY", "RTSP PLAY response", "RTSP TEARDOWN", "RTSP TEARDOWN response"]
    assert b"Session: 12345678" in stream


def test_sip_tcp_messages_have_content_length():
    c = build_sip(method="OPTIONS")
    assert len(c.messages) == 2
    for message in c.messages:
        assert b"Content-Length: 0\r\n" in message.payload


def test_sip_ack_is_one_way():
    c = build_sip(method="ACK")
    assert len(c.messages) == 1


def test_sip_full_call_flow():
    c = build_sip(full_call=True)
    labels = [m.label for m in c.messages]
    assert labels == ["SIP INVITE", "SIP 100 Trying", "SIP 180 Ringing", "SIP 200 OK", "SIP ACK", "SIP BYE", "SIP BYE response"]
    assert b"Content-Type: application/sdp" in c.messages[0].payload


def test_http_content_length_matches_body():
    c = build_http(method="POST", body="hello")
    headers, body = c.messages[0].payload.split(b"\r\n\r\n", 1)
    declared = int(next(line.split(b":", 1)[1] for line in headers.split(b"\r\n") if line.lower().startswith(b"content-length:")))
    assert declared == len(body) == 5


def test_rtsp_custom_authorization_header_is_inserted_verbatim():
    header = 'Digest username="alice", realm="cam", nonce="abc", uri="rtsp://cam/live", response="deadbeef", algorithm=MD5'
    c = build_rtsp(method="DESCRIBE", include_auth=True, authorization_header=header)
    assert f"Authorization: {header}\r\n".encode() in c.messages[0].payload


def test_rtsp_authorization_header_rejects_line_breaks():
    import pytest
    with pytest.raises(ValueError, match="single line"):
        build_rtsp(authorization_header="Digest abc\r\nInjected: yes")
