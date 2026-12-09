import streamlit as st
from proto2pcap.models import TCPConfig
from proto2pcap.protocols import build_rtsp, build_sip, build_http
from proto2pcap.tcp import write_pcap

st.set_page_config(page_title="proto2pcap", page_icon="📡", layout="wide")
st.title("proto2pcap")
st.caption("Protocol-aware synthetic TCP conversation and PCAP generator · offline packet construction")
protocol = st.selectbox("Application protocol", ["RTSP", "SIP", "HTTP/1.1"])

with st.form("generator"):
    st.subheader(f"{protocol} message configuration")
    if protocol == "RTSP":
        version = st.selectbox("RTSP version", ["1.0", "2.0"])
        mode = st.radio("Generation mode", ["Single request/response", "Complete session"], horizontal=True)
        method = st.selectbox("Method", ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "PAUSE", "TEARDOWN", "GET_PARAMETER", "SET_PARAMETER", "ANNOUNCE", "RECORD"]) if mode == "Single request/response" else "DESCRIBE"
        uri = st.text_input("Request URI", "rtsp://camera.example:554/live/stream")
        cseq = st.number_input("CSeq", min_value=0, value=1)
        session = st.text_input("Session ID", "12345678")
        transport = st.text_input("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")
        auth = st.checkbox("Include Authorization header")
        authorization_header = st.text_area(
            "Authorization header value (editable)",
            'Digest username="camera_user", realm="camera", nonce="n", uri="rtsp://camera.example:554/live/stream", response="z"',
            height=110,
            help="Enter the value only. Do not include the 'Authorization:' field name. This is inserted verbatim as a single-line header value.",
            disabled=not auth,
        ) if auth else None
    elif protocol == "SIP":
        mode = st.radio("Generation mode", ["Single transaction", "INVITE call flow"], horizontal=True)
        method = st.selectbox("Method", ["OPTIONS", "REGISTER", "INVITE", "ACK", "BYE", "CANCEL", "MESSAGE", "INFO", "UPDATE", "PRACK", "SUBSCRIBE", "NOTIFY", "REFER"]) if mode == "Single transaction" else "INVITE"
        domain = st.text_input("SIP domain", "pbx.example.com")
        caller = st.text_input("Caller", "alice")
        callee = st.text_input("Callee", "bob")
        call_id = st.text_input("Call-ID", "call-001@client.example")
        cseq = st.number_input("CSeq", min_value=1, value=1)
        body = st.text_area("Optional message body (INVITE uses generated SDP if empty)", "")
    else:
        method = st.selectbox("HTTP method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
        host = st.text_input("Host", "www.example.com")
        path = st.text_input("Path", "/")
        status = st.selectbox("Response status", ["200", "201", "204", "301", "400", "401", "403", "404", "500", "503"])
        reasons = {"200": "OK", "201": "Created", "204": "No Content", "301": "Moved Permanently", "400": "Bad Request", "401": "Unauthorized", "403": "Forbidden", "404": "Not Found", "500": "Internal Server Error", "503": "Service Unavailable"}
        reason = st.text_input("Reason phrase", reasons[status])
        body = st.text_area("Request body (POST/PUT/PATCH)", "")

    st.subheader("TCP / network settings")
    col1, col2, col3 = st.columns(3)
    client_ip = col1.text_input("Client IP", "192.0.2.10")
    server_ip = col2.text_input("Server IP", "192.0.2.25")
    client_port = col3.number_input("Client port", 1, 65535, 49152)
    default_port = 554 if protocol == "RTSP" else (5060 if protocol == "SIP" else 80)
    server_port = col1.number_input("Server port", 1, 65535, default_port)
    segment_size = col2.number_input("TCP segment payload size", 1, 65535, 1460)
    mss = col3.number_input("TCP MSS", 536, 8960, 1460)
    include_handshake = st.checkbox("Include TCP handshake", True)
    include_teardown = st.checkbox("Include TCP FIN teardown", True)
    tcp_options = st.checkbox("Include common TCP options", True)
    submitted = st.form_submit_button("Generate PCAP", type="primary")

if submitted:
    try:
        if protocol == "RTSP":
            conv = build_rtsp(method, uri, version, int(cseq), session, transport=transport, include_auth=auth, full_session=mode == "Complete session", authorization_header=authorization_header)
        elif protocol == "SIP":
            conv = build_sip(method, domain, caller, callee, client_ip, server_ip, int(client_port), int(server_port), call_id, int(cseq), "TCP", body, mode == "INVITE call flow")
        else:
            conv = build_http(method, host, path, "1.1", status=status, reason=reason, body=body)
        cfg = TCPConfig(client_ip=client_ip, server_ip=server_ip, client_port=int(client_port), server_port=int(server_port), segment_size=int(segment_size), mss=int(mss), include_handshake=include_handshake, include_teardown=include_teardown, tcp_options=tcp_options)
        pcap = write_pcap(conv, cfg)
        st.success(f"Generated {len(pcap):,} bytes across {len(conv.messages)} application messages.")
        with st.expander("Application stream preview", expanded=True):
            for msg in conv.messages:
                st.markdown(f"**{msg.direction.upper()} · {msg.label}**")
                st.code(msg.payload.decode("utf-8", errors="replace"), language="text")
        st.download_button("Download PCAP", pcap, file_name=f"{protocol.lower().replace('/', '-')}_conversation.pcap", mime="application/vnd.tcpdump.pcap")
    except Exception as exc:
        st.error(f"{type(exc).__name__}: {exc}")
