from collections.abc import Iterable

def serialize_message(start_line: str, headers: Iterable[tuple[str, str]], body: bytes = b"") -> bytes:
    """Serialize a CRLF-delimited text-protocol message with byte-accurate length."""
    items = list(headers)
    if body and not any(k.lower() == "content-length" for k, _ in items):
        items.append(("Content-Length", str(len(body))))
    head = start_line + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in items) + "\r\n"
    return head.encode("utf-8") + body
