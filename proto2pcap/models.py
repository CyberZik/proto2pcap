from dataclasses import dataclass, field
from typing import Literal

Direction = Literal["client", "server"]

@dataclass
class Message:
    direction: Direction
    payload: bytes
    delay: float = 0.05
    label: str = "application-data"

@dataclass
class TCPConfig:
    client_ip: str = "192.0.2.10"
    server_ip: str = "192.0.2.25"
    client_mac: str = "02:00:00:00:00:10"
    server_mac: str = "02:00:00:00:00:25"
    client_port: int = 49152
    server_port: int = 554
    ttl: int = 64
    window: int = 64240
    mss: int = 1460
    initial_client_seq: int = 100000
    initial_server_seq: int = 200000
    start_time: float = 1700000000.0
    inter_message_delay: float = 0.05
    segment_size: int = 1460
    include_handshake: bool = True
    include_teardown: bool = True
    tcp_options: bool = True

@dataclass
class Conversation:
    protocol: str
    messages: list[Message] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, direction: Direction, payload: bytes | str, label: str = "application-data", delay: float = 0.05):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        self.messages.append(Message(direction, payload, delay, label))
