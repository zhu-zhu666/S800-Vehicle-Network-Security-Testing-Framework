import socket
import struct
import threading
from dataclasses import dataclass
from typing import Tuple

try:
    from someip.message_types import (
        DEFAULT_CLIENT_ID,
        DEFAULT_SESSION_ID,
        EVENT_ID,
        INTERFACE_VERSION,
        METHOD_ID,
        MessageType,
        PROTOCOL_VERSION,
        ReturnCode,
        SERVICE_ID,
        VulnerabilityMode,
    )
except ModuleNotFoundError:
    from message_types import (  # type: ignore
        DEFAULT_CLIENT_ID,
        DEFAULT_SESSION_ID,
        EVENT_ID,
        INTERFACE_VERSION,
        METHOD_ID,
        MessageType,
        PROTOCOL_VERSION,
        ReturnCode,
        SERVICE_ID,
        VulnerabilityMode,
    )

SOMEIP_HEADER_FMT = ">III4B"
SOMEIP_HEADER_LEN = 16
MAX_PAYLOAD_LEN = 0xFFFF  # 防止恶意 length 字段导致内存耗尽


@dataclass(frozen=True)
class SomeIPHeader:
    """SOME/IP 16 字节报文头的解码结果。"""

    message_id: int
    length: int
    request_id: int
    protocol_version: int
    interface_version: int
    message_type: int
    return_code: int

    @property
    def service_id(self) -> int:
        """Message ID 的高 16 位（Service ID）。"""
        return (self.message_id >> 16) & 0xFFFF

    @property
    def method_id(self) -> int:
        """Message ID 的低 16 位（Method ID）。"""
        return self.message_id & 0xFFFF

    @property
    def client_id(self) -> int:
        """Request ID 的高 16 位（Client ID）。"""
        return (self.request_id >> 16) & 0xFFFF

    @property
    def session_id(self) -> int:
        """Request ID 的低 16 位（Session ID）。"""
        return self.request_id & 0xFFFF


@dataclass(frozen=True)
class SomeIPMessage:
    """解析后的 SOME/IP 消息容器（头+载荷）。"""

    header: SomeIPHeader
    payload: bytes


class SessionIdGenerator:
    """线程安全的 16 位递增 Session ID 生成器。"""

    def __init__(self, start: int = DEFAULT_SESSION_ID):
        """使用给定起始值初始化生成器，start=0 自动修正为 1。"""
        self._session_id = start & 0xFFFF
        if self._session_id == 0:
            self._session_id = 1  # SOME/IP 规范中 session_id=0 表示不使用 session 管理
        self._lock = threading.Lock()

    def next_session_id(self) -> int:
        """返回当前 Session ID，并推进到下一个非零值。"""
        with self._lock:
            value = self._session_id
            self._session_id = (self._session_id + 1) & 0xFFFF
            if self._session_id == 0:
                self._session_id = 1
            return value


def build_message_id(service_id: int = SERVICE_ID, method_id: int = METHOD_ID) -> int:
    """由 service/method 组装 32 位 Message ID。"""
    return ((service_id & 0xFFFF) << 16) | (method_id & 0xFFFF)


def build_request_id(client_id: int = DEFAULT_CLIENT_ID, session_id: int = DEFAULT_SESSION_ID) -> int:
    """由 client/session 组装 32 位 Request ID。"""
    return ((client_id & 0xFFFF) << 16) | (session_id & 0xFFFF)


def pack_someip(
    payload: bytes = b"",
    message_type: int = 0x00,
    return_code: int = ReturnCode.E_OK,
    service_id: int = SERVICE_ID,
    method_id: int = METHOD_ID,
    client_id: int = DEFAULT_CLIENT_ID,
    session_id: int = DEFAULT_SESSION_ID,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    """按语义字段（service/method/client/session）打包 SOME/IP。"""
    if payload is None:
        payload = b""
    message_id = build_message_id(service_id, method_id)
    request_id = build_request_id(client_id, session_id)
    return pack_someip_with_ids(
        payload=payload,
        message_id=message_id,
        request_id=request_id,
        message_type=message_type,
        return_code=return_code,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_request(
    payload: bytes = b"",
    *,
    service_id: int = SERVICE_ID,
    method_id: int = METHOD_ID,
    client_id: int = DEFAULT_CLIENT_ID,
    session_id: int = DEFAULT_SESSION_ID,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    return pack_someip(
        payload=payload,
        message_type=int(MessageType.REQUEST),
        return_code=ReturnCode.E_OK,
        service_id=service_id,
        method_id=method_id,
        client_id=client_id,
        session_id=session_id,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_request_no_return(
    payload: bytes = b"",
    *,
    service_id: int = SERVICE_ID,
    method_id: int = METHOD_ID,
    client_id: int = DEFAULT_CLIENT_ID,
    session_id: int = DEFAULT_SESSION_ID,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    return pack_someip(
        payload=payload,
        message_type=int(MessageType.REQUEST_NO_RETURN),
        return_code=ReturnCode.E_OK,
        service_id=service_id,
        method_id=method_id,
        client_id=client_id,
        session_id=session_id,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_notification(
    payload: bytes = b"",
    *,
    service_id: int = SERVICE_ID,
    event_or_method_id: int = EVENT_ID,
    client_id: int = 0x0000,
    session_id: int = 0x0000,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    return pack_someip(
        payload=payload,
        message_type=int(MessageType.NOTIFICATION),
        return_code=ReturnCode.E_OK,
        service_id=service_id,
        method_id=event_or_method_id,
        client_id=client_id,
        session_id=session_id,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_response(
    payload: bytes = b"",
    *,
    service_id: int = SERVICE_ID,
    method_id: int = METHOD_ID,
    client_id: int = DEFAULT_CLIENT_ID,
    session_id: int = DEFAULT_SESSION_ID,
    return_code: int = ReturnCode.E_OK,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    return pack_someip(
        payload=payload,
        message_type=int(MessageType.RESPONSE),
        return_code=return_code,
        service_id=service_id,
        method_id=method_id,
        client_id=client_id,
        session_id=session_id,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_error(
    payload: bytes = b"",
    *,
    service_id: int = SERVICE_ID,
    method_id: int = METHOD_ID,
    client_id: int = DEFAULT_CLIENT_ID,
    session_id: int = DEFAULT_SESSION_ID,
    return_code: int = ReturnCode.E_NOT_OK,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    return pack_someip(
        payload=payload,
        message_type=int(MessageType.ERROR),
        return_code=return_code,
        service_id=service_id,
        method_id=method_id,
        client_id=client_id,
        session_id=session_id,
        protocol_version=protocol_version,
        interface_version=interface_version,
    )


def pack_someip_with_ids(
    payload: bytes,
    message_id: int,
    request_id: int,
    message_type: int,
    return_code: int = ReturnCode.E_OK,
    protocol_version: int = PROTOCOL_VERSION,
    interface_version: int = INTERFACE_VERSION,
) -> bytes:
    """在已知 Message ID/Request ID 时直接打包 SOME/IP。"""
    if payload is None:
        payload = b""
    length = 8 + len(payload)
    header = struct.pack(
        SOMEIP_HEADER_FMT,
        message_id & 0xFFFFFFFF,
        length & 0xFFFFFFFF,
        request_id & 0xFFFFFFFF,
        protocol_version & 0xFF,
        interface_version & 0xFF,
        message_type & 0xFF,
        int(return_code) & 0xFF,
    )
    return header + payload


def unpack_someip(data: bytes) -> SomeIPMessage:
    """从字节缓冲区解析一帧完整 SOME/IP 报文。
    
    支持漏洞注入模式（VulnerabilityMode）用于安全测试。
    """
    if len(data) < SOMEIP_HEADER_LEN:
        raise ValueError(f"Data too short for SOME/IP header: {len(data)}")

    values = struct.unpack(SOMEIP_HEADER_FMT, data[:SOMEIP_HEADER_LEN])
    header = SomeIPHeader(*values)
    
    # 漏洞模式：允许畸形 length 字段
    if VulnerabilityMode.ALLOW_MALFORMED_LENGTH:
        if header.length < 8 and VulnerabilityMode.ENABLE_FUZZ_LOG:
            print(f"[FUZZ] Malformed length field: {header.length} (normally would reject)")
    else:
        if header.length < 8:
            raise ValueError(f"Invalid SOME/IP length field: {header.length}")

    payload_len = header.length - 8
    
    # 漏洞模式：允许超大 payload（测试反序列化/缓冲区溢出）
    if payload_len > MAX_PAYLOAD_LEN:
        if VulnerabilityMode.ALLOW_OVERSIZED_PAYLOAD:
            if VulnerabilityMode.ENABLE_FUZZ_LOG:
                print(f"[FUZZ] Allowing oversized payload: {payload_len} bytes")
        else:
            raise ValueError(
                f"SOME/IP payload length {payload_len} exceeds maximum {MAX_PAYLOAD_LEN}"
            )
    
    expected = SOMEIP_HEADER_LEN + payload_len
    if len(data) < expected:
        raise ValueError(f"Data too short for SOME/IP payload: expected {expected}, got {len(data)}")

    payload = data[SOMEIP_HEADER_LEN:expected]
    return SomeIPMessage(header=header, payload=payload)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """从 TCP 套接字精确读取 n 字节，连接关闭则抛错。"""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed while receiving SOME/IP data")
        buf.extend(chunk)
    return bytes(buf)


def recv_someip_tcp(sock: socket.socket) -> SomeIPMessage:
    """从 TCP 流中接收一条 SOME/IP 消息。
    
    支持漏洞注入模式（VulnerabilityMode）用于安全测试。
    """
    header_data = recv_exact(sock, SOMEIP_HEADER_LEN)
    values = struct.unpack(SOMEIP_HEADER_FMT, header_data)
    header = SomeIPHeader(*values)
    
    # 漏洞模式：允许畸形 length 字段
    if VulnerabilityMode.ALLOW_MALFORMED_LENGTH:
        if header.length < 8 and VulnerabilityMode.ENABLE_FUZZ_LOG:
            print(f"[FUZZ] Malformed length field in TCP: {header.length}")
    else:
        if header.length < 8:
            raise ValueError(f"Invalid SOME/IP length field: {header.length}")
    
    payload_len = header.length - 8
    
    # 漏洞模式：允许超大 payload
    if payload_len > MAX_PAYLOAD_LEN:
        if VulnerabilityMode.ALLOW_OVERSIZED_PAYLOAD:
            if VulnerabilityMode.ENABLE_FUZZ_LOG:
                print(f"[FUZZ] Allowing oversized TCP payload: {payload_len} bytes")
        else:
            raise ValueError(
                f"SOME/IP payload length {payload_len} exceeds maximum {MAX_PAYLOAD_LEN}"
            )
    
    payload = recv_exact(sock, payload_len) if payload_len > 0 else b""
    return SomeIPMessage(header=header, payload=payload)


def split_message_id(message_id: int) -> Tuple[int, int]:
    """将 Message ID 拆分为 (service_id, method_id)。"""
    return (message_id >> 16) & 0xFFFF, message_id & 0xFFFF


def split_request_id(request_id: int) -> Tuple[int, int]:
    """将 Request ID 拆分为 (client_id, session_id)。"""
    return (request_id >> 16) & 0xFFFF, request_id & 0xFFFF
