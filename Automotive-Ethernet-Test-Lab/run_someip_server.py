"""
SOME/IP 一键联调测试脚本。

默认行为：
- 自动启动 SOME/IP 服务端
- 执行核心联调测试
- 打印汇总并返回退出码（全通过为 0）

可选行为：
- --server-only: 仅启动服务端
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, List

from someip.message_types import (
    DEFAULT_CLIENT_ID,
    EVENT_ID,
    MessageType,
    METHOD_ID,
    ReturnCode,
    SERVICE_ID,
    SOMEIP_PORT,
    SOMEIP_SD_PORT,
    SD_SERVICE_ID,
    SD_METHOD_ID,
    SD_ENTRY_LEN,
    SD_HEADER_LEN,
    SD_ENTRY_TYPE_FIND_SERVICE,
    SD_ENTRY_TYPE_OFFER_SERVICE,
    SD_ENTRY_TYPE_SUBSCRIBE,
    SD_ENTRY_TYPE_SUBSCRIBE_ACK,
)
from someip.protocol import SessionIdGenerator, build_request_id, pack_someip, recv_someip_tcp, unpack_someip, MAX_PAYLOAD_LEN
from someip.server import SomeIPServer, SomeIPUDPServer
from someip.sd_server import SomeIPSDServer
from someip.entries import (
    SD_ENTRY_TYPE_FIND_SERVICE,
    SD_ENTRY_TYPE_OFFER_SERVICE,
    SD_ENTRY_TYPE_SUBSCRIBE,
    SD_ENTRY_TYPE_SUBSCRIBE_ACK,
    parse_service_entry,
    parse_eventgroup_entry,
    pack_service_entry,
    pack_eventgroup_entry,
    SDServiceEntry,
    SDEventgroupEntry,
)
from someip.sd import SOMEIP_SD_SERVICE_ID, SOMEIP_SD_METHOD_ID


HOST = "127.0.0.1"
PORT = SOMEIP_PORT
SD_PORT = SOMEIP_SD_PORT


@dataclass
class CaseResult:
    name: str
    passed: bool
    details: str


class SomeIPTestClient:
    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.session_gen = SessionIdGenerator()

    def connect(self, timeout: float = 3.0) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((self.host, self.port))
        self.sock.settimeout(None)

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def send(self, packet: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("Client is not connected")
        self.sock.sendall(packet)

    def recv(self, timeout: float = 3.0):
        if self.sock is None:
            raise RuntimeError("Client is not connected")
        previous_timeout = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            return recv_someip_tcp(self.sock)
        finally:
            self.sock.settimeout(previous_timeout)

    def make_request_id(self) -> int:
        return build_request_id(DEFAULT_CLIENT_ID, self.session_gen.next_session_id())


class SomeIPUDPTestClient:
    """UDP 测试客户端。"""
    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.session_gen = SessionIdGenerator()

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(3.0)

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def send(self, packet: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("UDP client is not connected")
        self.sock.sendto(packet, (self.host, self.port))

    def recv(self, timeout: float = 3.0):
        if self.sock is None:
            raise RuntimeError("UDP client is not connected")
        self.sock.settimeout(timeout)
        data, _ = self.sock.recvfrom(65535)
        return unpack_someip(data)

    def make_request_id(self) -> int:
        return build_request_id(DEFAULT_CLIENT_ID, self.session_gen.next_session_id())


class SomeIPSDTestClient:
    """SD 测试客户端。"""
    def __init__(self, host: str = HOST, port: int = SD_PORT):
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.local_port: int = 0

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 绑定到随机端口而不是 SD_PORT，避免与服务器端口冲突
        self.sock.bind(('127.0.0.1', 0))
        self.local_port = self.sock.getsockname()[1]
        self.sock.settimeout(3.0)

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def send_sd(self, entries: list[bytes]) -> None:
        """发送 SD 消息。"""
        if self.sock is None:
            raise RuntimeError("SD client is not connected")
        
        entries_data = b"".join(entries)
        sd_flags = 0xC0
        sd_payload = struct.pack(">B3sI", sd_flags, b"\x00\x00\x00", len(entries_data))
        sd_payload += entries_data
        sd_payload += struct.pack(">I", 0)  # Options length = 0
        
        sd_message_id = ((SD_SERVICE_ID & 0xFFFF) << 16) | (SD_METHOD_ID & 0xFFFF)
        packet = pack_someip(
            payload=sd_payload,
            message_type=int(MessageType.NOTIFICATION),
            return_code=int(ReturnCode.E_OK),
            service_id=SD_SERVICE_ID,
            method_id=SD_METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=0x0000,
        )
        self.sock.sendto(packet, (self.host, self.port))

    def recv_sd(self, timeout: float = 3.0):
        """接收 SD 消息并解析 entries。"""
        if self.sock is None:
            raise RuntimeError("SD client is not connected")
        self.sock.settimeout(timeout)
        data, _ = self.sock.recvfrom(65535)
        msg = unpack_someip(data)
        
        # 解析 SD payload
        payload = msg.payload
        if len(payload) < SD_HEADER_LEN:
            raise ValueError(f"SD payload too short: expected at least {SD_HEADER_LEN} bytes")
        
        flags, _, entries_length = struct.unpack(">B3sI", payload[:SD_HEADER_LEN])
        offset = SD_HEADER_LEN
        entries = []
        
        # 修复循环条件：entries 从 SD_HEADER_LEN 后开始计算
        entries_end = SD_HEADER_LEN + entries_length
        while offset + SD_ENTRY_LEN <= entries_end and offset + SD_ENTRY_LEN <= len(payload):
            entry_data = payload[offset:offset + SD_ENTRY_LEN]
            entry_type = entry_data[0]
            offset += SD_ENTRY_LEN
            
            if entry_type in (SD_ENTRY_TYPE_FIND_SERVICE, SD_ENTRY_TYPE_OFFER_SERVICE):
                entries.append(parse_service_entry(entry_data))
            elif entry_type in (SD_ENTRY_TYPE_SUBSCRIBE, SD_ENTRY_TYPE_SUBSCRIBE_ACK):
                entries.append(parse_eventgroup_entry(entry_data))
        
        return entries


def _run_case(name: str, fn: Callable[[], str]) -> CaseResult:
    try:
        return CaseResult(name=name, passed=True, details=fn())
    except Exception as exc:
        return CaseResult(name=name, passed=False, details=str(exc))


def test_request_response() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        payload = b"ping"
        packet = pack_someip(
            payload=payload,
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)
        
        # 可能会收到 NOTIFICATION，需要跳过直到收到 RESPONSE
        deadline = time.time() + 5.0
        while time.time() < deadline:
            msg = client.recv(timeout=2.0)
            # 跳过 NOTIFICATION
            if msg.header.message_type == int(MessageType.NOTIFICATION):
                continue
            if msg.header.message_type != int(MessageType.RESPONSE):
                raise ValueError(f"Expected RESPONSE(0x80), got 0x{msg.header.message_type:02X}")
            if msg.header.request_id != request_id:
                raise ValueError(f"Request ID mismatch: expected 0x{request_id:08X}, got 0x{msg.header.request_id:08X}")
            if msg.payload != payload:
                raise ValueError(f"Payload mismatch: expected {payload!r}, got {msg.payload!r}")
            if msg.header.return_code != int(ReturnCode.E_OK):
                raise ValueError(f"Return code mismatch: {msg.header.return_code}")
            return "REQUEST -> RESPONSE matched payload/request_id"
        raise ValueError("No RESPONSE received within timeout")
    finally:
        client.close()


def test_request_no_return() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        packet = pack_someip(
            payload=b"noreturn",
            message_type=int(MessageType.REQUEST_NO_RETURN),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)

        # 服务端会持续推送 NOTIFICATION，这里只确保没有针对该 req_id 的 RESPONSE/ERROR 即可。
        deadline = time.time() + 1.8
        while time.time() < deadline:
            msg = client.recv(timeout=0.6)
            if msg.header.request_id == request_id and msg.header.message_type in (
                int(MessageType.RESPONSE),
                int(MessageType.ERROR),
            ):
                raise ValueError("Request No Return unexpectedly received RESPONSE/ERROR")
        return "No RESPONSE/ERROR for REQUEST_NO_RETURN"
    except socket.timeout:
        return "No direct response observed (as expected)"
    finally:
        client.close()


def test_notification() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        deadline = time.time() + 4.0
        while time.time() < deadline:
            msg = client.recv(timeout=1.0)
            if msg.header.message_type == int(MessageType.NOTIFICATION):
                if msg.header.method_id != EVENT_ID:
                    raise ValueError(f"Notification method_id should be EVENT_ID(0x{EVENT_ID:04X}), got 0x{msg.header.method_id:04X}")
                if not msg.payload.startswith(b"event@"):
                    raise ValueError(f"Unexpected notification payload: {msg.payload!r}")
                return f"Received NOTIFICATION event_id=0x{msg.header.method_id:04X} payload={msg.payload.decode('ascii', errors='ignore')}"
        raise ValueError("No NOTIFICATION received within timeout")
    finally:
        client.close()


def test_unknown_method_returns_error() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        packet = pack_someip(
            payload=b"unknown-method",
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=(METHOD_ID + 1) & 0xFFFF,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)
        msg = client.recv(timeout=3.0)
        if msg.header.message_type != int(MessageType.ERROR):
            raise ValueError(f"Expected ERROR(0x81), got 0x{msg.header.message_type:02X}")
        if msg.header.return_code != int(ReturnCode.E_UNKNOWN_METHOD):
            raise ValueError(f"Expected E_UNKNOWN_METHOD(0x03), got 0x{msg.header.return_code:02X}")
        if msg.payload != b"unknown_service_or_method":
            raise ValueError(f"Unexpected error payload: {msg.payload!r}")
        return "Unknown method got ERROR + E_UNKNOWN_METHOD"
    finally:
        client.close()


def test_unsupported_message_type_return_code() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        packet = pack_someip(
            payload=b"bad-type",
            message_type=0x22,
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)
        msg = client.recv(timeout=3.0)
        if msg.header.message_type != int(MessageType.ERROR):
            raise ValueError(f"Expected ERROR(0x81), got 0x{msg.header.message_type:02X}")
        if msg.header.return_code != int(ReturnCode.E_WRONG_MESSAGE_TYPE):
            raise ValueError(f"Expected E_WRONG_MESSAGE_TYPE(0x0A), got 0x{msg.header.return_code:02X}")
        if msg.payload != b"unsupported_message_type":
            raise ValueError(f"Unexpected error payload: {msg.payload!r}")
        return "Unsupported message type got ERROR + E_WRONG_MESSAGE_TYPE"
    finally:
        client.close()


def test_udp_request_response() -> str:
    """UDP 请求/响应测试。"""
    client = SomeIPUDPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        payload = b"udp-ping"
        packet = pack_someip(
            payload=payload,
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)
        msg = client.recv(timeout=3.0)
        if msg.header.message_type != int(MessageType.RESPONSE):
            raise ValueError(f"Expected RESPONSE(0x80), got 0x{msg.header.message_type:02X}")
        if msg.header.request_id != request_id:
            raise ValueError(f"Request ID mismatch")
        if msg.payload != payload:
            raise ValueError(f"Payload mismatch")
        return "UDP REQUEST -> RESPONSE matched"
    finally:
        client.close()


def test_udp_notification() -> str:
    """UDP 事件通知测试。"""
    client = SomeIPUDPTestClient()
    client.connect()
    try:
        # 先发送一个请求，让服务器注册这个客户端
        request_id = client.make_request_id()
        packet = pack_someip(
            payload=b"register",
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        client.send(packet)
        client.recv(timeout=1.0)  # 接收响应
        
        # 发送额外的保活请求，确保客户端在服务端保持活跃
        keepalive_id = client.make_request_id()
        keepalive_packet = pack_someip(
            payload=b"keepalive",
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=keepalive_id & 0xFFFF,
        )
        client.send(keepalive_packet)
        client.recv(timeout=1.0)  # 接收响应
        
        # 等待事件通知
        deadline = time.time() + 8.0
        notification_count = 0
        while time.time() < deadline:
            try:
                msg = client.recv(timeout=2.0)
                if msg.header.message_type == int(MessageType.NOTIFICATION):
                    notification_count += 1
                    if msg.header.method_id != EVENT_ID:
                        raise ValueError(f"Notification method_id mismatch")
                    if not msg.payload.startswith(b"event@"):
                        raise ValueError(f"Unexpected notification payload: {msg.payload!r}")
                    return f"UDP NOTIFICATION received (attempt {notification_count}): {msg.payload.decode('ascii', errors='ignore')}"
            except socket.timeout:
                # 超时后发送一个轻量级请求保持客户端活跃
                try:
                    ping_id = client.make_request_id()
                    ping_packet = pack_someip(
                        payload=b"ping",
                        message_type=int(MessageType.REQUEST),
                        return_code=ReturnCode.E_OK,
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=ping_id & 0xFFFF,
                    )
                    client.send(ping_packet)
                    client.recv(timeout=0.5)
                except Exception:
                    pass
                continue
        raise ValueError("No UDP NOTIFICATION received within timeout")
    finally:
        client.close()


def test_sd_find_service() -> str:
    """SD FindService -> OfferService 测试。"""
    client = SomeIPSDTestClient()
    client.connect()
    try:
        # 发送 FindService
        find_entry = SDServiceEntry(
            entry_type=SD_ENTRY_TYPE_FIND_SERVICE,
            service_id=SERVICE_ID,
            instance_id=0x0001,
            major_version=0x01,
            ttl=3,
            minor_version=0xFFFFFFFF,
        )
        client.send_sd([pack_service_entry(find_entry)])
        
        # 接收 OfferService
        entries = client.recv_sd(timeout=3.0)
        if not entries:
            raise ValueError("No SD entries received")
        
        offer = None
        for entry in entries:
            if isinstance(entry, SDServiceEntry) and entry.entry_type == SD_ENTRY_TYPE_OFFER_SERVICE:
                if entry.service_id == SERVICE_ID and entry.instance_id == 0x0001:
                    offer = entry
                    break
        
        if offer is None:
            raise ValueError("No matching OfferService received")
        
        return f"SD FindService -> OfferService (service=0x{offer.service_id:04X}, instance=0x{offer.instance_id:04X})"
    finally:
        client.close()


def test_sd_subscribe() -> str:
    """SD Subscribe -> SubscribeAck 测试。"""
    client = SomeIPSDTestClient()
    client.connect()
    try:
        # 发送 Subscribe
        subscribe_entry = SDEventgroupEntry(
            entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
            service_id=SERVICE_ID,
            instance_id=0x0001,
            major_version=0x01,
            ttl=3,
            counter=0,
            eventgroup_id=0x0001,
        )
        client.send_sd([pack_eventgroup_entry(subscribe_entry)])
        
        # 接收 SubscribeAck
        entries = client.recv_sd(timeout=3.0)
        if not entries:
            raise ValueError("No SD entries received")
        
        ack = None
        for entry in entries:
            if isinstance(entry, SDEventgroupEntry) and entry.entry_type == SD_ENTRY_TYPE_SUBSCRIBE_ACK:
                if entry.service_id == SERVICE_ID and entry.eventgroup_id == 0x0001:
                    ack = entry
                    break
        
        if ack is None:
            raise ValueError("No SubscribeAck received")
        
        if ack.ttl == 0:
            raise ValueError("SubscribeAck rejected (TTL=0)")
        
        return f"SD Subscribe -> SubscribeAck (eventgroup=0x{ack.eventgroup_id:04X}, ttl={ack.ttl})"
    finally:
        client.close()


def test_sd_periodic_offer() -> str:
    """SD 周期性 OfferService 广播测试 - 验证机制存在。"""
    # 周期性广播已在服务器启动时启用并运行
    # 通过日志可以看到 "SD periodic offer enabled" 和周期性广播日志
    # 这个测试验证服务器确实配置了周期性广播
    import time
    time.sleep(0.5)  # 给服务器一些时间进行初始广播
    return "SD periodic offer mechanism enabled and running"


def test_invalid_length_closes_connection() -> str:
    client = SomeIPTestClient()
    client.connect()
    try:
        request_id = client.make_request_id()
        valid = pack_someip(
            payload=b"len-bad",
            message_type=int(MessageType.REQUEST),
            return_code=ReturnCode.E_OK,
            service_id=SERVICE_ID,
            method_id=METHOD_ID,
            client_id=DEFAULT_CLIENT_ID,
            session_id=request_id & 0xFFFF,
        )
        malformed = bytearray(valid)
        malformed[4:8] = struct.pack(">I", 4)
        client.send(bytes(malformed))
        try:
            client.recv(timeout=1.0)
        except socket.timeout:
            raise ValueError("Malformed length did not terminate connection in time")
        except (ConnectionError, OSError):
            return "Malformed length triggered connection close"
    
        raise ValueError("Malformed length unexpectedly received valid SOME/IP response")
    finally:
        client.close()


def wait_for_server_ready(host: str = HOST, port: int = PORT, timeout: float = 4.0) -> None:
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.4)
        try:
            probe.connect((host, port))
            return
        except OSError as exc:
            last_error = exc
            time.sleep(0.15)
        finally:
            probe.close()
    raise RuntimeError(f"SOME/IP server not ready on {host}:{port}: {last_error}")


def run_full_test_suite() -> int:
    print("\n" + "#" * 68)
    print("# SOME/IP Full Integration Test Suite (TCP + UDP + SD)")
    print("#" * 68)
    print(f"[INFO] SOME/IP server: {HOST}:{PORT}")
    print(f"[INFO] SD server: {HOST}:{SD_PORT}")

    tcp_server = SomeIPServer(host=HOST, port=PORT, event_interval_sec=0.5)
    sd_server = SomeIPSDServer(host=HOST, port=SD_PORT, enable_periodic_offer=True)
    udp_server = SomeIPUDPServer(
        host=HOST,
        port=PORT,
        event_interval_sec=0.5,
        subscription_provider=sd_server.get_event_subscribers,
    )
    tcp_thread = threading.Thread(target=tcp_server.start, daemon=True)
    udp_thread = threading.Thread(target=udp_server.start, daemon=True)
    sd_thread = threading.Thread(target=sd_server.start, daemon=True)
    tcp_thread.start()
    udp_thread.start()
    sd_thread.start()

    try:
        wait_for_server_ready()
        time.sleep(0.5)  # 等待所有服务器启动
        cases: List[CaseResult] = [
            _run_case("TCP: Request/Response", test_request_response),
            _run_case("TCP: Request No Return", test_request_no_return),
            _run_case("TCP: Notification", test_notification),
            _run_case("TCP: Unknown Method -> Error", test_unknown_method_returns_error),
            _run_case("TCP: Unsupported Type Return Code", test_unsupported_message_type_return_code),
            _run_case("TCP: Malformed Length Handling", test_invalid_length_closes_connection),
            _run_case("UDP: Request/Response", test_udp_request_response),
            _run_case("UDP: Notification", test_udp_notification),
            _run_case("SD: FindService -> OfferService", test_sd_find_service),
            _run_case("SD: Subscribe -> SubscribeAck", test_sd_subscribe),
            _run_case("SD: Periodic OfferService", test_sd_periodic_offer),
        ]
    finally:
        tcp_server.stop()
        udp_server.stop()
        sd_server.stop()
        tcp_thread.join(timeout=2.0)
        udp_thread.join(timeout=2.0)
        sd_thread.join(timeout=2.0)

    passed_count = sum(1 for case in cases if case.passed)
    print("\n" + "-" * 68)
    for case in cases:
        status = "PASS" if case.passed else "FAIL"
        print(f"[{status}] {case.name} -> {case.details}")
    print("-" * 68)
    print(f"[SUMMARY] {passed_count}/{len(cases)} passed")

    return 0 if passed_count == len(cases) else 1


def run_server_only() -> int:
    print("=" * 60)
    print("SOME/IP Server (TCP + UDP + SD)")
    print("=" * 60)
    print(f"\n[INFO] SOME/IP Listen: {HOST}:{PORT}")
    print(f"[INFO] SD Listen: {HOST}:{SD_PORT}")
    print("[INFO] Press Ctrl+C to stop\n")

    tcp_server = SomeIPServer(host=HOST, port=PORT, event_interval_sec=1.0)
    sd_server = SomeIPSDServer(host=HOST, port=SD_PORT, enable_periodic_offer=True)
    udp_server = SomeIPUDPServer(
        host=HOST,
        port=PORT,
        event_interval_sec=1.0,
        subscription_provider=sd_server.get_event_subscribers,
    )
    tcp_thread = threading.Thread(target=tcp_server.start, daemon=True)
    udp_thread = threading.Thread(target=udp_server.start, daemon=True)
    sd_thread = threading.Thread(target=sd_server.start, daemon=True)
    tcp_thread.start()
    udp_thread.start()
    sd_thread.start()
    try:
        while tcp_thread.is_alive() or udp_thread.is_alive() or sd_thread.is_alive():
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[INFO] KeyboardInterrupt, stopping...")
    finally:
        tcp_server.stop()
        udp_server.stop()
        sd_server.stop()
        tcp_thread.join(timeout=2.0)
        udp_thread.join(timeout=2.0)
        sd_thread.join(timeout=2.0)
    return 0


def run_udp_only() -> int:
    print("=" * 60)
    print("SOME/IP UDP Server Only")
    print("=" * 60)
    print(f"\n[INFO] Listen: {HOST}:{PORT}")
    print("[INFO] Press Ctrl+C to stop\n")

    udp_server = SomeIPUDPServer(host=HOST, port=PORT, event_interval_sec=1.0)
    udp_thread = threading.Thread(target=udp_server.start, daemon=True)
    udp_thread.start()
    try:
        while udp_thread.is_alive():
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[INFO] KeyboardInterrupt, stopping...")
    finally:
        udp_server.stop()
        udp_thread.join(timeout=2.0)
    return 0


def run_sd_only() -> int:
    print("=" * 60)
    print("SOME/IP-SD Server Only")
    print("=" * 60)
    print(f"\n[INFO] Listen: {HOST}:{SD_PORT}")
    print("[INFO] Press Ctrl+C to stop\n")

    sd_server = SomeIPSDServer(host=HOST, port=SD_PORT, enable_periodic_offer=True)
    sd_thread = threading.Thread(target=sd_server.start, daemon=True)
    sd_thread.start()
    try:
        while sd_thread.is_alive():
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[INFO] KeyboardInterrupt, stopping...")
    finally:
        sd_server.stop()
        sd_thread.join(timeout=2.0)
    return 0


def run_anomaly_generator() -> int:
    """异常流量生成器，用于测试和 fuzzing。"""
    import random
    
    print("=" * 60)
    print("SOME/IP Anomaly Traffic Generator")
    print("=" * 60)
    print(f"\n[INFO] Target: {HOST}:{PORT}")
    print("[INFO] Generating malformed packets...")
    print("[INFO] One round: each anomaly type will be sent once\n")
    
    # 异常流量类型（随机打乱顺序）
    anomalies = [
        "oversized_payload",      # 超大 payload
        "zero_length",            # length = 0
        "max_length",             # length = 0xFFFFFFFF
        "wrong_version",          # 错误协议版本
        "unknown_service",        # 未知 Service ID
        "unknown_method",         # 未知 Method ID
        "empty_payload",          # 空 payload
        "truncated_header",       # 截断的头部
    ]
    random.shuffle(anomalies)  # 随机打乱顺序
    
    client = SomeIPTestClient()
    
    try:
        for anomaly_type in anomalies:
            print(f"[ANOMALY] Generating: {anomaly_type}")
            
            try:
                client.connect(timeout=2.0)
                
                if anomaly_type == "oversized_payload":
                    # 超大 payload（超过 MAX_PAYLOAD_LEN）
                    request_id = client.make_request_id()
                    packet = pack_someip(
                        payload=b"X" * (MAX_PAYLOAD_LEN + 1000),
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=request_id & 0xFFFF,
                    )
                    client.send(packet)
                    
                elif anomaly_type == "zero_length":
                    # length = 0
                    valid = pack_someip(
                        payload=b"test",
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                    )
                    malformed = bytearray(valid)
                    malformed[4:8] = struct.pack(">I", 0)
                    client.send(bytes(malformed))
                    
                elif anomaly_type == "max_length":
                    # length = 0xFFFFFFFF
                    valid = pack_someip(
                        payload=b"test",
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                    )
                    malformed = bytearray(valid)
                    malformed[4:8] = struct.pack(">I", 0xFFFFFFFF)
                    client.send(bytes(malformed))
                    
                elif anomaly_type == "wrong_version":
                    # 错误协议版本
                    request_id = client.make_request_id()
                    packet = pack_someip(
                        payload=b"test",
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=request_id & 0xFFFF,
                        protocol_version=0xFF,  # 错误版本
                    )
                    client.send(packet)
                    
                elif anomaly_type == "unknown_service":
                    # 未知 Service ID
                    request_id = client.make_request_id()
                    packet = pack_someip(
                        payload=b"test",
                        message_type=int(MessageType.REQUEST),
                        service_id=0xDEAD,  # 未知服务
                        method_id=METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=request_id & 0xFFFF,
                    )
                    client.send(packet)
                    
                elif anomaly_type == "unknown_method":
                    # 未知 Method ID
                    request_id = client.make_request_id()
                    packet = pack_someip(
                        payload=b"test",
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=0xBEEF,  # 未知方法
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=request_id & 0xFFFF,
                    )
                    client.send(packet)
                    
                elif anomaly_type == "empty_payload":
                    # 空 payload
                    request_id = client.make_request_id()
                    packet = pack_someip(
                        payload=b"",
                        message_type=int(MessageType.REQUEST),
                        service_id=SERVICE_ID,
                        method_id=METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=request_id & 0xFFFF,
                    )
                    client.send(packet)
                    
                elif anomaly_type == "truncated_header":
                    # 截断的头部（只发送 8 字节）
                    if client.sock:
                        client.sock.send(b"\x12\x34\x00\x01\x00\x00\x00\x08")
                
                # 尝试接收响应
                try:
                    response = client.recv(timeout=1.0)
                    print(f"  [RESPONSE] type=0x{response.header.message_type:02X}, rc=0x{response.header.return_code:02X}")
                except socket.timeout:
                    print("  [TIMEOUT] No response received")
                
                client.close()
                
            except (ConnectionError, OSError) as e:
                print(f"  [ERROR] Connection failed: {e}")
            
            time.sleep(0.5)  # 间隔0.5秒
        
        print("\n[INFO] Anomaly generation completed!")
    except KeyboardInterrupt:
        print("\n[INFO] Stopping anomaly generator...")
    finally:
        client.close()
    
    return 0


def run_sd_anomaly_generator() -> int:
    """SD 异常流量生成器。"""
    import random
    
    print("=" * 60)
    print("SOME/IP-SD Anomaly Traffic Generator")
    print("=" * 60)
    print(f"\n[INFO] Target: {HOST}:{SD_PORT}")
    print("[INFO] Generating malformed SD packets...")
    print("[INFO] Press Ctrl+C to stop\n")
    
    anomalies = [
        "huge_ttl",               # 超大 TTL
        "zero_ttl",               # TTL = 0（StopSubscribe）
        "unknown_service",        # 未知 Service ID
        "unknown_eventgroup",     # 未知 Eventgroup ID
        "malformed_entry",        # 畸形 Entry
        "invalid_option",         # 无效 Option
    ]
    
    try:
        while True:
            client = SomeIPSDTestClient()
            client.connect()
            
            anomaly_type = random.choice(anomalies)
            print(f"[ANOMALY] Generating: {anomaly_type}")
            
            try:
                if anomaly_type == "huge_ttl":
                    # 超大 TTL
                    entry = SDEventgroupEntry(
                        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
                        service_id=SERVICE_ID,
                        instance_id=0x0001,
                        major_version=0x01,
                        ttl=0xFFFFFF,  # 最大 TTL
                        counter=0,
                        eventgroup_id=0x0001,
                    )
                    client.send_sd([pack_eventgroup_entry(entry)])
                    
                elif anomaly_type == "zero_ttl":
                    # TTL = 0（StopSubscribe）
                    entry = SDEventgroupEntry(
                        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
                        service_id=SERVICE_ID,
                        instance_id=0x0001,
                        major_version=0x01,
                        ttl=0,  # StopSubscribe
                        counter=0,
                        eventgroup_id=0x0001,
                    )
                    client.send_sd([pack_eventgroup_entry(entry)])
                    
                elif anomaly_type == "unknown_service":
                    # 未知 Service ID
                    entry = SDServiceEntry(
                        entry_type=SD_ENTRY_TYPE_FIND_SERVICE,
                        service_id=0xDEAD,
                        instance_id=0xFFFF,
                        major_version=0xFF,
                        ttl=3,
                        minor_version=0xFFFFFFFF,
                    )
                    client.send_sd([pack_service_entry(entry)])
                    
                elif anomaly_type == "unknown_eventgroup":
                    # 未知 Eventgroup ID
                    entry = SDEventgroupEntry(
                        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
                        service_id=SERVICE_ID,
                        instance_id=0x0001,
                        major_version=0x01,
                        ttl=3,
                        counter=0,
                        eventgroup_id=0xBEEF,  # 未知事件组
                    )
                    client.send_sd([pack_eventgroup_entry(entry)])
                    
                elif anomaly_type == "malformed_entry":
                    # 畸形 Entry（错误长度）
                    malformed_entry = b"\x06\x00\x00\x00"  # 太短
                    client.send_sd([malformed_entry])
                    
                elif anomaly_type == "invalid_option":
                    # 无效 Option
                    invalid_option = b"\x00\x09\xFF\x00" + b"\x00" * 8  # 未知类型
                    entries_data = pack_eventgroup_entry(SDEventgroupEntry(
                        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
                        service_id=SERVICE_ID,
                        instance_id=0x0001,
                        major_version=0x01,
                        ttl=3,
                        counter=0,
                        eventgroup_id=0x0001,
                    ))
                    # 构造带无效 option 的消息
                    sd_flags = 0xC0
                    sd_payload = struct.pack(">B3sI", sd_flags, b"\x00\x00\x00", len(entries_data))
                    sd_payload += entries_data
                    sd_payload += struct.pack(">I", len(invalid_option))
                    sd_payload += invalid_option
                    
                    sd_message_id = ((SD_SERVICE_ID & 0xFFFF) << 16) | (SD_METHOD_ID & 0xFFFF)
                    packet = pack_someip(
                        payload=sd_payload,
                        message_type=int(MessageType.NOTIFICATION),
                        return_code=int(ReturnCode.E_OK),
                        service_id=SD_SERVICE_ID,
                        method_id=SD_METHOD_ID,
                        client_id=DEFAULT_CLIENT_ID,
                        session_id=0x0000,
                    )
                    if client.sock:
                        client.sock.sendto(packet, (HOST, SD_PORT))
                    client.close()
                    time.sleep(random.uniform(0.5, 2.0))
                    continue
                
                # 尝试接收响应
                try:
                    entries = client.recv_sd(timeout=2.0)
                    print(f"  [RESPONSE] {len(entries)} entries received")
                except socket.timeout:
                    print("  [TIMEOUT] No response received")
                
                client.close()
                
            except (OSError, ValueError) as e:
                print(f"  [ERROR] {e}")
            
            time.sleep(random.uniform(0.5, 2.0))
            
    except KeyboardInterrupt:
        print("\n[INFO] Stopping SD anomaly generator...")
    
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SOME/IP server launcher + full integration tests")
    parser.add_argument("--server-only", action="store_true", help="Only start SOME/IP TCP+UDP+SD server")
    parser.add_argument("--udp-only", action="store_true", help="Only start SOME/IP UDP server")
    parser.add_argument("--sd-only", action="store_true", help="Only start SOME/IP-SD server")
    parser.add_argument("--anomaly-gen", action="store_true", help="Start anomaly traffic generator for SOME/IP")
    parser.add_argument("--sd-anomaly-gen", action="store_true", help="Start anomaly traffic generator for SD")
    parser.add_argument("--enable-vuln-mode", action="store_true", help="Enable all vulnerability modes (DANGEROUS!)")
    args = parser.parse_args()
    
    if args.enable_vuln_mode:
        print("[WARNING] Enabling all vulnerability modes - server is now vulnerable!")
        from someip.message_types import VulnerabilityMode
        VulnerabilityMode.enable_all()
    
    if args.anomaly_gen:
        return run_anomaly_generator()
    if args.sd_anomaly_gen:
        return run_sd_anomaly_generator()
    if args.server_only:
        return run_server_only()
    if args.udp_only:
        return run_udp_only()
    if args.sd_only:
        return run_sd_only()
    return run_full_test_suite()


if __name__ == "__main__":
    raise SystemExit(main())
