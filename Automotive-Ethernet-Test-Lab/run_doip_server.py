"""
DoIP 一键联调测试脚本。

默认行为：
- 自动启动 DoIP 服务端
- 执行 6 个核心联调测试
- 打印汇总并返回退出码（全通过为 0）

可选行为：
- --server-only: 仅启动服务端（兼容原脚本用法）
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Tuple

from doip import DoIPServer
from doip.client import recv_doip_tcp
from doip.protocol import PayloadType


HOST = "127.0.0.1"
PORT = 13400
ENTITY_ADDRESS = 0x0E80


@dataclass
class CaseResult:
    name: str
    passed: bool
    details: str


class DoIPTestClient:
    """最小 TCP 客户端：发送 DoIP 报文并接收一帧响应。"""

    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None

    def connect(self, timeout: float = 3.0) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((self.host, self.port))
        self.sock.settimeout(None)

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def send_and_recv(self, payload_type: int, payload: bytes = b"", timeout: float = 3.0):
        if self.sock is None:
            raise RuntimeError("Client is not connected")
        header = struct.pack("!BBHI", 0x02, 0xFD, payload_type, len(payload))
        self.sock.sendall(header + payload)
        previous_timeout = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            return recv_doip_tcp(self.sock)
        finally:
            self.sock.settimeout(previous_timeout)


def _parse_ra_response(payload: bytes) -> Tuple[int, int, int]:
    if len(payload) < 5:
        raise ValueError(f"Routing activation response too short: {len(payload)}")
    tester_addr, entity_addr, response_code = struct.unpack("!HHB", payload[:5])
    return tester_addr, entity_addr, response_code


def _run_case(name: str, fn: Callable[[], str]) -> CaseResult:
    try:
        details = fn()
        return CaseResult(name=name, passed=True, details=details)
    except Exception as exc:
        return CaseResult(name=name, passed=False, details=str(exc))


def test_routing_activation_success() -> str:
    client = DoIPTestClient()
    client.connect()
    try:
        payload = struct.pack("!HB4s", 0x0E01, 0x00, b"\x00\x00\x00\x00")
        response = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if response.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected payload type: 0x{response.payload_type:04X}")
        tester_addr, entity_addr, code = _parse_ra_response(response.payload)
        if code != 0x10:
            raise ValueError(f"Expected code 0x10, got 0x{code:02X}")
        return f"SA=0x{tester_addr:04X}, Entity=0x{entity_addr:04X}, Code=0x{code:02X}"
    finally:
        client.close()


def test_routing_activation_invalid_sa() -> str:
    client = DoIPTestClient()
    client.connect()
    try:
        payload = struct.pack("!HB4s", 0x0000, 0x00, b"\x00\x00\x00\x00")
        response = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if response.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected payload type: 0x{response.payload_type:04X}")
        _, _, code = _parse_ra_response(response.payload)
        if code != 0x00:
            raise ValueError(f"Expected code 0x00, got 0x{code:02X}")
        return "Invalid SA correctly rejected with code 0x00"
    finally:
        client.close()


def test_routing_activation_duplicate() -> str:
    client = DoIPTestClient()
    client.connect()
    try:
        payload = struct.pack("!HB4s", 0x0E02, 0x00, b"\x00\x00\x00\x00")
        first = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if first.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected first response type: 0x{first.payload_type:04X}")
        _, _, first_code = _parse_ra_response(first.payload)
        if first_code != 0x10:
            raise ValueError(f"First activation should succeed with 0x10, got 0x{first_code:02X}")
        second = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if second.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected second response type: 0x{second.payload_type:04X}")
        _, _, second_code = _parse_ra_response(second.payload)
        if second_code != 0x03:
            raise ValueError(f"Duplicate activation should be 0x03, got 0x{second_code:02X}")
        return "First 0x10, second 0x03"
    finally:
        client.close()


def test_routing_activation_sa_active_other_connection() -> str:
    client1 = DoIPTestClient()
    client2 = DoIPTestClient()
    try:
        client1.connect()
        client2.connect()

        payload = struct.pack("!HB4s", 0x0E05, 0x00, b"\x00\x00\x00\x00")
        first = client1.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if first.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected first response type: 0x{first.payload_type:04X}")
        _, _, first_code = _parse_ra_response(first.payload)
        if first_code != 0x10:
            raise ValueError(f"First activation should succeed with 0x10, got 0x{first_code:02X}")

        second = client2.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        if second.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected second response type: 0x{second.payload_type:04X}")
        _, _, second_code = _parse_ra_response(second.payload)
        if second_code != 0x02:
            raise ValueError(f"SA active on other connection should be 0x02, got 0x{second_code:02X}")
        return "First 0x10, second connection 0x02"
    finally:
        client1.close()
        client2.close()


def test_alive_check() -> str:
    client = DoIPTestClient()
    client.connect()
    try:
        ra_payload = struct.pack("!HB4s", 0x0E03, 0x00, b"\x00\x00\x00\x00")
        _ = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, ra_payload)
        response = client.send_and_recv(PayloadType.ALIVE_CHECK_REQUEST, b"")
        if response.payload_type != PayloadType.ALIVE_CHECK_RESPONSE:
            raise ValueError(f"Unexpected alive response type: 0x{response.payload_type:04X}")
        if len(response.payload) < 2:
            raise ValueError(f"Alive payload too short: {len(response.payload)}")
        source_addr = struct.unpack("!H", response.payload[:2])[0]
        if source_addr != ENTITY_ADDRESS:
            raise ValueError(f"Alive source should be 0x{ENTITY_ADDRESS:04X}, got 0x{source_addr:04X}")
        return f"Alive response source address=0x{source_addr:04X}"
    finally:
        client.close()


def test_diagnostic_message() -> str:
    client = DoIPTestClient()
    client.connect()
    try:
        source_address = 0x0E04
        ra_payload = struct.pack("!HB4s", source_address, 0x00, b"\x00\x00\x00\x00")
        _ = client.send_and_recv(PayloadType.ROUTING_ACTIVATION_REQUEST, ra_payload)

        diag_payload = struct.pack("!HH", source_address, 0x1234) + b"\x10\x01"
        response = client.send_and_recv(PayloadType.DIAGNOSTIC_MESSAGE, diag_payload)
        if response.payload_type != PayloadType.DIAGNOSTIC_MESSAGE_ACK:
            raise ValueError(f"Unexpected diagnostic response type: 0x{response.payload_type:04X}")
        if len(response.payload) < 5:
            raise ValueError(f"Diagnostic ACK payload too short: {len(response.payload)}")
        src, tgt, ack_code = struct.unpack("!HHB", response.payload[:5])
        if src != ENTITY_ADDRESS:
            raise ValueError(f"ACK source should be 0x{ENTITY_ADDRESS:04X}, got 0x{src:04X}")
        if tgt != source_address:
            raise ValueError(f"ACK target should be 0x{source_address:04X}, got 0x{tgt:04X}")
        if ack_code != 0x00:
            raise ValueError(f"ACK code should be 0x00, got 0x{ack_code:02X}")
        return f"ACK SA=0x{src:04X}, TA=0x{tgt:04X}, code=0x{ack_code:02X}"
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
            probe.close()
            return
        except OSError as exc:
            last_error = exc
            time.sleep(0.15)
        finally:
            try:
                probe.close()
            except OSError:
                pass
    raise RuntimeError(f"DoIP server not ready on {host}:{port}: {last_error}")


def run_full_test_suite() -> int:
    print("\n" + "#" * 68)
    print("# DoIP Full Integration Test Suite")
    print("#" * 68)
    print(f"[INFO] Target server: {HOST}:{PORT}, Entity=0x{ENTITY_ADDRESS:04X}")

    server = DoIPServer(host=HOST, port=PORT, entity_address=ENTITY_ADDRESS)
    server_thread = threading.Thread(target=server.start, daemon=True)
    server_thread.start()

    try:
        wait_for_server_ready()
        cases: List[CaseResult] = [
            _run_case("Routing Activation Success", test_routing_activation_success),
            _run_case("Routing Activation Invalid SA", test_routing_activation_invalid_sa),
            _run_case("Routing Activation Duplicate", test_routing_activation_duplicate),
            _run_case("Routing Activation SA Active On Other Connection", test_routing_activation_sa_active_other_connection),
            _run_case("Alive Check", test_alive_check),
            _run_case("Diagnostic Message ACK", test_diagnostic_message),
        ]
    finally:
        server.stop()
        server_thread.join(timeout=2.0)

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
    print("DoIP Server - 车载以太网诊断协议服务端")
    print("=" * 60)
    print("\n配置信息:")
    print(f"  - 监听地址: {HOST}")
    print(f"  - 监听端口: {PORT}")
    print(f"  - Entity地址: 0x{ENTITY_ADDRESS:04X}")
    print("\n按 Ctrl+C 停止服务端\n")
    print("=" * 60)

    server = DoIPServer(host=HOST, port=PORT, entity_address=ENTITY_ADDRESS)
    server_thread = threading.Thread(target=server.start, daemon=True)
    server_thread.start()
    try:
        while server_thread.is_alive():
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[INFO] KeyboardInterrupt，closing...")
    finally:
        server.stop()
        server_thread.join(timeout=2.0)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="DoIP server launcher + full integration tests")
    parser.add_argument("--server-only", action="store_true", help="Only start server (legacy mode)")
    args = parser.parse_args()
    if args.server_only:
        return run_server_only()
    return run_full_test_suite()


if __name__ == "__main__":
    raise SystemExit(main())
