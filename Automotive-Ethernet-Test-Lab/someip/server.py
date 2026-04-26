import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Set, Tuple

try:
    from someip.event_push import EventPushWorker
    from someip.message_types import (
        MessageType,
        ReturnCode,
        SERVICE_ID,
        METHOD_ID,
        EVENT_ID,
        SOMEIP_PORT,
        PROTOCOL_VERSION,
        INTERFACE_VERSION,
        VulnerabilityMode,
    )
    from someip.protocol import pack_someip_with_ids, recv_someip_tcp, unpack_someip
except ModuleNotFoundError:
    from event_push import EventPushWorker  # type: ignore
    from message_types import MessageType, ReturnCode, SERVICE_ID, METHOD_ID, EVENT_ID, SOMEIP_PORT, PROTOCOL_VERSION, INTERFACE_VERSION, VulnerabilityMode  # type: ignore
    from protocol import pack_someip_with_ids, recv_someip_tcp, unpack_someip  # type: ignore


class SomeIPServer:
    """ SOME/IP TCP 服务端，支持 RPC 与事件推送。"""

    CLIENT_RECV_TIMEOUT = 30.0  # 客户端接收超时（秒），防止不完整报文阻塞线程
    MAX_CLIENTS = 100  # 最大客户端连接数，防止 DoS 攻击

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = SOMEIP_PORT,
        event_interval_sec: float = 1.0,
    ):
        """初始化监听地址、客户端集合与事件推送器。"""
        self.host = host
        self.port = port
        self.event_interval_sec = max(0.1, event_interval_sec)
        self._stop_event = threading.Event()
        self._server_sock: Optional[socket.socket] = None
        self._clients: Set[socket.socket] = set()
        self._clients_lock = threading.Lock()
        self._event_worker = EventPushWorker(self._broadcast_notification, self.event_interval_sec)
        self._handlers: Dict[Tuple[int, int], Callable[[int, bytes], "SomeIPServer.DispatchResult"]] = {}
        self.register_handler(SERVICE_ID, METHOD_ID, self._default_echo_handler)

    def register_handler(
        self,
        service_id: int,
        method_id: int,
        handler: Callable[[int, bytes], "SomeIPServer.DispatchResult"],
    ) -> None:
        """按 service_id/method_id 注册请求处理器。"""
        self._handlers[(service_id & 0xFFFF, method_id & 0xFFFF)] = handler

    @dataclass(frozen=True)
    class DispatchResult:
        should_respond: bool
        response_message_type: int
        return_code: int
        payload: bytes
        log_level: str
        summary: str

    def _default_echo_handler(self, message_type: int, payload: bytes) -> "SomeIPServer.DispatchResult":
        """默认处理器：REQUEST 回显，REQUEST_NO_RETURN 仅记录处理。"""
        if message_type == int(MessageType.REQUEST):
            return self.DispatchResult(
                should_respond=True,
                response_message_type=int(MessageType.RESPONSE),
                return_code=int(ReturnCode.E_OK),
                payload=payload,
                log_level="INFO",
                summary="echo_response",
            )
        if message_type == int(MessageType.REQUEST_NO_RETURN):
            return self.DispatchResult(
                should_respond=False,
                response_message_type=int(MessageType.RESPONSE),
                return_code=int(ReturnCode.E_OK),
                payload=b"",
                log_level="INFO",
                summary="request_no_return_handled",
            )
        return self.DispatchResult(
            should_respond=True,
            response_message_type=int(MessageType.ERROR),
            return_code=int(ReturnCode.E_NOT_OK),
            payload=b"unsupported_message_type",
            log_level="ERROR",
            summary="unsupported_message_type",
        )

    # 服务端仅处理客户端发来的请求类型
    _VALID_INCOMING_TYPES = frozenset({
        int(MessageType.REQUEST),
        int(MessageType.REQUEST_NO_RETURN),
    })

    def _dispatch_request(
        self, service_id: int, method_id: int, message_type: int, payload: bytes
    ) -> "SomeIPServer.DispatchResult":
        # 入口校验：仅接受 REQUEST / REQUEST_NO_RETURN
        if message_type not in self._VALID_INCOMING_TYPES:
            return self.DispatchResult(
                should_respond=True,
                response_message_type=int(MessageType.ERROR),
                return_code=int(ReturnCode.E_WRONG_MESSAGE_TYPE),
                payload=b"unsupported_message_type",
                log_level="ERROR",
                summary="unsupported_message_type",
            )

        key = (service_id & 0xFFFF, method_id & 0xFFFF)
        handler = self._handlers.get(key)

        if handler is None:
            if message_type == int(MessageType.REQUEST):
                return self.DispatchResult(
                    should_respond=True,
                    response_message_type=int(MessageType.ERROR),
                    return_code=int(ReturnCode.E_UNKNOWN_METHOD),
                    payload=b"unknown_service_or_method",
                    log_level="ERROR",
                    summary="unknown_service_or_method",
                )
            # REQUEST_NO_RETURN：不需要回复
            return self.DispatchResult(
                should_respond=False,
                response_message_type=int(MessageType.ERROR),
                return_code=int(ReturnCode.E_UNKNOWN_METHOD),
                payload=b"",
                log_level="ERROR",
                summary="unknown_service_or_method_no_return",
            )

        return handler(message_type, payload)

    def start(self) -> None:
        """启动监听循环，并为每个客户端创建处理线程。"""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(8)
        self._server_sock.settimeout(0.5)
        print(f"[INFO] SOME/IP server listening on {self.host}:{self.port}")
        self._event_worker.start()

        try:
            while not self._stop_event.is_set():
                try:
                    conn, addr = self._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    print(f"[ERROR] Accept failed: {exc}")
                    continue
                with self._clients_lock:
                    if len(self._clients) >= self.MAX_CLIENTS:
                        print(f"[WARN] Max clients ({self.MAX_CLIENTS}) reached, rejected {addr}")
                        try:
                            conn.close()
                        except Exception:
                            pass
                        continue
                    self._clients.add(conn)
                print(f"[INFO] Client connected: {addr} (clients: {len(self._clients)}/{self.MAX_CLIENTS})")
                threading.Thread(target=self._client_loop, args=(conn, addr), daemon=True).start()
        finally:
            self.stop()

    def _client_loop(self, conn: socket.socket, addr) -> None:
        """处理单个客户端连接，直到断开或服务停止。"""
        conn.settimeout(self.CLIENT_RECV_TIMEOUT)
        try:
            while not self._stop_event.is_set():
                try:
                    message = recv_someip_tcp(conn)
                except socket.timeout:
                    continue  # 超时后重新检查 _stop_event，不断开连接
                hdr = message.header
                print(
                    "[INFO] RECV "
                    f"addr={addr}, service=0x{hdr.service_id:04X}, method=0x{hdr.method_id:04X}, "
                    f"type=0x{hdr.message_type:02X}, req=0x{hdr.request_id:08X}, payload={message.payload.hex()}"
                )
                # 协议版本校验（支持漏洞模式绕过）
                if hdr.protocol_version != PROTOCOL_VERSION:
                    if VulnerabilityMode.IGNORE_PROTOCOL_VERSION:
                        if VulnerabilityMode.ENABLE_FUZZ_LOG:
                            print(f"[FUZZ] Ignoring protocol version mismatch: {hdr.protocol_version}")
                    else:
                        print(
                            f"[ERROR] Protocol version mismatch from {addr}: "
                            f"expected 0x{PROTOCOL_VERSION:02X}, got 0x{hdr.protocol_version:02X}"
                        )
                        response = pack_someip_with_ids(
                            payload=b"wrong_protocol_version",
                            message_id=hdr.message_id,
                            request_id=hdr.request_id,
                            message_type=int(MessageType.ERROR),
                            return_code=int(ReturnCode.E_WRONG_PROTOCOL_VERSION),
                        )
                        conn.sendall(response)
                        continue

                # 接口版本校验（支持漏洞模式绕过）
                if hdr.interface_version != INTERFACE_VERSION:
                    if VulnerabilityMode.IGNORE_INTERFACE_VERSION:
                        if VulnerabilityMode.ENABLE_FUZZ_LOG:
                            print(f"[FUZZ] Ignoring interface version mismatch: {hdr.interface_version}")
                    else:
                        print(
                            f"[ERROR] Interface version mismatch from {addr}: "
                            f"expected 0x{INTERFACE_VERSION:02X}, got 0x{hdr.interface_version:02X}"
                        )
                        response = pack_someip_with_ids(
                            payload=b"wrong_interface_version",
                            message_id=hdr.message_id,
                            request_id=hdr.request_id,
                            message_type=int(MessageType.ERROR),
                            return_code=int(ReturnCode.E_WRONG_INTERFACE_VERSION),
                        )
                        conn.sendall(response)
                        continue
                result = self._dispatch_request(hdr.service_id, hdr.method_id, hdr.message_type, message.payload)
                if result.should_respond:
                    response = pack_someip_with_ids(
                        payload=result.payload,
                        message_id=hdr.message_id,
                        request_id=hdr.request_id,
                        message_type=result.response_message_type,
                        return_code=result.return_code,
                    )
                    conn.sendall(response)
                print(
                    f"[{result.log_level}] RESULT "
                    f"addr={addr}, req=0x{hdr.request_id:08X}, service=0x{hdr.service_id:04X}, "
                    f"method=0x{hdr.method_id:04X}, incoming_type=0x{hdr.message_type:02X}, "
                    f"responded={'yes' if result.should_respond else 'no'}, "
                    f"outgoing_type=0x{result.response_message_type:02X}, "
                    f"rc=0x{int(result.return_code) & 0xFF:02X}, outcome={result.summary}"
                )
        except Exception as exc:
            if not self._stop_event.is_set():
                if self._is_expected_disconnect(exc):
                    print(f"[INFO] Client {addr} closed connection")
                else:
                    print(f"[ERROR] Client {addr} loop ended: {exc}")
        finally:
            with self._clients_lock:
                if conn in self._clients:
                    self._clients.remove(conn)
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
            print(f"[INFO] Client disconnected: {addr}")

    @staticmethod
    def _is_expected_disconnect(exc: Exception) -> bool:
        """判断异常是否为预期的客户端断开。"""
        # 首先检查异常类型
        if isinstance(exc, (ConnectionError, ConnectionResetError,
                           ConnectionAbortedError, BrokenPipeError, OSError)):
            # 对于 OSError，进一步检查错误码
            if isinstance(exc, OSError):
                # Windows: 10053, 10054; Linux: ECONNRESET, EPIPE
                if hasattr(exc, 'winerror') and exc.winerror in (10053, 10054):
                    return True
                if hasattr(exc, 'errno') and exc.errno in (104, 32):  # ECONNRESET, EPIPE
                    return True
            else:
                return True

        # 后备方案：字符串匹配
        text = str(exc).lower()
        return any(keyword in text for keyword in [
            "socket closed", "connection reset",
            "forcibly closed", "broken pipe",
            "连接", "关闭"  # 中文消息
        ])

    def _broadcast_notification(self) -> None:
        """向当前所有在线客户端广播 Notification 消息。"""
        with self._clients_lock:
            clients = list(self._clients)
            if not clients:
                return

            payload = f"event@{int(time.time())}".encode("ascii")
            packet = pack_someip_with_ids(
                payload=payload,
                message_id=((SERVICE_ID & 0xFFFF) << 16) | (EVENT_ID & 0xFFFF),
                request_id=0x00000000,
                message_type=int(MessageType.NOTIFICATION),
                return_code=ReturnCode.E_OK,
            )

            dead_clients = []
            for conn in clients:
                try:
                    conn.sendall(packet)
                except (ConnectionError, OSError):
                    dead_clients.append(conn)

            # 在锁内清理断开连接的客户端，避免竞态条件
            for conn in dead_clients:
                if conn in self._clients:
                    self._clients.remove(conn)
                try:
                    conn.close()
                except OSError:
                    pass

            if dead_clients:
                print(f"[INFO] Removed {len(dead_clients)} disconnected client(s) during notification")
            print(f"[INFO] Notification sent to {len(clients) - len(dead_clients)} client(s)")

    def stop(self) -> None:
        """停止服务、事件线程，并关闭全部客户端连接。"""
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        self._event_worker.stop()
        with self._clients_lock:
            clients = list(self._clients)
            self._clients.clear()
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        print("[INFO] SOME/IP server stopped")


class SomeIPUDPServer:
    """SOME/IP UDP 服务端，支持无连接的请求/响应交互与事件推送。"""

    MAX_DGRAM = 65535
    CLIENT_TIMEOUT_SEC = 300.0  # 增加到 5 分钟，防止过早清理

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = SOMEIP_PORT,
        event_interval_sec: float = 1.0,
        subscription_provider: Optional[Callable[[int, int, int], list[Tuple[str, int]]]] = None,
        service_instance_id: int = 0x0001,
        eventgroup_id: int = 0x0001,
    ):
        self.host = host
        self.port = port
        self.event_interval_sec = max(0.1, event_interval_sec)
        self.subscription_provider = subscription_provider
        self.service_instance_id = service_instance_id
        self.eventgroup_id = eventgroup_id
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._handlers: Dict[Tuple[int, int], Callable[[int, bytes], SomeIPServer.DispatchResult]] = {}
        self._clients: Dict[Tuple[str, int], float] = {}  # addr -> last_seen_timestamp
        self._clients_lock = threading.Lock()
        self._event_worker = EventPushWorker(self._broadcast_notification, self.event_interval_sec)
        self.register_handler(SERVICE_ID, METHOD_ID, self._default_echo_handler)

    def register_handler(
        self,
        service_id: int,
        method_id: int,
        handler: Callable[[int, bytes], SomeIPServer.DispatchResult],
    ) -> None:
        self._handlers[(service_id & 0xFFFF, method_id & 0xFFFF)] = handler

    def _default_echo_handler(self, message_type: int, payload: bytes) -> SomeIPServer.DispatchResult:
        if message_type == int(MessageType.REQUEST):
            return SomeIPServer.DispatchResult(
                should_respond=True,
                response_message_type=int(MessageType.RESPONSE),
                return_code=int(ReturnCode.E_OK),
                payload=payload,
                log_level="INFO",
                summary="udp_echo_response",
            )
        if message_type == int(MessageType.REQUEST_NO_RETURN):
            return SomeIPServer.DispatchResult(
                should_respond=False,
                response_message_type=int(MessageType.RESPONSE),
                return_code=int(ReturnCode.E_OK),
                payload=b"",
                log_level="INFO",
                summary="udp_request_no_return",
            )
        return SomeIPServer.DispatchResult(
            should_respond=True,
            response_message_type=int(MessageType.ERROR),
            return_code=int(ReturnCode.E_WRONG_MESSAGE_TYPE),
            payload=b"unsupported_message_type",
            log_level="ERROR",
            summary="udp_unsupported_type",
        )

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.5)
        print(f"[INFO] SOME/IP UDP server listening on {self.host}:{self.port}")
        self._event_worker.start()

        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = self._sock.recvfrom(self.MAX_DGRAM)
                except socket.timeout:
                    self._cleanup_stale_clients()
                    continue
                except ConnectionResetError:
                    # Windows 特有：客户端关闭后继续接收可能触发此异常
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    raise
                self._handle_datagram(data, addr)
        finally:
            self.stop()

    def _handle_datagram(self, data: bytes, addr) -> None:
        # 注册客户端（更新最后活跃时间）
        with self._clients_lock:
            self._clients[addr] = time.time()

        try:
            message = unpack_someip(data)
        except ValueError as exc:
            print(f"[ERROR] UDP malformed packet from {addr}: {exc}")
            return

        hdr = message.header
        print(
            f"[INFO] UDP RECV addr={addr}, service=0x{hdr.service_id:04X}, "
            f"method=0x{hdr.method_id:04X}, type=0x{hdr.message_type:02X}, "
            f"req=0x{hdr.request_id:08X}"
        )

        # 协议版本校验
        if hdr.protocol_version != PROTOCOL_VERSION:
            response = pack_someip_with_ids(
                payload=b"wrong_protocol_version",
                message_id=hdr.message_id,
                request_id=hdr.request_id,
                message_type=int(MessageType.ERROR),
                return_code=int(ReturnCode.E_WRONG_PROTOCOL_VERSION),
            )
            self._sock.sendto(response, addr)
            return
        if hdr.interface_version != INTERFACE_VERSION:
            response = pack_someip_with_ids(
                payload=b"wrong_interface_version",
                message_id=hdr.message_id,
                request_id=hdr.request_id,
                message_type=int(MessageType.ERROR),
                return_code=int(ReturnCode.E_WRONG_INTERFACE_VERSION),
            )
            self._sock.sendto(response, addr)
            return

        key = (hdr.service_id & 0xFFFF, hdr.method_id & 0xFFFF)
        handler = self._handlers.get(key)
        if handler is None:
            if hdr.message_type == int(MessageType.REQUEST):
                response = pack_someip_with_ids(
                    payload=b"unknown_service_or_method",
                    message_id=hdr.message_id,
                    request_id=hdr.request_id,
                    message_type=int(MessageType.ERROR),
                    return_code=int(ReturnCode.E_UNKNOWN_METHOD),
                )
                self._sock.sendto(response, addr)
            return

        result = handler(hdr.message_type, message.payload)
        if result.should_respond:
            response = pack_someip_with_ids(
                payload=result.payload,
                message_id=hdr.message_id,
                request_id=hdr.request_id,
                message_type=result.response_message_type,
                return_code=result.return_code,
            )
            self._sock.sendto(response, addr)
        print(
            f"[{result.log_level}] UDP RESULT addr={addr}, outcome={result.summary}"
        )

    def _cleanup_stale_clients(self) -> None:
        """清理超时的客户端地址。"""
        now = time.time()
        with self._clients_lock:
            # 使用更宽松的超时条件（2倍）
            stale = [addr for addr, last_seen in self._clients.items()
                     if now - last_seen > self.CLIENT_TIMEOUT_SEC * 2]
            for addr in stale:
                del self._clients[addr]
            if stale:
                print(f"[INFO] UDP cleaned up {len(stale)} stale client(s)")

    def _broadcast_notification(self) -> None:
        """向当前所有活跃的 UDP 客户端广播 Notification 消息。"""
        clients = []
        if self.subscription_provider is not None:
            subscribed_clients = self.subscription_provider(SERVICE_ID, self.service_instance_id, self.eventgroup_id)
            clients.extend(subscribed_clients)
        
        # 如果没有订阅者或没有subscription_provider，也发送给所有活跃UDP客户端
        if not clients:
            with self._clients_lock:
                clients = list(self._clients.keys())
        
        if not clients:
            return

        payload = f"event@{int(time.time())}".encode("ascii")
        packet = pack_someip_with_ids(
            payload=payload,
            message_id=((SERVICE_ID & 0xFFFF) << 16) | (EVENT_ID & 0xFFFF),
            request_id=0x00000000,
            message_type=int(MessageType.NOTIFICATION),
            return_code=ReturnCode.E_OK,
        )

        failed_clients = []
        for addr in clients:
            try:
                self._sock.sendto(packet, addr)
            except Exception as exc:
                print(f"[ERROR] UDP notification send failed to {addr}: {exc}")
                failed_clients.append(addr)

        # 清理失败的客户端（一次性操作）
        if failed_clients and self.subscription_provider is None:
            with self._clients_lock:
                for addr in failed_clients:
                    self._clients.pop(addr, None)
            print(f"[INFO] UDP removed {len(failed_clients)} failed client(s) during notification")

        if clients:
            print(f"[INFO] UDP notification sent to {len(clients) - len(failed_clients)} client(s)")

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        self._event_worker.stop()
        with self._clients_lock:
            self._clients.clear()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        print("[INFO] SOME/IP UDP server stopped")


def main() -> None:
    """手动调试入口：同时启动 TCP 与 UDP SOME/IP 服务。"""
    tcp_server = SomeIPServer(host="127.0.0.1", port=SOMEIP_PORT, event_interval_sec=1.0)
    udp_server = SomeIPUDPServer(host="127.0.0.1", port=SOMEIP_PORT)

    tcp_thread = threading.Thread(target=tcp_server.start, daemon=True)
    udp_thread = threading.Thread(target=udp_server.start, daemon=True)
    tcp_thread.start()
    udp_thread.start()

    try:
        while tcp_thread.is_alive() or udp_thread.is_alive():
            time.sleep(0.3)
    except KeyboardInterrupt:
        print("[INFO] Keyboard interrupt, stopping servers...")
    finally:
        tcp_server.stop()
        udp_server.stop()
        tcp_thread.join(timeout=2.0)
        udp_thread.join(timeout=2.0)


if __name__ == "__main__":
    main()
