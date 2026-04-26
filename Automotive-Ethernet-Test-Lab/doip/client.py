import errno
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Optional

from .protocol import DoIPHeader, PayloadType
from .payloads import DiagnosticMessagePayload


@dataclass
class DoIPMessage:
    """单个 DoIP 报文的解码结果。"""

    payload_type: int
    payload: bytes


def pack_doip(payload_type: int, payload: bytes = b"") -> bytes:
    """按 DoIP 固定头格式打包报文。"""
    payload = payload or b""
    return DoIPHeader.pack(payload_type, len(payload)) + payload


def unpack_doip(data: bytes) -> DoIPMessage:
    """解包单帧 DoIP 报文并返回类型与载荷。"""
    if len(data) < DoIPHeader.HEADER_SIZE:
        raise ValueError(f"Data too short for DoIP header: {len(data)}")

    header = DoIPHeader.unpack(data[:DoIPHeader.HEADER_SIZE])
    if header is None:
        raise ValueError("Invalid DoIP header")

    expected = DoIPHeader.HEADER_SIZE + header["payload_length"]
    if len(data) < expected:
        raise ValueError(f"Data too short for DoIP payload: expected {expected}, got {len(data)}")

    payload = data[DoIPHeader.HEADER_SIZE:expected]
    return DoIPMessage(header["payload_type"], payload)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """从阻塞套接字精确读取 n 字节，连接关闭则抛错。"""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed while receiving data")
        buf.extend(chunk)
    return bytes(buf)


def recv_doip_tcp(sock: socket.socket) -> DoIPMessage:
    """从 TCP 接收一帧完整 DoIP（头+载荷）。"""
    header_bytes = recv_exact(sock, DoIPHeader.HEADER_SIZE)
    header = DoIPHeader.unpack(header_bytes)
    if header is None:
        raise ValueError("Invalid DoIP header")
    payload_len = header["payload_length"]
    payload = recv_exact(sock, payload_len) if payload_len > 0 else b""
    return DoIPMessage(header["payload_type"], payload)

class DoIPClient:
    """简化版 DoIP 客户端，包含发现、路由激活、诊断与保活。"""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 13400,
        source_address: int = 0x0E01,
        discovery_retries: int = 2,
        tcp_retries: int = 2,
        retry_interval: float = 0.5,
    ):
        """初始化目标地址、源地址和重试策略。"""
        self.host = host
        self.port = port
        self.source_address = source_address & 0xFFFF
        self.discovery_retries = max(1, discovery_retries)
        self.tcp_retries = max(1, tcp_retries)
        self.retry_interval = max(0.0, retry_interval)
        self.tcp_sock: Optional[socket.socket] = None
        self._alive_thread: Optional[threading.Thread] = None
        self._stop_flag = threading.Event()
        self._closing = False
        self._alive_interval_sec = 2.0
        self._alive_timeout_sec = 5.0

    @staticmethod
    def _hint_for_exception(exc: Exception) -> str:
        """将常见套接字异常映射为排查提示。"""
        text = str(exc)
        win_errno = getattr(exc, "winerror", None)
        if win_errno == 10054 or "10054" in text:
            return (
                "对端主动断开连接(WinError 10054)。优先检查: "
                "DoIP版本/反版本、Routing Activation参数、SA/TA合法性、目标IP/端口与VLAN策略。"
            )
        err_no = getattr(exc, "errno", None)
        if err_no in (errno.ECONNRESET,):
            return "连接被对端复位(ECONNRESET)。请检查对端状态与报文合法性。"
        return ""

    def discovery(self, use_eid: bool = False, timeout: float = 5.0, eid: Optional[bytes] = None) -> Optional[DoIPMessage]:
        """
        发送 UDP 发现请求（0x0001 或 0x0002），等待 0x0004 响应。
        """
        payload_type = (
            PayloadType.VEHICLE_IDENTIFICATION_REQUEST_WITH_EID
            if use_eid
            else PayloadType.VEHICLE_IDENTIFICATION_REQUEST
        )
        payload = b""
        if use_eid:
            payload = (eid or b"\x00" * 6)[:6]

        req = pack_doip(payload_type, payload)

        for attempt in range(1, self.discovery_retries + 1):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                print(
                    f"[DISCOVERY_SEND] attempt={attempt}/{self.discovery_retries}, "
                    f"to={self.host}:{self.port}, payload_type=0x{payload_type:04X}, raw={req.hex()}"
                )
                s.sendto(req, (self.host, self.port))

                try:
                    data, addr = s.recvfrom(4096)
                    msg = unpack_doip(data)
                    print(
                        f"[DISCOVERY_RECV] from={addr}, type=0x{msg.payload_type:04X}, "
                        f"payload={msg.payload.hex()}"
                    )
                    if msg.payload_type == PayloadType.VEHICLE_ANNOUNCEMENT:
                        return msg
                    print("[DISCOVERY_RECV] unexpected payload type, continue")
                except socket.timeout:
                    print(f"[DISCOVERY_RECV] timeout({timeout}s), no response")
                except Exception as e:
                    print(f"[DISCOVERY_RECV] exception: {e}")
                    hint = self._hint_for_exception(e)
                    if hint:
                        print(f"[HINT] {hint}")

            if attempt < self.discovery_retries and self.retry_interval > 0:
                time.sleep(self.retry_interval)

        return None

    def connect_tcp(self, timeout: float = 5.0) -> None:
        """带重试连接 TCP，并保存已连接套接字。"""
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.tcp_retries + 1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout)
                print(f"[TCP_CONNECT] attempt={attempt}/{self.tcp_retries}, target={self.host}:{self.port}")
                sock.connect((self.host, self.port))
                sock.settimeout(None)  # 连接成功后切回阻塞模式
                self.tcp_sock = sock
                print(f"[TCP_CONNECTED] {self.host}:{self.port}")
                return
            except Exception as e:
                last_exc = e
                print(f"[TCP_CONNECT] failed: {e}")
                hint = self._hint_for_exception(e)
                if hint:
                    print(f"[HINT] {hint}")
                try:
                    sock.close()
                except Exception:
                    pass
                if attempt < self.tcp_retries and self.retry_interval > 0:
                    time.sleep(self.retry_interval)

        assert last_exc is not None
        raise last_exc

    def routing_activation(
        self,
        activation_type: int = 0x00,
        reserved: bytes = b"\x00\x00\x00\x00",
        include_reserved_byte: bool = False,
    ) -> DoIPMessage:
        """
        发送 Routing Activation 请求，并等待 0x0006 响应。

        默认采用与 Scapy 对齐的 7 字节 payload 布局；
        若需旧版 8 字节布局，设置 include_reserved_byte=True。
        """
        if self.tcp_sock is None:
            raise RuntimeError("TCP connection not established")

        if len(reserved) != 4:
            raise ValueError("Reserved field must be 4 bytes")

        if include_reserved_byte:
            payload = struct.pack(">HBB4s", self.source_address, activation_type & 0xFF, 0x00, reserved)
        else:
            payload = struct.pack(">HB4s", self.source_address, activation_type & 0xFF, reserved)
        req = pack_doip(PayloadType.ROUTING_ACTIVATION_REQUEST, payload)
        print(
            f"[RA_SEND] sa=0x{self.source_address:04X}, activation_type=0x{activation_type & 0xFF:02X}, "
            f"reserved={reserved.hex()}, include_reserved_byte={include_reserved_byte}, raw={req.hex()}"
        )
        self.tcp_sock.sendall(req)

        resp = recv_doip_tcp(self.tcp_sock)
        print(f"[RA_RECV] type=0x{resp.payload_type:04X}, payload={resp.payload.hex()}")

        if resp.payload_type != PayloadType.ROUTING_ACTIVATION_RESPONSE:
            raise ValueError(f"Unexpected payload type: 0x{resp.payload_type:04X}")
        return resp

    def alive_check(self, timeout: float = 5.0) -> DoIPMessage:
        """主动发起 Alive Check Request(0x0007) 并等待服务端响应(0x0008)。"""
        if self.tcp_sock is None:
            raise RuntimeError("TCP connection not established")

        request = pack_doip(PayloadType.ALIVE_CHECK_REQUEST, b"")
        self.tcp_sock.sendall(request)
        previous_timeout = self.tcp_sock.gettimeout()
        self.tcp_sock.settimeout(timeout)
        try:
            response = recv_doip_tcp(self.tcp_sock)
        finally:
            self.tcp_sock.settimeout(previous_timeout)

        if response.payload_type != PayloadType.ALIVE_CHECK_RESPONSE:
            raise ValueError(f"Unexpected alive check response: 0x{response.payload_type:04X}")
        if len(response.payload) < 2:
            raise ValueError("Alive check response payload too short")
        entity_address = struct.unpack("!H", response.payload[:2])[0]
        print(f"[ALIVE] Alive Check OK, entity=0x{entity_address:04X}")
        return response

    def diagnostic_message(
        self,
        target_address: int = 0x1234,
        user_data: bytes = b"\x10\x01",
        timeout: float = 5.0,
    ) -> DoIPMessage:
        """发送一次 Diagnostic Message(0x8001)，并等待 ACK/NACK。"""
        if self.tcp_sock is None:
            raise RuntimeError("TCP connection not established")

        request = DiagnosticMessagePayload.create_message(
            self.source_address,
            target_address & 0xFFFF,
            bytes(user_data),
        )
        print(
            f"[DIAG_SEND] sa=0x{self.source_address:04X}, ta=0x{target_address & 0xFFFF:04X}, "
            f"user_data={bytes(user_data).hex()}, raw={request.hex()}"
        )
        self.tcp_sock.sendall(request)

        previous_timeout = self.tcp_sock.gettimeout()
        self.tcp_sock.settimeout(timeout)
        try:
            response = recv_doip_tcp(self.tcp_sock)
        finally:
            self.tcp_sock.settimeout(previous_timeout)

        if response.payload_type not in (
            PayloadType.DIAGNOSTIC_MESSAGE_ACK,
            PayloadType.DIAGNOSTIC_MESSAGE_NACK,
        ):
            raise ValueError(f"Unexpected diagnostic response: 0x{response.payload_type:04X}")
        if len(response.payload) < 5:
            raise ValueError("Diagnostic response payload too short")

        source_address, target_address, code = struct.unpack("!HHB", response.payload[:5])
        response_name = (
            "ACK"
            if response.payload_type == PayloadType.DIAGNOSTIC_MESSAGE_ACK
            else "NACK"
        )
        print(
            f"[DIAG_RECV] {response_name}, sa=0x{source_address:04X}, "
            f"ta=0x{target_address:04X}, code=0x{code:02X}, payload={response.payload.hex()}"
        )
        return response

    def _alive_loop(self):
        """
        后台保活循环（客户端主动发 0x0007，匹配当前服务端能力）。
        """
        print("[ALIVE] Alive check thread started")
        while not self._stop_flag.is_set():
            try:
                self.alive_check(timeout=self._alive_timeout_sec)
                self._stop_flag.wait(self._alive_interval_sec)
            except Exception as e:
                if not self._stop_flag.is_set() and not self._closing:
                    print(f"[ALIVE] Exception in alive loop: {e}")
                break
        print("[ALIVE] Alive check thread exiting")

    def start_alive_listener(self, interval_sec: float = 2.0, timeout: float = 5.0):
        """
        启动后台保活线程（幂等）。
        """
        if self.tcp_sock is None:
            raise RuntimeError("TCP connection not established")
        if self._alive_thread and self._alive_thread.is_alive():
            return
        self._alive_interval_sec = max(0.2, interval_sec)
        self._alive_timeout_sec = max(0.2, timeout)
        self._stop_flag.clear()
        self._alive_thread = threading.Thread(target=self._alive_loop, daemon=True)
        self._alive_thread.start()

    def close(self):
        """安全停止保活线程并关闭 TCP 套接字。"""
        self._closing = True
        self._stop_flag.set()

        # 若保活线程阻塞在 recv，先 shutdown 以唤醒线程退出。
        if self.tcp_sock:
            try:
                self.tcp_sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

        # 先 join 线程再关闭套接字，避免解释器退出阶段发生竞争。
        if self._alive_thread and self._alive_thread.is_alive():
            self._alive_thread.join(timeout=2.0)

        if self.tcp_sock:
            try:
                self.tcp_sock.close()
            except Exception:
                pass
            self.tcp_sock = None
        print("[CLIENT] closed")

def main():
    """手动调试入口：串行执行 Discovery、RA、Alive Check、Diagnostic Message。"""
    client = DoIPClient(host="127.0.0.1", port=13400, source_address=0x0E01)
    try:
        print("[MAIN] Step1: discovery")
        ann = client.discovery(use_eid=False)
        if ann is None:
            print("[MAIN] discovery no valid vehicle announcement, continue to TCP (manual target mode)")

        print("[MAIN] Step2: connect tcp")
        client.connect_tcp()

        print("[MAIN] Step3: routing activation")
        ra_resp = client.routing_activation()
        print(f"[MAIN] RA OK, payload={ra_resp.payload.hex()}")

        print("[MAIN] Step4: active alive check")
        alive_resp = client.alive_check(timeout=5.0)
        print(f"[MAIN] Alive OK, payload={alive_resp.payload.hex()}")

        print("[MAIN] Step5: send diagnostic message")
        diag_resp = client.diagnostic_message(target_address=0x1234, user_data=b'\x10\x01', timeout=5.0)
        print(f"[MAIN] Diagnostic response OK, type=0x{diag_resp.payload_type:04X}, payload={diag_resp.payload.hex()}")

        print("[MAIN] Step6: start alive keepalive")
        client.start_alive_listener(interval_sec=2.0, timeout=5.0)

        print("[MAIN] client running, Ctrl+C to stop")
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("[MAIN] Keyboard interrupt received, exiting...")
    except Exception as e:
        print(f"[MAIN] Exception: {e}")
        hint = DoIPClient._hint_for_exception(e)
        if hint:
            print(f"[MAIN] Hint: {hint}")
    finally:
        client.close()

if __name__ == "__main__":
    main()
