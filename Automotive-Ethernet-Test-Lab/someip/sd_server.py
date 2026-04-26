"""
SOME/IP-SD 网络服务端。

基于 UDP 监听 SD 报文（FindService / Subscribe 等），
维护服务注册表并返回 OfferService / SubscribeAck。
可作为 fuzzing 测试的 SD 目标。
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Set, Tuple

from someip import options

try:
    from someip.message_types import (
        EVENT_ID,
        INTERFACE_VERSION,
        PROTOCOL_VERSION,
        SOMEIP_PORT,
        SOMEIP_SD_PORT,
        SD_SERVICE_ID,
        SD_METHOD_ID,
        SD_ENTRY_LEN,
        SD_ENTRY_TYPE_FIND_SERVICE,
        SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE,
        SD_ENTRY_TYPE_SUBSCRIBE_ACK,
        SD_OPTION_HEADER_LEN,
        SD_OPTION_TYPE_IPV4_ENDPOINT,
        SD_FLAG_UNICAST_REBOOT,
        L4_PROTOCOL_UDP,
        MessageType,
        ReturnCode,
        SERVICE_ID,
        VulnerabilityMode,
    )
    from someip.protocol import (
        MAX_PAYLOAD_LEN,
        SOMEIP_HEADER_FMT,
        SOMEIP_HEADER_LEN,
        SomeIPHeader,
        pack_someip_with_ids,
    )
    from someip.entries import (
        parse_service_entry,
        parse_eventgroup_entry,
        pack_service_entry,
        pack_eventgroup_entry,
        SDServiceEntry,
        SDEventgroupEntry,
    )
    from someip.options import (
        SDIPv4EndpointOption,
        make_ipv4_endpoint_option,
        pack_options,
        parse_ipv4_endpoint_option,
    )
except ModuleNotFoundError:
    from message_types import (  # type: ignore
        EVENT_ID, INTERFACE_VERSION, PROTOCOL_VERSION, SOMEIP_PORT, SOMEIP_SD_PORT,
        SD_SERVICE_ID, SD_METHOD_ID, SD_ENTRY_LEN,
        SD_ENTRY_TYPE_FIND_SERVICE, SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE, SD_ENTRY_TYPE_SUBSCRIBE_ACK,
        SD_OPTION_HEADER_LEN, SD_OPTION_TYPE_IPV4_ENDPOINT,
        SD_FLAG_UNICAST_REBOOT,
        L4_PROTOCOL_UDP,
        MessageType, ReturnCode, SERVICE_ID, VulnerabilityMode,
    )
    from protocol import (  # type: ignore
        MAX_PAYLOAD_LEN, SOMEIP_HEADER_FMT, SOMEIP_HEADER_LEN,
        SomeIPHeader, pack_someip_with_ids,
    )
    from entries import (  # type: ignore
        parse_service_entry, parse_eventgroup_entry,
        pack_service_entry, pack_eventgroup_entry,
        SDServiceEntry, SDEventgroupEntry,
    )
    from options import (  # type: ignore
        SDIPv4EndpointOption, make_ipv4_endpoint_option, pack_options, parse_ipv4_endpoint_option,
    )


# SD 报文头部：Flags(1) + Reserved(3) + Entries Length(4)
_SD_HEADER_FMT = ">B3sI"
_SD_HEADER_LEN = struct.calcsize(_SD_HEADER_FMT)


@dataclass
class ServiceRecord:
    """已注册的服务信息。"""

    service_id: int
    instance_id: int
    major_version: int
    minor_version: int
    ttl: int
    registered_at: float = field(default_factory=time.time)


@dataclass
class SubscriptionRecord:
    """已订阅的事件组信息。"""

    service_id: int
    instance_id: int
    eventgroup_id: int
    subscriber_addr: Tuple[str, int]
    ttl: int
    subscribed_at: float = field(default_factory=time.time)


class SomeIPSDServer:
    """SOME/IP-SD UDP 服务端，用于服务发现与订阅管理。"""

    MAX_DGRAM = 65535
    INITIAL_DELAY_MS = 0  # Initial Wait Phase 延迟（毫秒）
    INITIAL_REPETITIONS = 3  # Initial Phase 重复次数
    INITIAL_INTERVAL_MS = 100  # Initial Phase 间隔（毫秒）
    CYCLIC_OFFER_INTERVAL_SEC = 2.0  # Repetition Phase 周期（秒）
    CLIENT_TIMEOUT_SEC = 10.0  # 客户端超时时间
    MAX_SUBSCRIPTIONS = 1000  # 最大订阅数量，防止资源耗尽 DoS 攻击

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = SOMEIP_SD_PORT,
        enable_periodic_offer: bool = True,
        service_endpoint_ip: Optional[str] = None,
        service_endpoint_port: int = SOMEIP_PORT,
        service_endpoint_l4_protocol: int = L4_PROTOCOL_UDP,
    ):
        self.host = host
        self.port = port
        self.enable_periodic_offer = enable_periodic_offer
        self.service_endpoint_ip = service_endpoint_ip
        self.service_endpoint_port = service_endpoint_port
        self.service_endpoint_l4_protocol = service_endpoint_l4_protocol
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._services: Dict[Tuple[int, int], ServiceRecord] = {}
        self._service_eventgroups: Dict[Tuple[int, int], Set[int]] = {}
        self._subscriptions: Dict[Tuple[int, int, int, Tuple[str, int]], SubscriptionRecord] = {}
        self._clients: Dict[Tuple[str, int], float] = {}
        self._lock = threading.Lock()
        self._offer_thread: Optional[threading.Thread] = None
        # 默认注册一个示例服务
        self.register_service(SERVICE_ID, 0x0001, major_version=0x01, minor_version=0x01, ttl=0xFFFFFF)

    def register_service(
        self,
        service_id: int,
        instance_id: int,
        major_version: int = 0x01,
        minor_version: int = 0x01,
        ttl: int = 3,
        eventgroup_ids: Optional[Iterable[int]] = None,
    ) -> None:
        normalized_eventgroups = {
            (eventgroup_id & 0xFFFF)
            for eventgroup_id in (eventgroup_ids if eventgroup_ids is not None else (0x0001,))
        }
        with self._lock:
            self._services[(service_id, instance_id)] = ServiceRecord(
                service_id=service_id,
                instance_id=instance_id,
                major_version=major_version,
                minor_version=minor_version,
                ttl=ttl,
            )
            self._service_eventgroups[(service_id, instance_id)] = normalized_eventgroups

    def _resolve_service_endpoint_ip(self) -> str:
        endpoint_ip = self.service_endpoint_ip or self.host
        if endpoint_ip in ("0.0.0.0", "", "::"):
            return "127.0.0.1"
        return endpoint_ip

    def _build_offer_endpoint_option(self) -> SDIPv4EndpointOption:
        return make_ipv4_endpoint_option(
            ipv4=self._resolve_service_endpoint_ip(),
            port=self.service_endpoint_port,
            protocol=self.service_endpoint_l4_protocol,
        )

    def _build_offer_service_entry(self, svc: ServiceRecord) -> SDServiceEntry:
        return SDServiceEntry(
            entry_type=SD_ENTRY_TYPE_OFFER_SERVICE,
            service_id=svc.service_id,
            instance_id=svc.instance_id,
            major_version=svc.major_version,
            ttl=svc.ttl,
            minor_version=svc.minor_version,
            index_first_option_run=0,
            index_second_option_run=0,
            num_options_1=1,
            num_options_2=0,
        )

    def _build_sd_payload(self, entry_blobs: list[bytes]) -> bytes:
        entries_data = b"".join(entry_blobs)
        options_data = b""
        has_offer = any(
            blob and len(blob) >= 1 and blob[0] == SD_ENTRY_TYPE_OFFER_SERVICE
            for blob in entry_blobs
        )
        if has_offer:
            options_data = pack_options([self._build_offer_endpoint_option()])
        return (
            struct.pack(_SD_HEADER_FMT, SD_FLAG_UNICAST_REBOOT, b"\x00\x00\x00", len(entries_data))
            + entries_data
            + struct.pack(">I", len(options_data))
            + options_data
        )

    def _resolve_subscription_endpoint(
        self,
        entry: SDEventgroupEntry,
        addr: Tuple[str, int],
        options: list[SDIPv4EndpointOption],
    ) -> Tuple[str, int]:
        if options and entry.index_first_option_run < len(options):
            endpoint = options[entry.index_first_option_run]
            endpoint_ip = endpoint.ipv4 if endpoint.ipv4 != "0.0.0.0" else addr[0]
            return endpoint_ip, endpoint.port
        return addr[0], addr[1]

    def _cleanup_expired_subscriptions_locked(self, now: float | None = None) -> None:
        current = time.time() if now is None else now
        expired = [
            key for key, sub in self._subscriptions.items()
            if current - sub.subscribed_at > sub.ttl and sub.ttl != 0xFFFFFF
        ]
        for key in expired:
            del self._subscriptions[key]

    def get_event_subscribers(
        self,
        service_id: int,
        instance_id: int,
        eventgroup_id: int,
    ) -> list[Tuple[str, int]]:
        with self._lock:
            self._cleanup_expired_subscriptions_locked()
            subscribers = [
                sub.subscriber_addr
                for sub in self._subscriptions.values()
                if sub.service_id == service_id
                and sub.instance_id == instance_id
                and sub.eventgroup_id == eventgroup_id
            ]
        return list(dict.fromkeys(subscribers))

    def _is_valid_eventgroup_locked(self, service_key: Tuple[int, int], eventgroup_id: int) -> bool:
        valid_eventgroups = self._service_eventgroups.get(service_key, set())
        return (eventgroup_id & 0xFFFF) in valid_eventgroups

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.5)
        print(f"[INFO] SOME/IP-SD server listening on {self.host}:{self.port}")
        
        if self.enable_periodic_offer:
            self._offer_thread = threading.Thread(target=self._periodic_offer_loop, daemon=True)
            self._offer_thread.start()

        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = self._sock.recvfrom(self.MAX_DGRAM)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    # Windows 上客户端强制关闭连接时会发生
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue
                self._handle_datagram(data, addr)
        finally:
            self.stop()

    def _handle_datagram(self, data: bytes, addr) -> None:
        with self._lock:
            self._clients[addr] = time.time()
        
        if len(data) < SOMEIP_HEADER_LEN:
            print(f"[ERROR] SD packet too short from {addr}: {len(data)} bytes")
            return

        values = struct.unpack(SOMEIP_HEADER_FMT, data[:SOMEIP_HEADER_LEN])
        hdr = SomeIPHeader(*values)

        if hdr.service_id != SD_SERVICE_ID or hdr.method_id != SD_METHOD_ID:
            print(
                f"[ERROR] SD unexpected message_id from {addr}: "
                f"service=0x{hdr.service_id:04X}, method=0x{hdr.method_id:04X}"
            )
            return

        if hdr.protocol_version != PROTOCOL_VERSION:
            print(f"[ERROR] SD wrong protocol version from {addr}: 0x{hdr.protocol_version:02X}")
            return

        payload = data[SOMEIP_HEADER_LEN:]
        self._parse_sd_payload(payload, hdr, addr)

    def _parse_sd_payload(self, payload: bytes, hdr: SomeIPHeader, addr) -> None:
        if len(payload) < _SD_HEADER_LEN:
            print(f"[ERROR] SD payload too short from {addr}: {len(payload)} bytes")
            return

        flags, _reserved, entries_length = struct.unpack(_SD_HEADER_FMT, payload[:_SD_HEADER_LEN])
        
        offset = _SD_HEADER_LEN
        entries_end = offset + entries_length

        if entries_end > len(payload):
            print(f"[ERROR] SD entries_length exceeds payload from {addr}")
            return

        options_offset = entries_end
        if options_offset + 4 > len(payload):
            print(f"[ERROR] SD payload missing options_length from {addr}")
            return
        
        options_length = struct.unpack(">I", payload[options_offset:options_offset + 4])[0]
        options_data_start = options_offset + 4
        options_data_end = options_data_start + options_length
        
        if options_data_end > len(payload):
            print(f"[ERROR] SD options_length exceeds payload from {addr}")
            return
        
        options = self._parse_options(payload[options_data_start:options_data_end], addr)
        
        print(
            f"[INFO] SD RECV addr={addr}, flags=0x{flags:02X}, "
            f"entries_length={entries_length}, options_count={len(options)}"
        )

        response_entries: list[bytes] = []

        while offset + SD_ENTRY_LEN <= entries_end:
            entry_data = payload[offset : offset + SD_ENTRY_LEN]
            entry_type = entry_data[0]
            offset += SD_ENTRY_LEN

            try:
                if entry_type in (SD_ENTRY_TYPE_FIND_SERVICE, SD_ENTRY_TYPE_OFFER_SERVICE):
                    entry = parse_service_entry(entry_data)
                    response_entries.extend(self._handle_service_entry(entry, addr, options))
                elif entry_type in (SD_ENTRY_TYPE_SUBSCRIBE, SD_ENTRY_TYPE_SUBSCRIBE_ACK):
                    entry = parse_eventgroup_entry(entry_data)
                    response_entries.extend(self._handle_eventgroup_entry(entry, addr, options))
                else:
                    print(f"[ERROR] SD unknown entry type 0x{entry_type:02X} from {addr}")
            except ValueError as exc:
                print(f"[ERROR] SD entry parse error from {addr}: {exc}")

        if response_entries:
            self._send_sd_response(response_entries, hdr, addr)

    def _parse_options(self, options_data: bytes, addr) -> list[SDIPv4EndpointOption]:
        options = []
        offset = 0
    
        while offset < len(options_data):
            if offset + SD_OPTION_HEADER_LEN > len(options_data):
                print(f"[ERROR] SD incomplete option header from {addr} at offset {offset}")
                break
        
            length_field = struct.unpack(">H", options_data[offset:offset + 2])[0]
            option_type = options_data[offset + 2]
        
            if length_field < 2:
                print(f"[ERROR] SD invalid option length field {length_field} from {addr}")
                break
        
            option_total_size = 3 + length_field
        
            if offset + option_total_size > len(options_data):
                print(f"[ERROR] SD option length {option_total_size} exceeds data from {addr}")
                break
        
            option_data = options_data[offset:offset + option_total_size]
        
            try:
                if option_type == SD_OPTION_TYPE_IPV4_ENDPOINT:
                    option = parse_ipv4_endpoint_option(option_data)
                    options.append(option)
            except (ValueError, struct.error) as exc:
                print(f"[ERROR] SD option parse error from {addr}: {exc}")
        
            offset += option_total_size
    
        return options

    def _handle_service_entry(self, entry: SDServiceEntry, addr, options: list[SDIPv4EndpointOption]) -> list[bytes]:
        if entry.entry_type == SD_ENTRY_TYPE_FIND_SERVICE:
            print(
                f"[INFO] SD FindService from {addr}: "
                f"service=0x{entry.service_id:04X}, instance=0x{entry.instance_id:04X}"
            )
            responses = []
            with self._lock:
                for key, svc in self._services.items():
                    sid, iid = key
                    if (entry.service_id == 0xFFFF or entry.service_id == sid) and \
                       (entry.instance_id == 0xFFFF or entry.instance_id == iid):
                        offer = self._build_offer_service_entry(svc)
                        responses.append(pack_service_entry(offer))
            if not responses:
                print(f"[INFO] SD no matching service for FindService from {addr}")
            return responses

        if entry.entry_type == SD_ENTRY_TYPE_OFFER_SERVICE:
            print(
                f"[INFO] SD OfferService from {addr}: "
                f"service=0x{entry.service_id:04X}, instance=0x{entry.instance_id:04X}, "
                f"ttl={entry.ttl}"
            )
            return []

        return []

    def _handle_eventgroup_entry(self, entry: SDEventgroupEntry, addr, options: list[SDIPv4EndpointOption]) -> list[bytes]:
        try:
            if entry.entry_type == SD_ENTRY_TYPE_SUBSCRIBE:
                # 处理 StopSubscribe (TTL = 0)
                if entry.ttl == 0:
                    return self._handle_stop_subscribe(entry, addr)
                
                print(
                    f"[INFO] SD Subscribe from {addr}: "
                    f"service=0x{entry.service_id:04X}, instance=0x{entry.instance_id:04X}, "
                    f"eventgroup=0x{entry.eventgroup_id:04X}, ttl={entry.ttl}"
                )
                
                subscriber_addr = self._resolve_subscription_endpoint(entry, addr, options)
                print(f"[INFO] SD subscriber endpoint: {subscriber_addr[0]}:{subscriber_addr[1]}")
                
                service_key = (entry.service_id, entry.instance_id)
                subscription_key = (entry.service_id, entry.instance_id, entry.eventgroup_id, subscriber_addr)
                
                with self._lock:
                    if service_key not in self._services:
                        if VulnerabilityMode.IGNORE_SERVICE_EXISTENCE:
                            if VulnerabilityMode.ENABLE_FUZZ_LOG:
                                print(f"[FUZZ] Ignoring service existence check for {service_key}")
                        else:
                            print(f"[ERROR] SD Subscribe for unknown service from {addr}")
                            nack = SDEventgroupEntry(
                                entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
                                service_id=entry.service_id,
                                instance_id=entry.instance_id,
                                major_version=entry.major_version,
                                ttl=0,
                                counter=entry.counter,
                                eventgroup_id=entry.eventgroup_id,
                            )
                            return [pack_eventgroup_entry(nack)]

                    if not self._is_valid_eventgroup_locked(service_key, entry.eventgroup_id):
                        print(
                            f"[ERROR] SD Subscribe for unknown eventgroup from {addr}: "
                            f"service=0x{entry.service_id:04X}, instance=0x{entry.instance_id:04X}, "
                            f"eventgroup=0x{entry.eventgroup_id:04X}"
                        )
                        nack = SDEventgroupEntry(
                            entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
                            service_id=entry.service_id,
                            instance_id=entry.instance_id,
                            major_version=entry.major_version,
                            ttl=0,
                            counter=entry.counter,
                            eventgroup_id=entry.eventgroup_id,
                        )
                        return [pack_eventgroup_entry(nack)]

                    if len(self._subscriptions) >= self.MAX_SUBSCRIPTIONS:
                        if VulnerabilityMode.NO_SUBSCRIBE_LIMIT:
                            if VulnerabilityMode.ENABLE_FUZZ_LOG:
                                print(f"[FUZZ] Ignoring subscription limit: {len(self._subscriptions)}/{self.MAX_SUBSCRIPTIONS}")
                        else:
                            print(f"[ERROR] SD Subscribe rejected: subscription limit reached ({self.MAX_SUBSCRIPTIONS})")
                            nack = SDEventgroupEntry(
                                entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
                                service_id=entry.service_id,
                                instance_id=entry.instance_id,
                                major_version=entry.major_version,
                                ttl=0,
                                counter=entry.counter,
                                eventgroup_id=entry.eventgroup_id,
                            )
                            return [pack_eventgroup_entry(nack)]

                    self._subscriptions[subscription_key] = SubscriptionRecord(
                        service_id=entry.service_id,
                        instance_id=entry.instance_id,
                        eventgroup_id=entry.eventgroup_id,
                        subscriber_addr=subscriber_addr,
                        ttl=entry.ttl,
                    )
                    print(f"[INFO] SD Subscription recorded: {subscription_key}, total subscriptions: {len(self._subscriptions)}")

                ack = SDEventgroupEntry(
                    entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
                    service_id=entry.service_id,
                    instance_id=entry.instance_id,
                    major_version=entry.major_version,
                    ttl=entry.ttl,
                    counter=entry.counter,
                    eventgroup_id=entry.eventgroup_id,
                )
                return [pack_eventgroup_entry(ack)]

            return []
        except Exception as e:
            print(f"[ERROR] SD handle_eventgroup_entry exception: {e}")
            import traceback
            traceback.print_exc()
            return []

    def _handle_stop_subscribe(self, entry: SDEventgroupEntry, addr) -> list[bytes]:
        """处理 StopSubscribe 请求（TTL = 0）。"""
        print(
            f"[INFO] SD StopSubscribe from {addr}: "
            f"service=0x{entry.service_id:04X}, instance=0x{entry.instance_id:04X}, "
            f"eventgroup=0x{entry.eventgroup_id:04X}"
        )
        
        subscription_addr = self._resolve_subscription_endpoint(entry, addr, [])
        subscription_key = (entry.service_id, entry.instance_id, entry.eventgroup_id, subscription_addr)
        
        with self._lock:
            if subscription_key in self._subscriptions:
                del self._subscriptions[subscription_key]
                print(f"[INFO] SD Subscription removed: {subscription_key}, remaining: {len(self._subscriptions)}")
            else:
                print(f"[WARN] SD StopSubscribe for non-existent subscription: {subscription_key}")
        
        ack = SDEventgroupEntry(
            entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
            service_id=entry.service_id,
            instance_id=entry.instance_id,
            major_version=entry.major_version,
            ttl=0,
            counter=entry.counter,
            eventgroup_id=entry.eventgroup_id,
        )
        return [pack_eventgroup_entry(ack)]

    def _send_sd_response(self, entry_blobs: list[bytes], orig_hdr: SomeIPHeader, addr) -> None:
        if self._sock is None:
            print("[ERROR] Cannot send SD response: socket is None")
            return
    
        if self._stop_event.is_set():
            return
    
        sd_payload = self._build_sd_payload(entry_blobs)
        sd_message_id = ((SD_SERVICE_ID & 0xFFFF) << 16) | (SD_METHOD_ID & 0xFFFF)
        packet = pack_someip_with_ids(
            payload=sd_payload,
            message_id=sd_message_id,
            request_id=orig_hdr.request_id,
            message_type=int(MessageType.NOTIFICATION),
            return_code=int(ReturnCode.E_OK),
        )
    
        try:
            self._sock.sendto(packet, addr)
            print(f"[INFO] SD response sent to {addr}, {len(entry_blobs)} entry(ies)")
        except (OSError, AttributeError) as exc:
            print(f"[ERROR] Failed to send SD response to {addr}: {exc}")

    def _periodic_offer_loop(self) -> None:
        """周期性广播 OfferService 的线程。"""
        print(f"[INFO] SD periodic offer enabled: initial={self.INITIAL_REPETITIONS}x{self.INITIAL_INTERVAL_MS}ms, cyclic={self.CYCLIC_OFFER_INTERVAL_SEC}s")
    
        if self.INITIAL_DELAY_MS > 0:
            time.sleep(self.INITIAL_DELAY_MS / 1000.0)
    
        for i in range(self.INITIAL_REPETITIONS):
            if self._stop_event.is_set():
                return
            self._broadcast_offer_service()
            if i < self.INITIAL_REPETITIONS - 1:
                time.sleep(self.INITIAL_INTERVAL_MS / 1000.0)
    
        while not self._stop_event.is_set():
            time.sleep(self.CYCLIC_OFFER_INTERVAL_SEC)
            if self._stop_event.is_set():
                break
            self._broadcast_offer_service()
    
        print("[INFO] SD periodic offer loop stopped")

    def _broadcast_offer_service(self) -> None:
        if self._stop_event.is_set() or self._sock is None:
            return

        with self._lock:
            services = list(self._services.values())
            now = time.time()
            active_clients = [(addr, last_seen) for addr, last_seen in self._clients.items() 
                             if now - last_seen <= self.CLIENT_TIMEOUT_SEC]
            stale_count = len(self._clients) - len(active_clients)
            self._clients = dict(active_clients)
            clients = list(self._clients.keys())
            
            expired_subs = [
                key for key, sub in self._subscriptions.items()
                if now - sub.subscribed_at > sub.ttl and sub.ttl != 0xFFFFFF
            ]
            for key in expired_subs:
                del self._subscriptions[key]
            if expired_subs:
                print(f"[INFO] SD cleaned up {len(expired_subs)} expired subscription(s)")
        
        if stale_count > 0:
            print(f"[INFO] SD cleaned up {stale_count} stale client(s)")
        
        if not services:
            return
        
        entries = []
        for svc in services:
            offer = self._build_offer_service_entry(svc)
            entries.append(pack_service_entry(offer))
        
        sd_payload = self._build_sd_payload(entries)
        
        sd_message_id = ((SD_SERVICE_ID & 0xFFFF) << 16) | (SD_METHOD_ID & 0xFFFF)
        packet = pack_someip_with_ids(
            payload=sd_payload,
            message_id=sd_message_id,
            request_id=0x00000000,
            message_type=int(MessageType.NOTIFICATION),
            return_code=int(ReturnCode.E_OK),
        )
        
        if not clients:
            return
        
        if not self._sock or self._stop_event.is_set():
            return
        
        failed = []
        for client_addr in clients:
            try:
                self._sock.sendto(packet, client_addr)
            except (OSError, AttributeError) as exc:
                print(f"[ERROR] SD broadcast to {client_addr} failed: {exc}")
                failed.append(client_addr)
        
        if failed:
            with self._lock:
                for addr in failed:
                    self._clients.pop(addr, None)
        
        print(f"[INFO] SD broadcasted OfferService for {len(services)} service(s) to {len(clients) - len(failed)} client(s)")

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        print("[INFO] SOME/IP-SD server stopped")


def main() -> None:
    """手动调试入口：启动 SOME/IP-SD 服务。"""
    server = SomeIPSDServer(host="127.0.0.1", port=SOMEIP_SD_PORT)
    try:
        server.start()
    except KeyboardInterrupt:
        print("[INFO] Keyboard interrupt, stopping SD server...")
    finally:
        server.stop()


if __name__ == "__main__":
    main()
