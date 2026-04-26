from __future__ import annotations

import os
import sys

# 确保项目根目录在 sys.path 中
_root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import socket
import struct
import time
from dataclasses import dataclass
from collections import Counter

# 统一导入
from someip.options import SDIPv4EndpointOption, pack_options
from someip.sd import (
    parse_sd_eventgroup_entry,
    parse_sd_service_entry,
    pack_find_service,
    pack_offer_service,
    pack_subscribe,
    parse_sd_payload,
)
from someip.protocol import pack_someip_with_ids, unpack_someip
from someip.message_types import (
    SD_SERVICE_ID,
    SD_METHOD_ID,
    MessageType,
    ReturnCode,
    PROTOCOL_VERSION,
    INTERFACE_VERSION,
    SD_FLAG_UNICAST_REBOOT,
    SD_ENTRY_TYPE_SUBSCRIBE,
    SD_ENTRY_TYPE_SUBSCRIBE_ACK,
)
from someip.entries import (
    SDEventgroupEntry,
    pack_eventgroup_entry,
)

TARGET_IP = "127.0.0.1"
TARGET_PORT = 30490
TIMEOUT = 3.0


@dataclass
class CaseResult:
    name: str
    passed: bool
    details: str


def _ensure(condition: bool, details: str) -> str:
    if not condition:
        raise ValueError(details)
    return details


def send_sd_and_get_response(entry_bytes: bytes, expect_response: bool = True) -> tuple[bool, str]:
    """发送 SD entry 并获取响应（只取第一个响应，忽略广播）"""
    sd_payload = (
        struct.pack(">B3sI", SD_FLAG_UNICAST_REBOOT, b"\x00\x00\x00", len(entry_bytes))
        + entry_bytes
        + struct.pack(">I", 0)
    )

    message_id = (SD_SERVICE_ID << 16) | SD_METHOD_ID
    packet = pack_someip_with_ids(
        payload=sd_payload,
        message_id=message_id,
        request_id=0x12345678,
        message_type=int(MessageType.NOTIFICATION),
        return_code=int(ReturnCode.E_OK),
        protocol_version=PROTOCOL_VERSION,
        interface_version=INTERFACE_VERSION,
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    sock.bind(('127.0.0.1', 0))

    try:
        sock.sendto(packet, (TARGET_IP, TARGET_PORT))
        
        # 接收响应，跳过广播消息（request_id=0 的是广播）
        start_time = time.time()
        while time.time() - start_time < TIMEOUT:
            try:
                data, _ = sock.recvfrom(2048)
                # 检查是否是针对我们请求的响应
                if len(data) >= 16:
                    # 检查 request_id 是否匹配（简单检查）
                    req_id = int.from_bytes(data[8:12], 'big')
                    if req_id == 0x12345678:
                        analysis = analyze_response(data)
                        return True, analysis
                    # 否则是广播消息，继续等待
            except socket.timeout:
                break
        return False, "NO_RESPONSE"
    except ConnectionResetError:
        return False, "CONNECTION_RESET"
    except Exception as e:
        return False, f"ERROR: {e}"
    finally:
        sock.close()


def send_sd_with_options(entry_bytes: bytes, options_data: bytes) -> tuple[bool, str]:
    """发送带 options 的 SD 消息"""
    sd_payload = (
        struct.pack(">B3sI", SD_FLAG_UNICAST_REBOOT, b"\x00\x00\x00", len(entry_bytes))
        + entry_bytes
        + struct.pack(">I", len(options_data))
        + options_data
    )

    message_id = (SD_SERVICE_ID << 16) | SD_METHOD_ID
    packet = pack_someip_with_ids(
        payload=sd_payload,
        message_id=message_id,
        request_id=0x12345678,
        message_type=int(MessageType.NOTIFICATION),
        return_code=int(ReturnCode.E_OK),
        protocol_version=PROTOCOL_VERSION,
        interface_version=INTERFACE_VERSION,
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    sock.bind(('127.0.0.1', 0))

    try:
        sock.sendto(packet, (TARGET_IP, TARGET_PORT))
        
        # 接收响应，跳过广播消息
        start_time = time.time()
        while time.time() - start_time < TIMEOUT:
            try:
                data, _ = sock.recvfrom(2048)
                if len(data) >= 16:
                    req_id = int.from_bytes(data[8:12], 'big')
                    if req_id == 0x12345678:
                        analysis = analyze_response(data)
                        return True, analysis
            except socket.timeout:
                break
        return False, "NO_RESPONSE"
    except ConnectionResetError:
        return False, "CONNECTION_RESET"
    except Exception as e:
        return False, f"ERROR: {e}"
    finally:
        sock.close()


def analyze_response(data: bytes) -> str:
    """解析 SOME/IP-SD 响应"""
    try:
        if len(data) < 16:
            return "INVALID_RESPONSE"

        msg = unpack_someip(data)
        sd_msg = parse_sd_payload(msg.payload)

        if not sd_msg.entries:
            return "NO_ENTRIES"

        entry = sd_msg.entries[0]

        if hasattr(entry, 'entry_type'):
            if entry.entry_type == SD_ENTRY_TYPE_SUBSCRIBE_ACK:
                if entry.ttl == 0:
                    return "NACK"
                return f"ACK"
            if entry.entry_type == 0x01:  # OfferService
                return f"OFFER"
            if entry.entry_type == 0x00:  # FindService
                return "FIND"
            if entry.entry_type == 0x06:  # Subscribe
                return "SUBSCRIBE"

        return "UNKNOWN"
    except Exception as e:
        return f"PARSE_ERROR"


def _run_case(name, fn):
    try:
        return CaseResult(name=name, passed=True, details=fn())
    except Exception as exc:
        return CaseResult(name=name, passed=False, details=str(exc))


def case_ttl_extremes() -> str:
    """测试 TTL 极端值（0 和最大值）"""
    # 测试 TTL=0 的 OfferService 编解码
    entry_zero = pack_offer_service(service_id=0x1234, ttl=0)
    parsed_zero = parse_sd_service_entry(entry_zero)
    if parsed_zero.ttl != 0:
        raise ValueError(f"TTL=0 not preserved: got {parsed_zero.ttl}")

    # 测试 TTL 最大值
    entry_max = pack_offer_service(service_id=0x1234, ttl=0xFFFFFF)
    parsed_max = parse_sd_service_entry(entry_max)
    if parsed_max.ttl != 0xFFFFFF:
        raise ValueError(f"TTL max not preserved: got {parsed_max.ttl}")

    # 发送 FindService 测试响应
    success, analysis = send_sd_and_get_response(pack_find_service(service_id=0x1234))
    return _ensure(success and analysis == "OFFER", f"TTL extremes: OK (got {analysis})")


def case_missing_service_id() -> str:
    """测试不存在的 Service ID - 服务器不应返回 OfferService"""
    success, analysis = send_sd_and_get_response(pack_find_service(service_id=0xDEAD))
    return _ensure(
        (not success) and analysis == "NO_RESPONSE",
        f"Missing Service ID: correctly no response (got {analysis})"
    )


def case_missing_eventgroup_id() -> str:
    """测试不存在的 Eventgroup ID - 服务器应返回 NACK"""
    entry = pack_subscribe(
        service_id=0x1234,
        instance_id=0x0001,
        eventgroup_id=0xBEEF,
        ttl=3
    )
    success, analysis = send_sd_and_get_response(entry)

    return _ensure(
        success and analysis == "NACK",
        f"Missing Eventgroup ID: correctly rejected (got {analysis})"
    )


def case_unreachable_ip_subscribe() -> str:
    """测试不可达 IP 的 Subscribe（带 endpoint option）"""
    subscribe_entry = SDEventgroupEntry(
        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
        service_id=0x1234,
        instance_id=0x0001,
        major_version=0x01,
        ttl=3,
        counter=0,
        eventgroup_id=0x0001,
        index_first_option_run=0,
        num_options_1=1,
    )
    entry_data = pack_eventgroup_entry(subscribe_entry)

    unreachable_option = SDIPv4EndpointOption(
        ipv4="192.0.2.100",
        port=30509,
        l4_protocol=0x11,
    )
    options_data = pack_options([unreachable_option])

    success, analysis = send_sd_with_options(entry_data, options_data)

    return _ensure(
        success and analysis == "ACK",
        f"Unreachable IP Subscribe: accepted (got {analysis})"
    )


def case_duplicate_find_service() -> str:
    """测试重复的 FindService 请求"""
    success_count = 0
    for i in range(5):
        success, analysis = send_sd_and_get_response(pack_find_service(service_id=0x1234))
        if success and analysis == "OFFER":
            success_count += 1
        time.sleep(0.1)
    
    return _ensure(
        success_count == 5,
        f"Duplicate FindService: {success_count}/5 got OfferService responses"
    )


def case_same_service_two_ips() -> str:
    """测试同一服务从两个不同端口订阅"""
    success_count = 0
    
    for i in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        local_port = sock.getsockname()[1]

        subscribe_entry = pack_subscribe(
            service_id=0x1234,
            instance_id=0x0001,
            eventgroup_id=0x0001,
            ttl=10
        )

        sd_payload = (
            struct.pack(">B3sI", SD_FLAG_UNICAST_REBOOT, b"\x00\x00\x00", len(subscribe_entry))
            + subscribe_entry
            + struct.pack(">I", 0)
        )

        message_id = (SD_SERVICE_ID << 16) | SD_METHOD_ID
        packet = pack_someip_with_ids(
            payload=sd_payload,
            message_id=message_id,
            request_id=0x12345678 | (local_port & 0xFFFF),
            message_type=int(MessageType.NOTIFICATION),
            return_code=int(ReturnCode.E_OK),
        )

        sock.settimeout(TIMEOUT)
        sock.sendto(packet, (TARGET_IP, TARGET_PORT))
        
        try:
            start_time = time.time()
            while time.time() - start_time < TIMEOUT:
                data, _ = sock.recvfrom(2048)
                if len(data) >= 16:
                    analysis = analyze_response(data)
                    if analysis == "ACK":
                        success_count += 1
                        break
        except socket.timeout:
            pass
        except ConnectionResetError:
            pass
        finally:
            sock.close()
        time.sleep(0.1)

    return _ensure(
        success_count == 2,
        f"Same Service Two IPs: {success_count}/2 accepted"
    )


def case_stop_subscribe() -> str:
    """测试 StopSubscribe (TTL=0)"""
    # 先发送正常的 Subscribe
    subscribe_entry = pack_subscribe(
        service_id=0x1234,
        instance_id=0x0001,
        eventgroup_id=0x0001,
        ttl=10
    )
    success, ack = send_sd_and_get_response(subscribe_entry)
    _ensure(success and ack == "ACK", f"StopSubscribe pre-test failed: {ack}")

    # 发送 StopSubscribe (TTL=0)
    stop_entry = pack_subscribe(
        service_id=0x1234,
        instance_id=0x0001,
        eventgroup_id=0x0001,
        ttl=0
    )
    success, response = send_sd_and_get_response(stop_entry)

    return _ensure(
        success and response == "NACK",
        f"StopSubscribe: correctly unsubscribed (got {response})"
    )


def run_special_cases() -> int:
    """运行所有 SD 专项异常测试"""
    print("\n" + "#" * 68)
    print("# SOME/IP-SD Special Cases Test Suite")
    print("#" * 68)
    print("[INFO] Make sure SD server is running on 127.0.0.1:30490")
    print()

    cases = [
        _run_case("TTL Extremes (0 and max)", case_ttl_extremes),
        _run_case("Missing Service ID", case_missing_service_id),
        _run_case("Missing Eventgroup ID", case_missing_eventgroup_id),
        _run_case("Unreachable IP Subscribe", case_unreachable_ip_subscribe),
        _run_case("Duplicate FindService", case_duplicate_find_service),
        _run_case("Same Service Two IPs", case_same_service_two_ips),
        _run_case("StopSubscribe (TTL=0)", case_stop_subscribe),
    ]

    passed_count = sum(1 for case in cases if case.passed)
    print("\n" + "-" * 68)
    for case in cases:
        status = "PASS" if case.passed else "FAIL"
        print(f"[{status}] {case.name} -> {case.details}")
    print("-" * 68)
    print(f"[SUMMARY] {passed_count}/{len(cases)} passed")

    return 0 if passed_count == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(run_special_cases())
