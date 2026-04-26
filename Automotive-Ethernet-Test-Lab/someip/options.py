from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Sequence

try:
    from someip.message_types import (
        L4_PROTOCOL_TCP,
        L4_PROTOCOL_UDP,
        SD_OPTION_HEADER_LEN,
        SD_OPTION_TYPE_IPV4_ENDPOINT,
    )
except ModuleNotFoundError:
    from message_types import (  # type: ignore
        L4_PROTOCOL_TCP,
        L4_PROTOCOL_UDP,
        SD_OPTION_HEADER_LEN,
        SD_OPTION_TYPE_IPV4_ENDPOINT,
    )

SD_OPTION_HEADER_FMT = ">HBB"
_IPV4_OPTION_LENGTH_FIELD = 0x0009
_IPV4_ENDPOINT_PAYLOAD_LEN = 8


@dataclass(frozen=True)
class SDIPv4EndpointOption:
    ipv4: str
    port: int
    l4_protocol: int = L4_PROTOCOL_UDP

    def __post_init__(self) -> None:
        ipaddress.IPv4Address(self.ipv4)
        if not (0 <= self.port <= 0xFFFF):
            raise ValueError(f"Invalid port: {self.port}")
        if not (0 <= self.l4_protocol <= 0xFF):
            raise ValueError(f"Invalid l4_protocol: {self.l4_protocol}")


SDOption = SDIPv4EndpointOption


def make_ipv4_endpoint_option(ipv4: str, port: int, protocol: int = L4_PROTOCOL_UDP) -> SDIPv4EndpointOption:
    return SDIPv4EndpointOption(ipv4=ipv4, port=port, l4_protocol=protocol)


def make_ipv4_udp_option(ipv4: str, port: int) -> SDIPv4EndpointOption:
    return SDIPv4EndpointOption(ipv4=ipv4, port=port, l4_protocol=L4_PROTOCOL_UDP)


def make_ipv4_tcp_option(ipv4: str, port: int) -> SDIPv4EndpointOption:
    return SDIPv4EndpointOption(ipv4=ipv4, port=port, l4_protocol=L4_PROTOCOL_TCP)


def pack_ipv4_endpoint_option(option: SDIPv4EndpointOption) -> bytes:
    payload = (
        ipaddress.IPv4Address(option.ipv4).packed
        + b"\x00"
        + bytes([option.l4_protocol & 0xFF])
        + struct.pack(">H", option.port & 0xFFFF)
    )
    if len(payload) != _IPV4_ENDPOINT_PAYLOAD_LEN:
        raise ValueError(f"Invalid IPv4 endpoint payload length: {len(payload)}")
    header = struct.pack(
        SD_OPTION_HEADER_FMT,
        _IPV4_OPTION_LENGTH_FIELD,
        SD_OPTION_TYPE_IPV4_ENDPOINT,
        0x00,
    )
    return header + payload


def parse_ipv4_endpoint_option(data: bytes) -> SDIPv4EndpointOption:
    expected_total = 3 + _IPV4_OPTION_LENGTH_FIELD
    if len(data) != expected_total:
        raise ValueError(
            "Invalid IPv4 endpoint option length: "
            f"expected {expected_total}, got {len(data)}"
        )
    length, option_type, _reserved = struct.unpack(SD_OPTION_HEADER_FMT, data[:SD_OPTION_HEADER_LEN])
    if length != _IPV4_OPTION_LENGTH_FIELD:
        raise ValueError(f"Unexpected option length field: expected {_IPV4_OPTION_LENGTH_FIELD}, got {length}")
    if option_type != SD_OPTION_TYPE_IPV4_ENDPOINT:
        raise ValueError(f"Unexpected option type: 0x{option_type:02X}")
    payload = data[SD_OPTION_HEADER_LEN:]
    ipv4 = str(ipaddress.IPv4Address(payload[0:4]))
    l4_protocol = payload[5]
    port = struct.unpack(">H", payload[6:8])[0]
    return SDIPv4EndpointOption(ipv4=ipv4, port=port, l4_protocol=l4_protocol)


def pack_option(option: SDOption) -> bytes:
    if isinstance(option, SDIPv4EndpointOption):
        return pack_ipv4_endpoint_option(option)
    raise ValueError(f"Unsupported SD option: {type(option).__name__}")


def parse_option(data: bytes) -> SDOption:
    if len(data) < SD_OPTION_HEADER_LEN:
        raise ValueError(f"Invalid SD option length: expected at least {SD_OPTION_HEADER_LEN}, got {len(data)}")
    _length, option_type, _reserved = struct.unpack(SD_OPTION_HEADER_FMT, data[:SD_OPTION_HEADER_LEN])
    if option_type == SD_OPTION_TYPE_IPV4_ENDPOINT:
        return parse_ipv4_endpoint_option(data)
    raise ValueError(f"Unsupported SD option type: 0x{option_type:02X}")


def pack_options(options: Sequence[SDOption]) -> bytes:
    return b"".join(pack_option(option) for option in options)


def parse_options(data: bytes) -> list[SDOption]:
    options: list[SDOption] = []
    offset = 0
    while offset < len(data):
        if offset + SD_OPTION_HEADER_LEN > len(data):
            raise ValueError(f"Incomplete SD option header at offset {offset}")
        length_field = struct.unpack(">H", data[offset : offset + 2])[0]
        option_total_size = 3 + length_field
        if option_total_size <= 0:
            raise ValueError(f"Invalid SD option size {option_total_size} at offset {offset}")
        end = offset + option_total_size
        if end > len(data):
            raise ValueError(
                f"SD option overruns option buffer at offset {offset}: "
                f"need {option_total_size} bytes, have {len(data) - offset}"
            )
        options.append(parse_option(data[offset:end]))
        offset = end
    return options
