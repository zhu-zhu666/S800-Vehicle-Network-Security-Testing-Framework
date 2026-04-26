from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Sequence

try:
    from someip.entries import (
        SDEventgroupEntry,
        SDEntry,
        SDServiceEntry,
        make_find_service_entry,
        make_offer_service_entry,
        make_subscribe_ack_entry,
        make_subscribe_entry,
        pack_entries,
        pack_eventgroup_entry,
        pack_service_entry,
        parse_entries,
        parse_eventgroup_entry,
        parse_service_entry,
    )
    from someip.message_types import (
        SD_ENTRY_TYPE_FIND_SERVICE,
        SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE,
        SD_ENTRY_TYPE_SUBSCRIBE_ACK,
        SD_FLAG_UNICAST_REBOOT,
        SD_HEADER_LEN,
        SD_METHOD_ID,
        SD_SERVICE_ID,
    )
    from someip.options import (
        SDIPv4EndpointOption,
        SDOption,
        make_ipv4_endpoint_option,
        pack_options,
        parse_options,
    )
except ModuleNotFoundError:
    from entries import (  # type: ignore
        SDEventgroupEntry,
        SDEntry,
        SDServiceEntry,
        make_find_service_entry,
        make_offer_service_entry,
        make_subscribe_ack_entry,
        make_subscribe_entry,
        pack_entries,
        pack_eventgroup_entry,
        pack_service_entry,
        parse_entries,
        parse_eventgroup_entry,
        parse_service_entry,
    )
    from message_types import (  # type: ignore
        SD_ENTRY_TYPE_FIND_SERVICE,
        SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE,
        SD_ENTRY_TYPE_SUBSCRIBE_ACK,
        SD_FLAG_UNICAST_REBOOT,
        SD_HEADER_LEN,
        SD_METHOD_ID,
        SD_SERVICE_ID,
    )
    from options import (  # type: ignore
        SDIPv4EndpointOption,
        SDOption,
        make_ipv4_endpoint_option,
        pack_options,
        parse_options,
    )

_SD_HEADER_FMT = ">B3sI"
_OPTIONS_LENGTH_FMT = ">I"
_OPTIONS_LENGTH_LEN = struct.calcsize(_OPTIONS_LENGTH_FMT)

# Keep legacy names for compatibility.
SOMEIP_SD_SERVICE_ID = SD_SERVICE_ID
SOMEIP_SD_METHOD_ID = SD_METHOD_ID


@dataclass(frozen=True)
class SDMessage:
    flags: int
    entries: tuple[SDEntry, ...]
    options: tuple[SDOption, ...] = ()

    def __post_init__(self) -> None:
        if not (0 <= self.flags <= 0xFF):
            raise ValueError(f"Invalid SD flags: {self.flags}")


def _apply_option_runs(entry: SDEntry, start_index: int, count: int) -> SDEntry:
    kwargs = {
        "index_first_option_run": start_index,
        "index_second_option_run": 0,
        "num_options_1": count,
        "num_options_2": 0,
    }
    if isinstance(entry, SDServiceEntry):
        return SDServiceEntry(
            entry_type=entry.entry_type,
            service_id=entry.service_id,
            instance_id=entry.instance_id,
            major_version=entry.major_version,
            ttl=entry.ttl,
            minor_version=entry.minor_version,
            **kwargs,
        )
    if isinstance(entry, SDEventgroupEntry):
        return SDEventgroupEntry(
            entry_type=entry.entry_type,
            service_id=entry.service_id,
            instance_id=entry.instance_id,
            major_version=entry.major_version,
            ttl=entry.ttl,
            counter=entry.counter,
            eventgroup_id=entry.eventgroup_id,
            **kwargs,
        )
    raise ValueError(f"Unsupported SD entry: {type(entry).__name__}")


def make_sd_message(
    entries: Sequence[SDEntry],
    options: Sequence[SDOption] = (),
    *,
    flags: int = SD_FLAG_UNICAST_REBOOT,
    auto_assign_option_runs: bool = True,
) -> SDMessage:
    packed_entries: list[SDEntry] = []
    option_index = 0
    option_count = len(options)
    for entry in entries:
        if auto_assign_option_runs:
            if option_count > 0:
                packed_entries.append(_apply_option_runs(entry, option_index, option_count))
            else:
                packed_entries.append(_apply_option_runs(entry, 0, 0))
        else:
            packed_entries.append(entry)
    return SDMessage(flags=flags, entries=tuple(packed_entries), options=tuple(options))


def pack_sd_payload(message: SDMessage) -> bytes:
    entries_data = pack_entries(message.entries)
    options_data = pack_options(message.options)
    return (
        struct.pack(_SD_HEADER_FMT, message.flags & 0xFF, b"\x00\x00\x00", len(entries_data))
        + entries_data
        + struct.pack(_OPTIONS_LENGTH_FMT, len(options_data))
        + options_data
    )


def parse_sd_payload(payload: bytes) -> SDMessage:
    if len(payload) < SD_HEADER_LEN + _OPTIONS_LENGTH_LEN:
        raise ValueError(f"Invalid SD payload length: expected at least {SD_HEADER_LEN + _OPTIONS_LENGTH_LEN}, got {len(payload)}")
    flags, _reserved, entries_length = struct.unpack(_SD_HEADER_FMT, payload[:SD_HEADER_LEN])
    entries_start = SD_HEADER_LEN
    entries_end = entries_start + entries_length
    if entries_end + _OPTIONS_LENGTH_LEN > len(payload):
        raise ValueError("SD entries exceed payload boundary")
    options_length = struct.unpack(_OPTIONS_LENGTH_FMT, payload[entries_end : entries_end + _OPTIONS_LENGTH_LEN])[0]
    options_start = entries_end + _OPTIONS_LENGTH_LEN
    options_end = options_start + options_length
    if options_end > len(payload):
        raise ValueError("SD options exceed payload boundary")
    if options_end != len(payload):
        raise ValueError("SD payload contains trailing bytes")
    entries = parse_entries(payload[entries_start:entries_end])
    options = parse_options(payload[options_start:options_end])
    return SDMessage(flags=flags, entries=tuple(entries), options=tuple(options))


def make_endpoint_option(ipv4: str, port: int, protocol: int) -> SDIPv4EndpointOption:
    return make_ipv4_endpoint_option(ipv4=ipv4, port=port, protocol=protocol)


def pack_find_service(
    service_id: int,
    instance_id: int = 0xFFFF,
    major_version: int = 0xFF,
    ttl: int = 3,
    minor_version: int = 0xFFFFFFFF,
) -> bytes:
    entry = make_find_service_entry(
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
    )
    return pack_service_entry(entry)


def pack_offer_service(
    service_id: int,
    instance_id: int = 0x0001,
    major_version: int = 0x01,
    ttl: int = 3,
    minor_version: int = 0x00000001,
) -> bytes:
    entry = make_offer_service_entry(
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
    )
    return pack_service_entry(entry)


def parse_sd_service_entry(packet: bytes) -> SDServiceEntry:
    return parse_service_entry(packet)


def pack_subscribe(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
) -> bytes:
    entry = make_subscribe_entry(
        service_id=service_id,
        instance_id=instance_id,
        eventgroup_id=eventgroup_id,
        counter=counter,
        ttl=ttl,
        major_version=major_version,
    )
    return pack_eventgroup_entry(entry)


def pack_subscribe_ack(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
) -> bytes:
    entry = make_subscribe_ack_entry(
        service_id=service_id,
        instance_id=instance_id,
        eventgroup_id=eventgroup_id,
        counter=counter,
        ttl=ttl,
        major_version=major_version,
    )
    return pack_eventgroup_entry(entry)


def parse_sd_eventgroup_entry(packet: bytes) -> SDEventgroupEntry:
    return parse_eventgroup_entry(packet)


def pack_find_service_message(
    service_id: int,
    instance_id: int = 0xFFFF,
    major_version: int = 0xFF,
    ttl: int = 3,
    minor_version: int = 0xFFFFFFFF,
    *,
    flags: int = SD_FLAG_UNICAST_REBOOT,
    endpoint_option: SDIPv4EndpointOption | None = None,
) -> bytes:
    entry = make_find_service_entry(
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
    )
    options = [endpoint_option] if endpoint_option is not None else []
    return pack_sd_payload(make_sd_message([entry], options, flags=flags))


def pack_offer_service_message(
    service_id: int,
    instance_id: int = 0x0001,
    major_version: int = 0x01,
    ttl: int = 3,
    minor_version: int = 0x00000001,
    *,
    flags: int = SD_FLAG_UNICAST_REBOOT,
    endpoint_option: SDIPv4EndpointOption | None = None,
) -> bytes:
    entry = make_offer_service_entry(
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
    )
    options = [endpoint_option] if endpoint_option is not None else []
    return pack_sd_payload(make_sd_message([entry], options, flags=flags))


def pack_subscribe_message(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
    *,
    flags: int = SD_FLAG_UNICAST_REBOOT,
    endpoint_option: SDIPv4EndpointOption | None = None,
) -> bytes:
    entry = make_subscribe_entry(
        service_id=service_id,
        instance_id=instance_id,
        eventgroup_id=eventgroup_id,
        counter=counter,
        ttl=ttl,
        major_version=major_version,
    )
    options = [endpoint_option] if endpoint_option is not None else []
    return pack_sd_payload(make_sd_message([entry], options, flags=flags))


def pack_subscribe_ack_message(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
    *,
    flags: int = SD_FLAG_UNICAST_REBOOT,
    endpoint_option: SDIPv4EndpointOption | None = None,
) -> bytes:
    entry = make_subscribe_ack_entry(
        service_id=service_id,
        instance_id=instance_id,
        eventgroup_id=eventgroup_id,
        counter=counter,
        ttl=ttl,
        major_version=major_version,
    )
    options = [endpoint_option] if endpoint_option is not None else []
    return pack_sd_payload(make_sd_message([entry], options, flags=flags))


def parse_sd_message(payload: bytes) -> SDMessage:
    return parse_sd_payload(payload)
