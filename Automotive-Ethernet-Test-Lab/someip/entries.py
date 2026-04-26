from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Sequence

try:
    from someip.message_types import (
        SD_ENTRY_LEN,
        SD_ENTRY_TYPE_FIND_SERVICE,
        SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE,
        SD_ENTRY_TYPE_SUBSCRIBE_ACK,
    )
except ModuleNotFoundError:
    from message_types import (  # type: ignore
        SD_ENTRY_LEN,
        SD_ENTRY_TYPE_FIND_SERVICE,
        SD_ENTRY_TYPE_OFFER_SERVICE,
        SD_ENTRY_TYPE_SUBSCRIBE,
        SD_ENTRY_TYPE_SUBSCRIBE_ACK,
    )

_ENTRY_PREFIX_FMT = ">BBBBHHB"
_ENTRY_PREFIX_LEN = struct.calcsize(_ENTRY_PREFIX_FMT)


@dataclass(frozen=True)
class SDServiceEntry:
    entry_type: int
    service_id: int
    instance_id: int
    major_version: int
    ttl: int
    minor_version: int
    index_first_option_run: int = 0
    index_second_option_run: int = 0
    num_options_1: int = 0
    num_options_2: int = 0

    def __post_init__(self) -> None:
        if self.entry_type not in (SD_ENTRY_TYPE_FIND_SERVICE, SD_ENTRY_TYPE_OFFER_SERVICE):
            raise ValueError(f"Unsupported service entry_type: 0x{self.entry_type:02X}")
        _validate_common(self.service_id, self.instance_id, self.major_version, self.ttl)
        if not (0 <= self.minor_version <= 0xFFFFFFFF):
            raise ValueError(f"Invalid minor_version: {self.minor_version}")
        _validate_option_refs(
            self.index_first_option_run,
            self.index_second_option_run,
            self.num_options_1,
            self.num_options_2,
        )


@dataclass(frozen=True)
class SDEventgroupEntry:
    entry_type: int
    service_id: int
    instance_id: int
    major_version: int
    ttl: int
    counter: int
    eventgroup_id: int
    index_first_option_run: int = 0
    index_second_option_run: int = 0
    num_options_1: int = 0
    num_options_2: int = 0

    def __post_init__(self) -> None:
        if self.entry_type not in (SD_ENTRY_TYPE_SUBSCRIBE, SD_ENTRY_TYPE_SUBSCRIBE_ACK):
            raise ValueError(f"Unsupported eventgroup entry_type: 0x{self.entry_type:02X}")
        _validate_common(self.service_id, self.instance_id, self.major_version, self.ttl)
        if not (0 <= self.counter <= 0x0F):
            raise ValueError(f"Invalid counter: {self.counter}")
        if not (0 <= self.eventgroup_id <= 0xFFFF):
            raise ValueError(f"Invalid eventgroup_id: {self.eventgroup_id}")
        _validate_option_refs(
            self.index_first_option_run,
            self.index_second_option_run,
            self.num_options_1,
            self.num_options_2,
        )


SDEntry = SDServiceEntry | SDEventgroupEntry


def _validate_common(service_id: int, instance_id: int, major_version: int, ttl: int) -> None:
    if not (0 <= service_id <= 0xFFFF):
        raise ValueError(f"Invalid service_id: {service_id}")
    if not (0 <= instance_id <= 0xFFFF):
        raise ValueError(f"Invalid instance_id: {instance_id}")
    if not (0 <= major_version <= 0xFF):
        raise ValueError(f"Invalid major_version: {major_version}")
    if not (0 <= ttl <= 0xFFFFFF):
        raise ValueError(f"Invalid ttl: {ttl}")


def _validate_option_refs(
    index_first_option_run: int,
    index_second_option_run: int,
    num_options_1: int,
    num_options_2: int,
) -> None:
    if not (0 <= index_first_option_run <= 0xFF):
        raise ValueError(f"Invalid index_first_option_run: {index_first_option_run}")
    if not (0 <= index_second_option_run <= 0xFF):
        raise ValueError(f"Invalid index_second_option_run: {index_second_option_run}")
    if not (0 <= num_options_1 <= 0x0F):
        raise ValueError(f"Invalid num_options_1: {num_options_1}")
    if not (0 <= num_options_2 <= 0x0F):
        raise ValueError(f"Invalid num_options_2: {num_options_2}")


def make_find_service_entry(
    service_id: int,
    instance_id: int = 0xFFFF,
    major_version: int = 0xFF,
    ttl: int = 3,
    minor_version: int = 0xFFFFFFFF,
    *,
    index_first_option_run: int = 0,
    index_second_option_run: int = 0,
    num_options_1: int = 0,
    num_options_2: int = 0,
) -> SDServiceEntry:
    return SDServiceEntry(
        entry_type=SD_ENTRY_TYPE_FIND_SERVICE,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=num_options_1,
        num_options_2=num_options_2,
    )


def make_offer_service_entry(
    service_id: int,
    instance_id: int = 0x0001,
    major_version: int = 0x01,
    ttl: int = 3,
    minor_version: int = 0x00000001,
    *,
    index_first_option_run: int = 0,
    index_second_option_run: int = 0,
    num_options_1: int = 0,
    num_options_2: int = 0,
) -> SDServiceEntry:
    return SDServiceEntry(
        entry_type=SD_ENTRY_TYPE_OFFER_SERVICE,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=num_options_1,
        num_options_2=num_options_2,
    )


def make_subscribe_entry(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
    *,
    index_first_option_run: int = 0,
    index_second_option_run: int = 0,
    num_options_1: int = 0,
    num_options_2: int = 0,
) -> SDEventgroupEntry:
    return SDEventgroupEntry(
        entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        counter=counter,
        eventgroup_id=eventgroup_id,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=num_options_1,
        num_options_2=num_options_2,
    )


def make_subscribe_ack_entry(
    service_id: int,
    instance_id: int,
    eventgroup_id: int,
    counter: int = 0,
    ttl: int = 3,
    major_version: int = 0x01,
    *,
    index_first_option_run: int = 0,
    index_second_option_run: int = 0,
    num_options_1: int = 0,
    num_options_2: int = 0,
) -> SDEventgroupEntry:
    return SDEventgroupEntry(
        entry_type=SD_ENTRY_TYPE_SUBSCRIBE_ACK,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        counter=counter,
        eventgroup_id=eventgroup_id,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=num_options_1,
        num_options_2=num_options_2,
    )


def pack_service_entry(entry: SDServiceEntry) -> bytes:
    option_counts = ((entry.num_options_1 & 0x0F) << 4) | (entry.num_options_2 & 0x0F)
    return (
        struct.pack(
            _ENTRY_PREFIX_FMT,
            entry.entry_type & 0xFF,
            entry.index_first_option_run & 0xFF,
            entry.index_second_option_run & 0xFF,
            option_counts & 0xFF,
            entry.service_id & 0xFFFF,
            entry.instance_id & 0xFFFF,
            entry.major_version & 0xFF,
        )
        + (entry.ttl & 0xFFFFFF).to_bytes(3, byteorder="big")
        + struct.pack(">I", entry.minor_version & 0xFFFFFFFF)
    )


def parse_service_entry(data: bytes) -> SDServiceEntry:
    if len(data) != SD_ENTRY_LEN:
        raise ValueError(f"Invalid service entry length: expected {SD_ENTRY_LEN}, got {len(data)}")
    (
        entry_type,
        index_first_option_run,
        index_second_option_run,
        option_counts,
        service_id,
        instance_id,
        major_version,
    ) = struct.unpack(_ENTRY_PREFIX_FMT, data[:_ENTRY_PREFIX_LEN])
    ttl = int.from_bytes(data[_ENTRY_PREFIX_LEN : _ENTRY_PREFIX_LEN + 3], byteorder="big")
    minor_version = struct.unpack(">I", data[_ENTRY_PREFIX_LEN + 3 : SD_ENTRY_LEN])[0]
    return SDServiceEntry(
        entry_type=entry_type,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        minor_version=minor_version,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=(option_counts >> 4) & 0x0F,
        num_options_2=option_counts & 0x0F,
    )


def pack_eventgroup_entry(entry: SDEventgroupEntry) -> bytes:
    option_counts = ((entry.num_options_1 & 0x0F) << 4) | (entry.num_options_2 & 0x0F)
    counter_and_eventgroup = ((entry.counter & 0x0F) << 16) | (entry.eventgroup_id & 0xFFFF)
    return (
        struct.pack(
            _ENTRY_PREFIX_FMT,
            entry.entry_type & 0xFF,
            entry.index_first_option_run & 0xFF,
            entry.index_second_option_run & 0xFF,
            option_counts & 0xFF,
            entry.service_id & 0xFFFF,
            entry.instance_id & 0xFFFF,
            entry.major_version & 0xFF,
        )
        + (entry.ttl & 0xFFFFFF).to_bytes(3, byteorder="big")
        + struct.pack(">I", counter_and_eventgroup & 0xFFFFFFFF)
    )


def parse_eventgroup_entry(data: bytes) -> SDEventgroupEntry:
    if len(data) != SD_ENTRY_LEN:
        raise ValueError(f"Invalid eventgroup entry length: expected {SD_ENTRY_LEN}, got {len(data)}")
    (
        entry_type,
        index_first_option_run,
        index_second_option_run,
        option_counts,
        service_id,
        instance_id,
        major_version,
    ) = struct.unpack(_ENTRY_PREFIX_FMT, data[:_ENTRY_PREFIX_LEN])
    ttl = int.from_bytes(data[_ENTRY_PREFIX_LEN : _ENTRY_PREFIX_LEN + 3], byteorder="big")
    counter_and_eventgroup = struct.unpack(">I", data[_ENTRY_PREFIX_LEN + 3 : SD_ENTRY_LEN])[0]
    return SDEventgroupEntry(
        entry_type=entry_type,
        service_id=service_id,
        instance_id=instance_id,
        major_version=major_version,
        ttl=ttl,
        counter=(counter_and_eventgroup >> 16) & 0x0F,
        eventgroup_id=counter_and_eventgroup & 0xFFFF,
        index_first_option_run=index_first_option_run,
        index_second_option_run=index_second_option_run,
        num_options_1=(option_counts >> 4) & 0x0F,
        num_options_2=option_counts & 0x0F,
    )


def pack_entry(entry: SDEntry) -> bytes:
    if isinstance(entry, SDServiceEntry):
        return pack_service_entry(entry)
    if isinstance(entry, SDEventgroupEntry):
        return pack_eventgroup_entry(entry)
    raise ValueError(f"Unsupported SD entry: {type(entry).__name__}")


def parse_entry(data: bytes) -> SDEntry:
    if len(data) != SD_ENTRY_LEN:
        raise ValueError(f"Invalid SD entry length: expected {SD_ENTRY_LEN}, got {len(data)}")
    entry_type = data[0]
    if entry_type in (SD_ENTRY_TYPE_FIND_SERVICE, SD_ENTRY_TYPE_OFFER_SERVICE):
        return parse_service_entry(data)
    if entry_type in (SD_ENTRY_TYPE_SUBSCRIBE, SD_ENTRY_TYPE_SUBSCRIBE_ACK):
        return parse_eventgroup_entry(data)
    raise ValueError(f"Unsupported SD entry type: 0x{entry_type:02X}")


def pack_entries(entries: Sequence[SDEntry]) -> bytes:
    return b"".join(pack_entry(entry) for entry in entries)


def parse_entries(data: bytes) -> list[SDEntry]:
    if len(data) % SD_ENTRY_LEN != 0:
        raise ValueError(
            f"Invalid SD entries blob length: expected multiple of {SD_ENTRY_LEN}, got {len(data)}"
        )
    return [parse_entry(data[offset : offset + SD_ENTRY_LEN]) for offset in range(0, len(data), SD_ENTRY_LEN)]
