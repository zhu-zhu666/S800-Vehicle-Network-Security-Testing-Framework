from enum import IntEnum

SERVICE_ID = 0x1234
METHOD_ID = 0x0001
EVENT_ID = 0x8001  # Event/Notification ID, MSB=1 for event identifiers.
SOMEIP_PORT = 30509
SOMEIP_SD_PORT = 30490

PROTOCOL_VERSION = 0x01
INTERFACE_VERSION = 0x01

DEFAULT_CLIENT_ID = 0x0001
DEFAULT_SESSION_ID = 0x0001

# SOME/IP-SD constants
SD_SERVICE_ID = 0xFFFF
SD_METHOD_ID = 0x8100
SD_ENTRY_LEN = 16
SD_HEADER_LEN = 8
SD_OPTION_HEADER_LEN = 4

# SD Flags
SD_FLAG_UNICAST = 0x80
SD_FLAG_REBOOT = 0x40
SD_FLAG_UNICAST_REBOOT = 0xC0

# SD Entry Types
SD_ENTRY_TYPE_FIND_SERVICE = 0x00
SD_ENTRY_TYPE_OFFER_SERVICE = 0x01
SD_ENTRY_TYPE_SUBSCRIBE = 0x06
SD_ENTRY_TYPE_SUBSCRIBE_ACK = 0x07

# SD Option Types
SD_OPTION_TYPE_IPV4_ENDPOINT = 0x04

# L4 Protocols
L4_PROTOCOL_TCP = 0x06
L4_PROTOCOL_UDP = 0x11


class MessageType(IntEnum):
    REQUEST = 0x00
    REQUEST_NO_RETURN = 0x01
    NOTIFICATION = 0x02
    RESPONSE = 0x80
    ERROR = 0x81


class ReturnCode(IntEnum):
    E_OK = 0x00
    E_NOT_OK = 0x01
    E_UNKNOWN_SERVICE = 0x02
    E_UNKNOWN_METHOD = 0x03
    E_NOT_READY = 0x04
    E_NOT_REACHABLE = 0x05
    E_TIMEOUT = 0x06
    E_WRONG_PROTOCOL_VERSION = 0x07
    E_WRONG_INTERFACE_VERSION = 0x08
    E_MALFORMED_MESSAGE = 0x09
    E_WRONG_MESSAGE_TYPE = 0x0A


class VulnerabilityMode:
    ALLOW_OVERSIZED_PAYLOAD: bool = False
    IGNORE_PROTOCOL_VERSION: bool = False
    IGNORE_INTERFACE_VERSION: bool = False
    ALLOW_MALFORMED_LENGTH: bool = False
    ALLOW_EMPTY_PAYLOAD_REQUEST: bool = False

    NO_SUBSCRIBE_LIMIT: bool = False
    IGNORE_SERVICE_EXISTENCE: bool = False
    ALLOW_HUGE_TTL: bool = False
    IGNORE_OPTION_PARSE_ERROR: bool = False

    ENABLE_FUZZ_LOG: bool = False

    @classmethod
    def enable_all(cls) -> None:
        for attr in dir(cls):
            if not attr.startswith("_") and isinstance(getattr(cls, attr), bool):
                setattr(cls, attr, True)

    @classmethod
    def disable_all(cls) -> None:
        for attr in dir(cls):
            if not attr.startswith("_") and isinstance(getattr(cls, attr), bool):
                setattr(cls, attr, False)

    @classmethod
    def is_vulnerable(cls) -> bool:
        return any(
            getattr(cls, attr)
            for attr in dir(cls)
            if not attr.startswith("_") and isinstance(getattr(cls, attr), bool)
        )
