"""
DoIP (Diagnostics over IP) Protocol Implementation
ISO 13400

This module provides a complete DoIP server implementation including:
- Protocol handling and message parsing
- Routing activation with validation
- Alive check mechanism
- Diagnostic message handling
- Comprehensive NACK case handling
"""

from .protocol import (
    DoIPHeader,
    PayloadType,
    PROTOCOL_VERSION,
    parse_message,
    create_generic_nack
)

from .server import DoIPServer

from .routing_activation import RoutingActivationManager

from .alive_check import AliveCheckManager

from .payloads import (
    RoutingActivationPayload,
    AliveCheckPayload,
    DiagnosticMessagePayload,
    VehicleIdentificationPayload
)

from .nack_cases import (
    NACKHandler,
    RoutingActivationNACK,
    DiagnosticMessageNACK
)

__version__ = '1.0.0'
__author__ = 'Automotive Ethernet Test Lab - Member A'

__all__ = [
    'DoIPServer',
    'DoIPHeader',
    'PayloadType',
    'RoutingActivationManager',
    'AliveCheckManager',
    'RoutingActivationPayload',
    'AliveCheckPayload',
    'DiagnosticMessagePayload',
    'VehicleIdentificationPayload',
    'NACKHandler',
    'RoutingActivationNACK',
    'DiagnosticMessageNACK',
    'parse_message',
    'create_generic_nack'
]
