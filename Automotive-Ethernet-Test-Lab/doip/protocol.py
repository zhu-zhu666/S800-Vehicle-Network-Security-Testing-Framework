"""
DoIP Protocol Constants and Basic Structures
DoIP (Diagnostics over IP) - ISO 13400

This module defines all DoIP protocol constants, payload types,
and basic message structure handling.
"""

import struct

# DoIP Protocol Version
PROTOCOL_VERSION = 0x02

# Generic DoIP Header NACK Codes
NACK_INCORRECT_PATTERN_FORMAT = 0x00
NACK_UNKNOWN_PAYLOAD_TYPE = 0x01
NACK_MESSAGE_TOO_LARGE = 0x02
NACK_OUT_OF_MEMORY = 0x03
NACK_INVALID_PAYLOAD_LENGTH = 0x04

# Routing Activation Response Codes
ROUTING_ACTIVATION_ACK = 0x10
ROUTING_ACTIVATION_DENIED_UNKNOWN_SA = 0x00
ROUTING_ACTIVATION_DENIED_NO_SOCKET = 0x01
ROUTING_ACTIVATION_DENIED_SA_DIFFERENT = 0x02
ROUTING_ACTIVATION_DENIED_SA_ACTIVE = 0x03
ROUTING_ACTIVATION_DENIED_AUTH_MISSING = 0x04
ROUTING_ACTIVATION_DENIED_REJECT = 0x05
ROUTING_ACTIVATION_DENIED_UNSUPPORTED = 0x06

# DoIP Payload Types
class PayloadType:
    """DoIP Payload Type definitions"""
    # Generic DoIP header NACK
    GENERIC_NACK = 0x0000
    
    # Vehicle identification
    VEHICLE_IDENTIFICATION_REQUEST = 0x0001
    VEHICLE_IDENTIFICATION_REQUEST_WITH_EID = 0x0002
    VEHICLE_IDENTIFICATION_REQUEST_WITH_VIN = 0x0003
    VEHICLE_ANNOUNCEMENT = 0x0004
    
    # Routing activation
    ROUTING_ACTIVATION_REQUEST = 0x0005
    ROUTING_ACTIVATION_RESPONSE = 0x0006
    
    # Alive check
    ALIVE_CHECK_REQUEST = 0x0007
    ALIVE_CHECK_RESPONSE = 0x0008
    
    # DoIP entity status
    ENTITY_STATUS_REQUEST = 0x4001
    ENTITY_STATUS_RESPONSE = 0x4002
    
    # Diagnostic power mode
    POWER_MODE_INFO_REQUEST = 0x4003
    POWER_MODE_INFO_RESPONSE = 0x4004
    
    # Diagnostic messages
    DIAGNOSTIC_MESSAGE = 0x8001
    DIAGNOSTIC_MESSAGE_ACK = 0x8002
    DIAGNOSTIC_MESSAGE_NACK = 0x8003


class DoIPHeader:
    """DoIP Generic Header Structure
    
    Structure (8 bytes):
    - Protocol Version (1 byte)
    - Inverse Protocol Version (1 byte)
    - Payload Type (2 bytes)
    - Payload Length (4 bytes)
    """
    
    HEADER_SIZE = 8
    SYNC_PATTERN = bytes([PROTOCOL_VERSION, ~PROTOCOL_VERSION & 0xFF])
    
    @staticmethod
    def pack(payload_type, payload_length):
        """Pack DoIP header
        
        Args:
            payload_type: Payload type (2 bytes)
            payload_length: Length of payload (4 bytes)
            
        Returns:
            bytes: Packed header (8 bytes)
        """
        inverse_version = ~PROTOCOL_VERSION & 0xFF
        return struct.pack('!BBHI', 
                          PROTOCOL_VERSION, 
                          inverse_version,
                          payload_type, 
                          payload_length)
    
    @staticmethod
    def unpack(header_bytes):
        """Unpack DoIP header
        
        Args:
            header_bytes: Header bytes (8 bytes)
            
        Returns:
            dict: Unpacked header fields or None if invalid
        """
        if len(header_bytes) < DoIPHeader.HEADER_SIZE:
            return None
            
        protocol_version, inverse_version, payload_type, payload_length = \
            struct.unpack('!BBHI', header_bytes[:DoIPHeader.HEADER_SIZE])
        
        # Validate protocol version
        if protocol_version != PROTOCOL_VERSION:
            return None
        
        if inverse_version != (~PROTOCOL_VERSION & 0xFF):
            return None
        
        return {
            'protocol_version': protocol_version,
            'inverse_version': inverse_version,
            'payload_type': payload_type,
            'payload_length': payload_length
        }
    
    @staticmethod
    def validate(header_bytes):
        """Validate DoIP header format
        
        Args:
            header_bytes: Header bytes to validate
            
        Returns:
            tuple: (is_valid, error_code)
        """
        if len(header_bytes) < DoIPHeader.HEADER_SIZE:
            return False, NACK_INCORRECT_PATTERN_FORMAT
        
        protocol_version = header_bytes[0]
        inverse_version = header_bytes[1]
        
        if protocol_version != PROTOCOL_VERSION:
            return False, NACK_INCORRECT_PATTERN_FORMAT
        
        if inverse_version != (~PROTOCOL_VERSION & 0xFF):
            return False, NACK_INCORRECT_PATTERN_FORMAT
        
        return True, None


def create_generic_nack(nack_code):
    """Create Generic DoIP Header NACK message
    
    Args:
        nack_code: NACK code (1 byte)
        
    Returns:
        bytes: Complete NACK message
    """
    header = DoIPHeader.pack(PayloadType.GENERIC_NACK, 1)
    payload = struct.pack('!B', nack_code)
    return header + payload


def parse_message(data):
    """Parse incoming DoIP message
    
    Args:
        data: Raw message bytes
        
    Returns:
        dict: Parsed message with header and payload or None
    """
    if len(data) < DoIPHeader.HEADER_SIZE:
        return None
    
    header = DoIPHeader.unpack(data[:DoIPHeader.HEADER_SIZE])
    if header is None:
        return None
    
    payload_length = header['payload_length']
    if len(data) < DoIPHeader.HEADER_SIZE + payload_length:
        return None
    
    payload = data[DoIPHeader.HEADER_SIZE:DoIPHeader.HEADER_SIZE + payload_length]
    
    return {
        'header': header,
        'payload': payload
    }


def log_message(direction, payload_type, data):
    """Log DoIP message for debugging
    
    Args:
        direction: 'RX' or 'TX'
        payload_type: Payload type
        data: Message data
    """
    payload_names = {
        PayloadType.GENERIC_NACK: "Generic NACK",
        PayloadType.ROUTING_ACTIVATION_REQUEST: "Routing Activation Request",
        PayloadType.ROUTING_ACTIVATION_RESPONSE: "Routing Activation Response",
        PayloadType.ALIVE_CHECK_REQUEST: "Alive Check Request",
        PayloadType.ALIVE_CHECK_RESPONSE: "Alive Check Response",
        PayloadType.DIAGNOSTIC_MESSAGE: "Diagnostic Message",
        PayloadType.DIAGNOSTIC_MESSAGE_ACK: "Diagnostic Message ACK",
        PayloadType.DIAGNOSTIC_MESSAGE_NACK: "Diagnostic Message NACK",
    }
    
    name = payload_names.get(payload_type, f"Unknown (0x{payload_type:04X})")
    print(f"[INFO] DoIP {direction}: {name} ({len(data)} bytes)")
