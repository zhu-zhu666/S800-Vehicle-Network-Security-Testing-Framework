"""
DoIP NACK Cases Handler
Handles various NACK (Negative Acknowledgment) scenarios
"""

from .protocol import (
    NACK_INCORRECT_PATTERN_FORMAT,
    NACK_UNKNOWN_PAYLOAD_TYPE,
    NACK_MESSAGE_TOO_LARGE,
    NACK_OUT_OF_MEMORY,
    NACK_INVALID_PAYLOAD_LENGTH,
    ROUTING_ACTIVATION_DENIED_UNKNOWN_SA,
    ROUTING_ACTIVATION_DENIED_SA_DIFFERENT,
    ROUTING_ACTIVATION_DENIED_SA_ACTIVE,
    ROUTING_ACTIVATION_DENIED_NO_SOCKET,
    ROUTING_ACTIVATION_DENIED_AUTH_MISSING,
    ROUTING_ACTIVATION_DENIED_REJECT,
    create_generic_nack,
    PayloadType
)
from .payloads import RoutingActivationPayload


class NACKHandler:
    """Handles various NACK scenarios for DoIP"""
    
    # Maximum message size (can be configured)
    MAX_MESSAGE_SIZE = 1024 * 1024  # 1MB
    
    # Supported payload types
    SUPPORTED_PAYLOAD_TYPES = {
        PayloadType.GENERIC_NACK,
        PayloadType.ROUTING_ACTIVATION_REQUEST,
        PayloadType.ROUTING_ACTIVATION_RESPONSE,
        PayloadType.ALIVE_CHECK_REQUEST,
        PayloadType.ALIVE_CHECK_RESPONSE,
        PayloadType.DIAGNOSTIC_MESSAGE,
        PayloadType.DIAGNOSTIC_MESSAGE_ACK,
        PayloadType.DIAGNOSTIC_MESSAGE_NACK,
    }
    
    @staticmethod
    def check_header_format(header_bytes):
        """Check if header format is correct
        
        Args:
            header_bytes: Header bytes to check
            
        Returns:
            tuple: (is_valid, nack_message)
        """
        from .protocol import DoIPHeader
        
        is_valid, error_code = DoIPHeader.validate(header_bytes)
        
        if not is_valid:
            print(f"[ERROR] Invalid header format")
            nack_msg = create_generic_nack(NACK_INCORRECT_PATTERN_FORMAT)
            return False, nack_msg
        
        return True, None
    
    @staticmethod
    def check_payload_type(payload_type):
        """Check if payload type is supported
        
        Args:
            payload_type: Payload type to check
            
        Returns:
            tuple: (is_valid, nack_message)
        """
        if payload_type not in NACKHandler.SUPPORTED_PAYLOAD_TYPES:
            print(f"[ERROR] Unknown payload type: 0x{payload_type:04X}")
            nack_msg = create_generic_nack(NACK_UNKNOWN_PAYLOAD_TYPE)
            return False, nack_msg
        
        return True, None
    
    @staticmethod
    def check_message_size(payload_length):
        """Check if message size is acceptable
        
        Args:
            payload_length: Length of payload
            
        Returns:
            tuple: (is_valid, nack_message)
        """
        if payload_length > NACKHandler.MAX_MESSAGE_SIZE:
            print(f"[ERROR] Message too large: {payload_length} bytes")
            nack_msg = create_generic_nack(NACK_MESSAGE_TOO_LARGE)
            return False, nack_msg
        
        return True, None
    
    @staticmethod
    def check_payload_length(payload_type, payload_length, actual_payload):
        """Check if payload length matches expected length
        
        Args:
            payload_type: Type of payload
            payload_length: Declared payload length
            actual_payload: Actual payload bytes
            
        Returns:
            tuple: (is_valid, nack_message)
        """
        if len(actual_payload) != payload_length:
            print(f"[ERROR] Payload length mismatch: declared={payload_length}, actual={len(actual_payload)}")
            nack_msg = create_generic_nack(NACK_INVALID_PAYLOAD_LENGTH)
            return False, nack_msg
        
        # Check minimum lengths for specific payload types
        min_lengths = {
            PayloadType.ROUTING_ACTIVATION_REQUEST: 7,
            PayloadType.DIAGNOSTIC_MESSAGE: 4,
        }
        
        if payload_type in min_lengths:
            if payload_length < min_lengths[payload_type]:
                print(f"[ERROR] Payload too short for type 0x{payload_type:04X}: {payload_length} bytes")
                nack_msg = create_generic_nack(NACK_INVALID_PAYLOAD_LENGTH)
                return False, nack_msg
        
        return True, None


class RoutingActivationNACK:
    """Specific NACK cases for Routing Activation"""
    
    @staticmethod
    def invalid_source_address(source_address, entity_address):
        """Generate NACK for invalid source address
        
        Args:
            source_address: Invalid source address
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK response
        """
        print(f"[NACK] Invalid Source Address: 0x{source_address:04X}")
        
        response = RoutingActivationPayload.create_response(
            source_address,
            entity_address,
            ROUTING_ACTIVATION_DENIED_UNKNOWN_SA
        )
        
        return response
    
    @staticmethod
    def duplicate_activation(source_address, entity_address):
        """Generate NACK for duplicate activation attempt
        
        Args:
            source_address: Source address attempting duplicate activation
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK response
        """
        print(f"[NACK] Duplicate Activation: SA=0x{source_address:04X} already active")
        
        response = RoutingActivationPayload.create_response(
            source_address,
            entity_address,
            ROUTING_ACTIVATION_DENIED_SA_ACTIVE
        )
        
        return response
    
    @staticmethod
    def invalid_logical_address(source_address, entity_address):
        """Generate NACK for invalid logical address
        
        Args:
            source_address: Invalid logical address
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK response
        """
        print(f"[NACK] Invalid Logical Address: 0x{source_address:04X}")
        
        # Use SA_DIFFERENT or UNKNOWN_SA depending on scenario
        response = RoutingActivationPayload.create_response(
            source_address,
            entity_address,
            ROUTING_ACTIVATION_DENIED_SA_DIFFERENT
        )
        
        return response
    
    @staticmethod
    def no_available_socket(source_address, entity_address):
        """Generate NACK for no available socket
        
        Args:
            source_address: Source address
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK response
        """
        print(f"[NACK] No Available Socket")
        
        response = RoutingActivationPayload.create_response(
            source_address,
            entity_address,
            ROUTING_ACTIVATION_DENIED_NO_SOCKET
        )
        
        return response
    
    @staticmethod
    def authentication_missing(source_address, entity_address):
        """Generate NACK for missing authentication
        
        Args:
            source_address: Source address
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK response
        """
        print(f"[NACK] Authentication Missing")
        
        response = RoutingActivationPayload.create_response(
            source_address,
            entity_address,
            ROUTING_ACTIVATION_DENIED_AUTH_MISSING
        )
        
        return response


class DiagnosticMessageNACK:
    """NACK cases for Diagnostic Messages"""
    
    # Diagnostic Message NACK Codes
    NACK_INVALID_SOURCE_ADDRESS = 0x02
    NACK_UNKNOWN_TARGET_ADDRESS = 0x03
    NACK_MESSAGE_TOO_LARGE = 0x04
    NACK_OUT_OF_MEMORY = 0x05
    NACK_TARGET_UNREACHABLE = 0x06
    NACK_UNKNOWN_NETWORK = 0x07
    NACK_TRANSPORT_PROTOCOL_ERROR = 0x08
    
    @staticmethod
    def create_nack(source_address, target_address, nack_code, entity_address):
        """Create diagnostic message NACK
        
        Args:
            source_address: Source address
            target_address: Target address
            nack_code: NACK code
            entity_address: DoIP entity address
            
        Returns:
            bytes: NACK message
        """
        from .payloads import DiagnosticMessagePayload
        
        nack_names = {
            DiagnosticMessageNACK.NACK_INVALID_SOURCE_ADDRESS: "Invalid Source Address",
            DiagnosticMessageNACK.NACK_UNKNOWN_TARGET_ADDRESS: "Unknown Target Address",
            DiagnosticMessageNACK.NACK_MESSAGE_TOO_LARGE: "Message Too Large",
            DiagnosticMessageNACK.NACK_OUT_OF_MEMORY: "Out of Memory",
            DiagnosticMessageNACK.NACK_TARGET_UNREACHABLE: "Target Unreachable",
            DiagnosticMessageNACK.NACK_UNKNOWN_NETWORK: "Unknown Network",
            DiagnosticMessageNACK.NACK_TRANSPORT_PROTOCOL_ERROR: "Transport Protocol Error",
        }
        
        nack_name = nack_names.get(nack_code, f"Unknown NACK 0x{nack_code:02X}")
        print(f"[NACK] Diagnostic Message: {nack_name}")
        
        nack_msg = DiagnosticMessagePayload.create_nack(
            entity_address,
            source_address,
            nack_code
        )
        
        return nack_msg
