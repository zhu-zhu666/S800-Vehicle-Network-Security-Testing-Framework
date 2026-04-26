"""
DoIP Payload Handling
Handles parsing and construction of various DoIP payload types
"""

import struct
from .protocol import DoIPHeader, PayloadType


class RoutingActivationPayload:
    """Routing Activation Request/Response Payload Handler"""
    
    @staticmethod
    def parse_request(payload):
        """Parse Routing Activation Request
        
        Payload structure (7 bytes minimum):
        - Source Address (2 bytes)
        - Activation Type (1 byte)
        - Reserved (4 bytes)
        
        Args:
            payload: Payload bytes
            
        Returns:
            dict: Parsed fields or None
        """
        if len(payload) < 7:
            return None
        
        source_address, activation_type = struct.unpack('!HB', payload[:3])
        reserved = payload[3:7]
        
        return {
            'source_address': source_address,
            'activation_type': activation_type,
            'reserved': reserved
        }
    
    @staticmethod
    def create_response(tester_address, entity_address, response_code, reserved=None):
        """Create Routing Activation Response
        
        Payload structure (9 bytes minimum):
        - Tester Logical Address (2 bytes)
        - DoIP Entity Logical Address (2 bytes)
        - Routing Activation Response Code (1 byte)
        - Reserved (4 bytes)
        
        Args:
            tester_address: Tester logical address
            entity_address: DoIP entity logical address
            response_code: Response code
            reserved: Optional reserved bytes (4 bytes)
            
        Returns:
            bytes: Complete response message
        """
        if reserved is None:
            reserved = bytes([0x00, 0x00, 0x00, 0x00])
        
        payload = struct.pack('!HHB', tester_address, entity_address, response_code)
        payload += reserved[:4]
        
        header = DoIPHeader.pack(PayloadType.ROUTING_ACTIVATION_RESPONSE, len(payload))
        return header + payload


class AliveCheckPayload:
    """Alive Check Request/Response Payload Handler"""
    
    @staticmethod
    def parse_request(payload):
        """Parse Alive Check Request
        
        The Alive Check Request has no payload (0 bytes)
        
        Args:
            payload: Payload bytes
            
        Returns:
            dict: Empty dict if valid, None otherwise
        """
        if len(payload) == 0:
            return {}
        return None
    
    @staticmethod
    def create_response(source_address):
        """Create Alive Check Response
        
        Payload structure (2 bytes):
        - Source Address (2 bytes)
        
        Args:
            source_address: DoIP entity source address
            
        Returns:
            bytes: Complete response message
        """
        payload = struct.pack('!H', source_address)
        header = DoIPHeader.pack(PayloadType.ALIVE_CHECK_RESPONSE, len(payload))
        return header + payload


class DiagnosticMessagePayload:
    """Diagnostic Message Payload Handler (0x8001/0x8002)"""
    
    @staticmethod
    def parse_message(payload):
        """Parse Diagnostic Message
        
        Payload structure (4+ bytes):
        - Source Address (2 bytes)
        - Target Address (2 bytes)
        - User Data (variable length)
        
        Args:
            payload: Payload bytes
            
        Returns:
            dict: Parsed fields or None
        """
        if len(payload) < 4:
            return None
        
        source_address, target_address = struct.unpack('!HH', payload[:4])
        user_data = payload[4:]
        
        return {
            'source_address': source_address,
            'target_address': target_address,
            'user_data': user_data
        }
    
    @staticmethod
    def create_ack(source_address, target_address, ack_code, previous_message_data=None):
        """Create Diagnostic Message Positive/Negative ACK
        
        Payload structure (5+ bytes):
        - Source Address (2 bytes)
        - Target Address (2 bytes)
        - ACK Code (1 byte)
        - Previous Diagnostic Message Data (optional, variable)
        
        Args:
            source_address: DoIP entity source address
            target_address: Target address
            ack_code: ACK code
            previous_message_data: Optional previous message data
            
        Returns:
            bytes: Complete ACK message
        """
        payload = struct.pack('!HHB', source_address, target_address, ack_code)
        
        if previous_message_data:
            payload += previous_message_data
        
        header = DoIPHeader.pack(PayloadType.DIAGNOSTIC_MESSAGE_ACK, len(payload))
        return header + payload
    
    @staticmethod
    def create_nack(source_address, target_address, nack_code, previous_message_data=None):
        """Create Diagnostic Message Negative ACK
        
        Payload structure (5+ bytes):
        - Source Address (2 bytes)
        - Target Address (2 bytes)
        - NACK Code (1 byte)
        - Previous Diagnostic Message Data (optional, variable)
        
        Args:
            source_address: DoIP entity source address
            target_address: Target address
            nack_code: NACK code
            previous_message_data: Optional previous message data
            
        Returns:
            bytes: Complete NACK message
        """
        payload = struct.pack('!HHB', source_address, target_address, nack_code)
        
        if previous_message_data:
            payload += previous_message_data
        
        header = DoIPHeader.pack(PayloadType.DIAGNOSTIC_MESSAGE_NACK, len(payload))
        return header + payload
    
    @staticmethod
    def create_message(source_address, target_address, user_data):
        """Create Diagnostic Message
        
        Args:
            source_address: Source logical address
            target_address: Target logical address
            user_data: Diagnostic data
            
        Returns:
            bytes: Complete diagnostic message
        """
        payload = struct.pack('!HH', source_address, target_address)
        payload += user_data
        
        header = DoIPHeader.pack(PayloadType.DIAGNOSTIC_MESSAGE, len(payload))
        return header + payload


class VehicleIdentificationPayload:
    """Vehicle Identification Payload Handler"""
    
    @staticmethod
    def parse_request(payload, with_eid=False, with_vin=False):
        """Parse Vehicle Identification Request
        
        Args:
            payload: Payload bytes
            with_eid: True if request includes EID
            with_vin: True if request includes VIN
            
        Returns:
            dict: Parsed fields or None
        """
        if with_eid:
            if len(payload) < 6:
                return None
            eid = payload[:6]
            return {'eid': eid}
        
        if with_vin:
            if len(payload) < 17:
                return None
            vin = payload[:17].decode('ascii', errors='ignore')
            return {'vin': vin}
        
        # Generic request has no payload
        if len(payload) == 0:
            return {}
        
        return None
    
    @staticmethod
    def create_announcement(vin, logical_address, eid, gid, further_action=0x00):
        """Create Vehicle Announcement Message
        
        Payload structure (33 bytes minimum):
        - VIN (17 bytes)
        - Logical Address (2 bytes)
        - EID (6 bytes)
        - GID (6 bytes)
        - Further Action Required (1 byte)
        - VIN/GID Sync Status (1 byte, optional)
        
        Args:
            vin: Vehicle Identification Number (17 chars)
            logical_address: DoIP entity logical address
            eid: Entity Identification (6 bytes)
            gid: Group Identification (6 bytes)
            further_action: Further action byte
            
        Returns:
            bytes: Complete announcement message
        """
        # Ensure VIN is 17 bytes
        vin_bytes = vin.encode('ascii')[:17].ljust(17, b'\x00')
        
        payload = vin_bytes
        payload += struct.pack('!H', logical_address)
        payload += eid[:6]
        payload += gid[:6]
        payload += struct.pack('!B', further_action)
        
        header = DoIPHeader.pack(PayloadType.VEHICLE_ANNOUNCEMENT, len(payload))
        return header + payload
