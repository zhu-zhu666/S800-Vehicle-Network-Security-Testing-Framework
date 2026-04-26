"""
DoIP Routing Activation Logic
Handles routing activation requests, validation, and state management
"""

from .protocol import (
    ROUTING_ACTIVATION_ACK,
    ROUTING_ACTIVATION_DENIED_UNKNOWN_SA,
    ROUTING_ACTIVATION_DENIED_SA_DIFFERENT,
    ROUTING_ACTIVATION_DENIED_SA_ACTIVE
)
from .payloads import RoutingActivationPayload


class RoutingActivationManager:
    """Manages DoIP routing activation state"""
    
    def __init__(self, entity_address, valid_tester_addresses=None):
        """Initialize routing activation manager
        
        Args:
            entity_address: DoIP entity logical address
            valid_tester_addresses: List of valid tester addresses (None = accept all)
        """
        self.entity_address = entity_address
        self.valid_tester_addresses = valid_tester_addresses
        
        # Active routing table: {source_address: client_info}
        self.active_routes = {}
        
        # Maximum number of concurrent TCP connections
        self.max_concurrent_sockets = 10
    
    def is_valid_source_address(self, source_address):
        """Check if source address is valid
        
        Args:
            source_address: Tester source address
            
        Returns:
            bool: True if valid
        """
        # If no whitelist, accept all non-zero addresses
        if self.valid_tester_addresses is None:
            return source_address != 0x0000
        
        return source_address in self.valid_tester_addresses
    
    def is_route_active(self, source_address):
        """Check if route is already active for this source address
        
        Args:
            source_address: Tester source address
            
        Returns:
            bool: True if already active
        """
        return source_address in self.active_routes

    def is_route_active_on_other_connection(self, source_address, client_info):
        """Check whether the source address is already activated by another connection."""
        route_info = self.active_routes.get(source_address)
        if route_info is None:
            return False

        existing_client = route_info.get('client_info') or {}
        return existing_client.get('address') != client_info.get('address')
    
    def has_available_socket(self):
        """Check if there's an available socket for new connection
        
        Returns:
            bool: True if available
        """
        return len(self.active_routes) < self.max_concurrent_sockets
    
    def process_request(self, payload, client_info):
        """Process routing activation request
        
        Args:
            payload: Request payload bytes
            client_info: Client connection info dict
            
        Returns:
            tuple: (response_message, response_code)
        """
        # Parse request
        request = RoutingActivationPayload.parse_request(payload)
        if request is None:
            print("[ERROR] Invalid Routing Activation Request format")
            return None, None
        
        source_address = request['source_address']
        activation_type = request['activation_type']
        
        print(f"[INFO] Routing Activation Request: SA=0x{source_address:04X}, Type=0x{activation_type:02X}")
        
        # Validation 1: Check if source address is valid
        if not self.is_valid_source_address(source_address):
            print(f"[ERROR] Invalid source address: 0x{source_address:04X}")
            response_code = ROUTING_ACTIVATION_DENIED_UNKNOWN_SA
            response = RoutingActivationPayload.create_response(
                source_address,
                self.entity_address,
                response_code
            )
            return response, response_code
        
        # Validation 2: Same SA is already active on another connection
        if self.is_route_active_on_other_connection(source_address, client_info):
            print(f"[ERROR] SA already active on another connection: SA=0x{source_address:04X}")
            response_code = ROUTING_ACTIVATION_DENIED_SA_DIFFERENT
            response = RoutingActivationPayload.create_response(
                source_address,
                self.entity_address,
                response_code
            )
            return response, response_code

        # Validation 3: Check if route already active for this source address on the same connection
        if self.is_route_active(source_address):
            print(f"[ERROR] Route already active for SA=0x{source_address:04X}")
            response_code = ROUTING_ACTIVATION_DENIED_SA_ACTIVE
            response = RoutingActivationPayload.create_response(
                source_address,
                self.entity_address,
                response_code
            )
            return response, response_code
        
        # Validation 4: Check if there's an available socket
        if not self.has_available_socket():
            print(f"[ERROR] No available socket (max={self.max_concurrent_sockets})")
            response_code = ROUTING_ACTIVATION_DENIED_UNKNOWN_SA  # Use appropriate code
            response = RoutingActivationPayload.create_response(
                source_address,
                self.entity_address,
                response_code
            )
            return response, response_code
        
        # Success: Activate routing
        self.activate_route(source_address, client_info)
        
        print(f"[INFO] Routing activated for SA=0x{source_address:04X}")
        response_code = ROUTING_ACTIVATION_ACK
        response = RoutingActivationPayload.create_response(
            source_address,
            self.entity_address,
            response_code
        )
        
        return response, response_code
    
    def activate_route(self, source_address, client_info):
        """Activate a route for the given source address
        
        Args:
            source_address: Tester source address
            client_info: Client connection info
        """
        self.active_routes[source_address] = {
            'client_info': client_info,
            'activation_time': None  # Can add timestamp if needed
        }
    
    def deactivate_route(self, source_address):
        """Deactivate a route
        
        Args:
            source_address: Tester source address
            
        Returns:
            bool: True if route was active and deactivated
        """
        if source_address in self.active_routes:
            del self.active_routes[source_address]
            print(f"[INFO] Routing deactivated for SA=0x{source_address:04X}")
            return True
        return False
    
    def get_active_routes(self):
        """Get list of active routes
        
        Returns:
            list: List of active source addresses
        """
        return list(self.active_routes.keys())
    
    def get_route_info(self, source_address):
        """Get information about an active route
        
        Args:
            source_address: Tester source address
            
        Returns:
            dict: Route info or None
        """
        return self.active_routes.get(source_address)
