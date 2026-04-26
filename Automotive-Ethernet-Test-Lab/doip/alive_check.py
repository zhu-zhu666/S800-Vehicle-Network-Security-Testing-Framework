"""
DoIP Alive Check Mechanism
Handles alive check requests and responses to maintain connection state
"""

import time
import threading
from .protocol import PayloadType
from .payloads import AliveCheckPayload


class AliveCheckManager:
    """Manages DoIP alive check mechanism"""
    
    def __init__(self, entity_address, check_interval=30, timeout=5):
        """Initialize alive check manager
        
        Args:
            entity_address: DoIP entity source address
            check_interval: Interval between checks (seconds)
            timeout: Timeout for response (seconds)
        """
        self.entity_address = entity_address
        self.check_interval = check_interval
        self.timeout = timeout
        
        # Track alive check state for each connection
        # {source_address: {'last_check': timestamp, 'alive': bool}}
        self.connection_states = {}
        
        # Auto-check thread (optional)
        self.auto_check_enabled = False
        self.auto_check_thread = None
    
    def process_request(self, payload):
        """Process incoming alive check request
        
        Args:
            payload: Request payload bytes
            
        Returns:
            bytes: Alive check response message
        """
        request = AliveCheckPayload.parse_request(payload)
        
        if request is None:
            print("[ERROR] Invalid Alive Check Request")
            return None
        
        print(f"[INFO] Alive Check Request received")
        
        # Create response
        response = AliveCheckPayload.create_response(self.entity_address)
        print(f"[INFO] Sending Alive Check Response: SA=0x{self.entity_address:04X}")
        
        return response
    
    def create_request(self):
        """Create an alive check request message
        
        Returns:
            bytes: Alive check request message
        """
        from .protocol import DoIPHeader
        
        # Alive check request has no payload
        header = DoIPHeader.pack(PayloadType.ALIVE_CHECK_REQUEST, 0)
        return header
    
    def send_alive_check(self, connection, source_address):
        """Send alive check to a specific connection
        
        Args:
            connection: Socket connection
            source_address: Source address to track
            
        Returns:
            bool: True if check successful
        """
        try:
            request = self.create_request()
            connection.send(request)
            
            print(f"[INFO] Sent Alive Check Request to SA=0x{source_address:04X}")
            
            # Update state
            self.connection_states[source_address] = {
                'last_check': time.time(),
                'alive': True
            }
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Failed to send alive check: {e}")
            return False
    
    def register_connection(self, source_address):
        """Register a new connection for alive checking
        
        Args:
            source_address: Source address
        """
        self.connection_states[source_address] = {
            'last_check': time.time(),
            'alive': True
        }
        print(f"[INFO] Registered connection for alive check: SA=0x{source_address:04X}")
    
    def unregister_connection(self, source_address):
        """Unregister a connection
        
        Args:
            source_address: Source address
        """
        if source_address in self.connection_states:
            del self.connection_states[source_address]
            print(f"[INFO] Unregistered connection: SA=0x{source_address:04X}")
    
    def is_connection_alive(self, source_address):
        """Check if connection is considered alive
        
        Args:
            source_address: Source address
            
        Returns:
            bool: True if alive
        """
        if source_address not in self.connection_states:
            return False
        
        state = self.connection_states[source_address]
        
        # Check if last check was within acceptable timeframe
        time_since_check = time.time() - state['last_check']
        
        if time_since_check > self.check_interval + self.timeout:
            return False
        
        return state['alive']
    
    def mark_connection_dead(self, source_address):
        """Mark a connection as dead
        
        Args:
            source_address: Source address
        """
        if source_address in self.connection_states:
            self.connection_states[source_address]['alive'] = False
            print(f"[ERROR] Connection marked as dead: SA=0x{source_address:04X}")
    
    def update_last_activity(self, source_address):
        """Update last activity timestamp for a connection
        
        Args:
            source_address: Source address
        """
        if source_address in self.connection_states:
            self.connection_states[source_address]['last_check'] = time.time()
    
    def start_auto_check(self, connections_dict):
        """Start automatic alive check thread (optional feature)
        
        Args:
            connections_dict: Dictionary of active connections {source_address: socket}
        """
        if self.auto_check_enabled:
            return
        
        self.auto_check_enabled = True
        self.auto_check_thread = threading.Thread(
            target=self._auto_check_loop,
            args=(connections_dict,),
            daemon=True
        )
        self.auto_check_thread.start()
        print("[INFO] Auto alive check started")
    
    def stop_auto_check(self):
        """Stop automatic alive check thread"""
        self.auto_check_enabled = False
        if self.auto_check_thread:
            self.auto_check_thread.join(timeout=1)
        print("[INFO] Auto alive check stopped")
    
    def _auto_check_loop(self, connections_dict):
        """Auto check loop (runs in separate thread)
        
        Args:
            connections_dict: Dictionary of active connections
        """
        while self.auto_check_enabled:
            time.sleep(self.check_interval)
            
            for source_address, connection in list(connections_dict.items()):
                try:
                    self.send_alive_check(connection, source_address)
                except Exception as e:
                    print(f"[ERROR] Auto alive check failed for SA=0x{source_address:04X}: {e}")
                    self.mark_connection_dead(source_address)
