"""
DoIP Server Implementation
Main DoIP server supporting routing activation, alive check, and diagnostic messages
"""

import socket
import threading
import time
from .protocol import (
    DoIPHeader,
    PayloadType,
    parse_message,
    log_message,
    create_generic_nack
)
from .routing_activation import RoutingActivationManager
from .alive_check import AliveCheckManager
from .nack_cases import NACKHandler, RoutingActivationNACK, DiagnosticMessageNACK
from .payloads import DiagnosticMessagePayload, VehicleIdentificationPayload


class DoIPServer:
    """DoIP Server Implementation"""
    
    def __init__(self, host='127.0.0.1', port=13400, entity_address=0x0E80):
        """Initialize DoIP Server
        
        Args:
            host: Server IP address
            port: Server port (default 13400)
            entity_address: DoIP entity logical address
        """
        self.host = host
        self.port = port
        self.entity_address = entity_address
        self.vehicle_vin = "AUTOLABVIN1234567"
        self.vehicle_eid = b"EID001"
        self.vehicle_gid = b"GID001"
        
        # Server socket
        self.server_socket = None
        self.running = False
        
        # Managers
        self.routing_manager = RoutingActivationManager(
            entity_address=entity_address,
            valid_tester_addresses=None  # Accept all valid addresses
        )
        self.alive_check_manager = AliveCheckManager(entity_address=entity_address)
        
        # Active client connections: {source_address: (socket, thread)}
        self.clients = {}
        self.clients_lock = threading.Lock()
        
        # UDP socket for vehicle discovery (optional)
        self.udp_socket = None
        self.udp_port = 13400
        
    def start(self):
        """Start the DoIP server"""
        try:
            # Create TCP server socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            
            self.running = True
            
            print(f"[INFO] DoIP Server started on {self.host}:{self.port}")
            print(f"[INFO] Entity Address: 0x{self.entity_address:04X}")
            
            # Start UDP discovery listener (optional)
            self._start_udp_discovery()
            
            # Accept client connections
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    print(f"[INFO] New connection from {client_address}")
                    
                    # Handle client in separate thread
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address),
                        daemon=True
                    )
                    client_thread.start()
                    
                except Exception as e:
                    if self.running:
                        print(f"[ERROR] Error accepting connection: {e}")
                    
        except Exception as e:
            print(f"[ERROR] Failed to start server: {e}")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the DoIP server"""
        self.running = False
        
        # Close all client connections
        with self.clients_lock:
            for source_address, (client_socket, _) in list(self.clients.items()):
                try:
                    client_socket.close()
                except:
                    pass
            self.clients.clear()
        
        # Close server socket
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        # Close UDP socket
        if self.udp_socket:
            try:
                self.udp_socket.close()
            except:
                pass
        
        print("[INFO] DoIP Server stopped")
    
    def _start_udp_discovery(self):
        """Start UDP discovery service (optional feature)"""
        try:
            self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # UDP discovery should use exclusive binding to avoid packet fan-out
            # when multiple old test processes still hold the same port.
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.udp_socket.bind((self.host, self.udp_port))
            
            udp_thread = threading.Thread(target=self._udp_discovery_loop, daemon=True)
            udp_thread.start()
            
            print(f"[INFO] UDP Discovery started on {self.host}:{self.udp_port}")
        except Exception as e:
            print(f"[ERROR] Failed to start UDP discovery: {e}")
    
    def _udp_discovery_loop(self):
        """UDP discovery loop"""
        while self.running:
            try:
                data, addr = self.udp_socket.recvfrom(1024)
                print(f"[INFO] UDP Discovery RX from {addr}, {len(data)} bytes")
                
                # Parse DoIP message
                message = parse_message(data)
                if message is None:
                    print(f"[ERROR] Invalid UDP DoIP message from {addr}")
                    continue

                payload_type = message['header']['payload_type']
                payload = message['payload']
                should_announce = False

                if payload_type == PayloadType.VEHICLE_IDENTIFICATION_REQUEST:
                    parsed = VehicleIdentificationPayload.parse_request(payload)
                    should_announce = parsed is not None
                elif payload_type == PayloadType.VEHICLE_IDENTIFICATION_REQUEST_WITH_EID:
                    parsed = VehicleIdentificationPayload.parse_request(payload, with_eid=True)
                    should_announce = parsed is not None and parsed['eid'] == self.vehicle_eid
                elif payload_type == PayloadType.VEHICLE_IDENTIFICATION_REQUEST_WITH_VIN:
                    parsed = VehicleIdentificationPayload.parse_request(payload, with_vin=True)
                    should_announce = parsed is not None and parsed['vin'] == self.vehicle_vin

                if should_announce:
                    print(f"[INFO] Vehicle Identification Request from {addr}, sending announcement")
                    announcement = VehicleIdentificationPayload.create_announcement(
                        vin=self.vehicle_vin,
                        logical_address=self.entity_address,
                        eid=self.vehicle_eid,
                        gid=self.vehicle_gid,
                        further_action=0x00
                    )
                    self.udp_socket.sendto(announcement, addr)
                elif payload_type in (
                    PayloadType.VEHICLE_IDENTIFICATION_REQUEST,
                    PayloadType.VEHICLE_IDENTIFICATION_REQUEST_WITH_EID,
                    PayloadType.VEHICLE_IDENTIFICATION_REQUEST_WITH_VIN,
                ):
                    print(f"[INFO] Discovery request from {addr} did not match current VIN/EID filter")
                    
            except Exception as e:
                if self.running:
                    print(f"[ERROR] UDP discovery error: {e}")
    
    def _handle_client(self, client_socket, client_address):
        """Handle client connection
        
        Args:
            client_socket: Client socket
            client_address: Client address tuple
        """
        source_address = None
        
        try:
            buffer = b''
            
            while self.running:
                # Receive data
                data = client_socket.recv(4096)
                if not data:
                    break
                
                buffer += data
                
                # Process complete messages
                while len(buffer) >= DoIPHeader.HEADER_SIZE:
                    # Try to parse header
                    header = DoIPHeader.unpack(buffer[:DoIPHeader.HEADER_SIZE])
                    
                    if header is None:
                        # Invalid header, send NACK
                        is_valid, nack_msg = NACKHandler.check_header_format(buffer[:DoIPHeader.HEADER_SIZE])
                        if nack_msg:
                            client_socket.send(nack_msg)
                        buffer = b''  # Clear buffer
                        break
                    
                    payload_length = header['payload_length']
                    total_length = DoIPHeader.HEADER_SIZE + payload_length
                    
                    # Check if we have complete message
                    if len(buffer) < total_length:
                        break
                    
                    # Extract complete message
                    message_data = buffer[:total_length]
                    buffer = buffer[total_length:]
                    
                    # Parse message
                    message = parse_message(message_data)
                    if message is None:
                        continue
                    
                    # Process message
                    response = self._process_message(
                        message,
                        client_socket,
                        client_address,
                        source_address
                    )
                    
                    # Update source_address if routing was activated
                    if message['header']['payload_type'] == PayloadType.ROUTING_ACTIVATION_REQUEST:
                        from .payloads import RoutingActivationPayload
                        req = RoutingActivationPayload.parse_request(message['payload'])
                        if req and req['source_address'] in self.routing_manager.active_routes:
                            source_address = req['source_address']
                    
                    # Send response if any
                    if response:
                        client_socket.send(response)
                    
        except Exception as e:
            print(f"[ERROR] Client handler error: {e}")
        finally:
            # Cleanup
            if source_address:
                self.routing_manager.deactivate_route(source_address)
                self.alive_check_manager.unregister_connection(source_address)
                
                with self.clients_lock:
                    if source_address in self.clients:
                        del self.clients[source_address]
            
            try:
                client_socket.close()
            except:
                pass
            
            print(f"[INFO] Client disconnected: {client_address}")
    
    def _process_message(self, message, client_socket, client_address, source_address):
        """Process incoming DoIP message
        
        Args:
            message: Parsed message dict
            client_socket: Client socket
            client_address: Client address
            source_address: Known source address (if any)
            
        Returns:
            bytes: Response message or None
        """
        header = message['header']
        payload = message['payload']
        payload_type = header['payload_type']
        
        log_message('RX', payload_type, message)
        
        # Check payload type is supported
        is_valid, nack_msg = NACKHandler.check_payload_type(payload_type)
        if not is_valid:
            return nack_msg
        
        # Check message size
        is_valid, nack_msg = NACKHandler.check_message_size(header['payload_length'])
        if not is_valid:
            return nack_msg
        
        # Check payload length matches
        is_valid, nack_msg = NACKHandler.check_payload_length(
            payload_type,
            header['payload_length'],
            payload
        )
        if not is_valid:
            return nack_msg
        
        # Route to specific handler
        if payload_type == PayloadType.ROUTING_ACTIVATION_REQUEST:
            return self._handle_routing_activation(payload, client_address)
        
        elif payload_type == PayloadType.ALIVE_CHECK_REQUEST:
            return self._handle_alive_check(payload)
        
        elif payload_type == PayloadType.DIAGNOSTIC_MESSAGE:
            return self._handle_diagnostic_message(payload, source_address)
        
        else:
            print(f"[ERROR] Unsupported payload type: 0x{payload_type:04X}")
            return create_generic_nack(NACKHandler.NACK_UNKNOWN_PAYLOAD_TYPE)
    
    def _handle_routing_activation(self, payload, client_address):
        """Handle routing activation request
        
        Args:
            payload: Request payload
            client_address: Client address
            
        Returns:
            bytes: Response message
        """
        client_info = {
            'address': client_address,
            'timestamp': time.time()
        }
        
        response, response_code = self.routing_manager.process_request(payload, client_info)
        
        if response:
            log_message('TX', PayloadType.ROUTING_ACTIVATION_RESPONSE, response)
        
        return response
    
    def _handle_alive_check(self, payload):
        """Handle alive check request
        
        Args:
            payload: Request payload
            
        Returns:
            bytes: Response message
        """
        response = self.alive_check_manager.process_request(payload)
        
        if response:
            log_message('TX', PayloadType.ALIVE_CHECK_RESPONSE, response)
        
        return response
    
    def _handle_diagnostic_message(self, payload, source_address):
        """Handle diagnostic message
        
        Args:
            payload: Diagnostic message payload
            source_address: Source address (if routing activated)
            
        Returns:
            bytes: ACK/NACK message
        """
        diag_msg = DiagnosticMessagePayload.parse_message(payload)
        
        if diag_msg is None:
            print("[ERROR] Invalid diagnostic message format")
            return None
        
        msg_source = diag_msg['source_address']
        msg_target = diag_msg['target_address']
        user_data = diag_msg['user_data']
        
        print(f"[INFO] Diagnostic Message: SA=0x{msg_source:04X} -> TA=0x{msg_target:04X}, Data={len(user_data)} bytes")
        
        # Check if routing is activated for this source
        if not self.routing_manager.is_route_active(msg_source):
            print(f"[ERROR] No active route for SA=0x{msg_source:04X}")
            return DiagnosticMessageNACK.create_nack(
                msg_source,
                msg_target,
                DiagnosticMessageNACK.NACK_INVALID_SOURCE_ADDRESS,
                self.entity_address
            )
        
        # Send ACK
        ack_code = 0x00  # ACK
        ack_msg = DiagnosticMessagePayload.create_ack(
            self.entity_address,
            msg_source,
            ack_code
        )
        
        log_message('TX', PayloadType.DIAGNOSTIC_MESSAGE_ACK, ack_msg)
        
        return ack_msg


def main():
    """Main function to run DoIP server"""
    import sys
    
    # Parse command line arguments
    host = '127.0.0.1'
    port = 13400
    entity_address = 0x0E80
    
    if len(sys.argv) > 1:
        host = sys.argv[1]
    if len(sys.argv) > 2:
        port = int(sys.argv[2])
    if len(sys.argv) > 3:
        entity_address = int(sys.argv[3], 16)
    
    # Create and start server
    server = DoIPServer(host=host, port=port, entity_address=entity_address)
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n[INFO] Shutting down server...")
        server.stop()


if __name__ == '__main__':
    main()
