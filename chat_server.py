#!/usr/bin/env python3
import socket
import threading
import json
import logging
from ecc_handshake import ECCHandshake

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

class ECCChatServer:
    def __init__(self, host='0.0.0.0', port=12345):
        self.host = host
        self.port = port
        self.clients = {}  # {client_id: {socket, username, handshake}}
        self.socket = None
        self.running = False
        self.client_counter = 0

    def start(self):
        """Start the ECC chat server"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind((self.host, self.port))
            self.socket.listen(5)
            self.running = True
            
            logging.info(f"ECC Chat Server started on {self.host}:{self.port}")
            logging.info("Waiting for client connections...")
            
            while self.running:
                client_socket, address = self.socket.accept()
                client_thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, address)
                )
                client_thread.daemon = True
                client_thread.start()
                
        except Exception as e:
            logging.error(f"Server error: {e}")
        finally:
            self.stop()

    def handle_client(self, client_socket, address):
        """Handle individual client connection with ECC handshake"""
        client_id = self.client_counter
        self.client_counter += 1
        
        handshake = ECCHandshake()
        client_info = {
            'socket': client_socket,
            'address': address,
            'handshake': handshake,
            'username': f"User{client_id}",
            'handshake_complete': False,
            'client_id': client_id
        }
        
        self.clients[client_id] = client_info
        
        try:
            logging.info(f"New connection from {address} (Client {client_id})")
            
            # Perform ECC handshake
            if not self.perform_ecc_handshake(client_socket, handshake, client_id):
                logging.error(f"ECC handshake failed for Client {client_id}")
                return
            
            # Get username from client
            username = self.get_client_username(client_socket, client_id)
            client_info['username'] = username
            client_info['handshake_complete'] = True
            
            logging.info(f"Client {client_id} authenticated as: {username}")
            
            # Send welcome message
            welcome_msg = {
                'type': 'system',
                'message': f"Welcome {username}! ECC secure connection established."
            }
            self.send_json(client_socket, welcome_msg)
            
            # Notify other clients
            join_msg = {
                'type': 'system', 
                'message': f"{username} joined the chat"
            }
            self.broadcast(join_msg, exclude_client=client_id)
            
            # Handle normal messages
            self.handle_client_messages(client_socket, client_id, username)
            
        except Exception as e:
            logging.error(f"Error handling Client {client_id}: {e}")
        finally:
            # Cleanup on disconnect
            if client_id in self.clients:
                username = self.clients[client_id]['username']
                del self.clients[client_id]
                leave_msg = {
                    'type': 'system',
                    'message': f"{username} left the chat"
                }
                self.broadcast(leave_msg)
                logging.info(f"Client {username} disconnected")
            client_socket.close()

    def perform_ecc_handshake(self, client_socket, handshake, client_id):
        """Perform ECC handshake with client"""
        try:
            logging.info(f"Starting ECC handshake with Client {client_id}")
            
            # Step 1: Receive client's handshake
            client_handshake = self.receive_json(client_socket)
            if not client_handshake or client_handshake.get('type') != 'ecc_handshake':
                logging.error(f"Invalid handshake from Client {client_id}")
                return False
            
            logging.info(f"Client {client_id} sent ECC public key")
            
            # Step 2: Process handshake and send response
            handshake_response = handshake.process_client_handshake(client_handshake)
            self.send_json(client_socket, handshake_response)
            logging.info(f"Sent ECC handshake response to Client {client_id}")
            
            # Step 3: Receive verification
            client_verification = self.receive_json(client_socket)
            if not client_verification or client_verification.get('type') != 'handshake_verify':
                logging.error(f"Invalid verification from Client {client_id}")
                return False
            
            # Step 4: Complete handshake
            completion = handshake.complete_handshake(client_verification)
            self.send_json(client_socket, completion)
            
            if completion.get('status') == 'success':
                logging.info(f"ECC handshake completed successfully with Client {client_id}")
                return True
            else:
                logging.error(f"ECC handshake failed with Client {client_id}")
                return False
                
        except Exception as e:
            logging.error(f"ECC handshake error with Client {client_id}: {e}")
            return False

    def get_client_username(self, client_socket, client_id):
        """Get username from client after handshake"""
        try:
            username_data = self.receive_json(client_socket)
            if username_data and username_data.get('type') == 'username':
                return username_data['username']
            return f"User{client_id}"
        except:
            return f"User{client_id}"

    def handle_client_messages(self, client_socket, client_id, username):
        """Handle normal text messages from client"""
        buffer = ""
        while self.running:
            try:
                data = client_socket.recv(1024).decode('utf-8')
                if not data:
                    break
                
                buffer += data
                while '\n' in buffer:
                    line, buffer = buffer.split('\n', 1)
                    if line.strip():
                        self.process_client_message(line, client_id, username)
                        
            except Exception as e:
                logging.error(f"Error handling messages from {username}: {e}")
                break

    def process_client_message(self, message_json, sender_id, sender_username):
        """Process and broadcast client message"""
        try:
            data = json.loads(message_json)
            
            if data['type'] == 'message':
                # Create message with sender info
                message_data = {
                    'type': 'message',
                    'sender': sender_username,
                    'message': data['message'],
                    'timestamp': data.get('timestamp')
                }
                
                # Broadcast to all other clients
                self.broadcast(message_data, exclude_client=sender_id)
                logging.info(f"Message from {sender_username}: {data['message']}")
                
        except Exception as e:
            logging.error(f"Error processing message: {e}")

    def broadcast(self, message, exclude_client=None):
        """Broadcast message to all clients except specified one"""
        message_json = json.dumps(message) + '\n'
        for client_id, client_info in self.clients.items():
            if client_id != exclude_client and client_info['handshake_complete']:
                try:
                    client_info['socket'].send(message_json.encode('utf-8'))
                except Exception as e:
                    logging.error(f"Error sending to {client_info['username']}: {e}")

    def send_json(self, socket, data):
        """Send JSON data to socket"""
        try:
            json_data = json.dumps(data) + '\n'
            socket.send(json_data.encode('utf-8'))
        except Exception as e:
            raise e

    def receive_json(self, socket):
        """Receive JSON data from socket"""
        try:
            data = socket.recv(4096).decode('utf-8')
            if data:
                return json.loads(data)
        except:
            return None

    def stop(self):
        """Stop the server"""
        self.running = False
        if self.socket:
            self.socket.close()
        logging.info("Server stopped")

    def get_server_status(self):
        """Get server status information"""
        return {
            'host': self.host,
            'port': self.port,
            'running': self.running,
            'connected_clients': len(self.clients),
            'total_clients_served': self.client_counter
        }

if __name__ == "__main__":
    server = ECCChatServer()
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.stop()