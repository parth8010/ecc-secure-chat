import socket
import threading
import json
import time
import os
import sys

# Add current directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

from ecc_handshake import ECCHandshake

class ECCChatClient:
    def __init__(self, server_host='localhost', server_port=12345):
        self.server_host = server_host
        self.server_port = server_port
        self.socket = None
        self.connected = False
        self.username = None
        self.client_id = None
        self.handshake = ECCHandshake()

    def connect(self):
        """Connect to server and perform ECC handshake"""
        try:
            print(f"Connecting to server at {self.server_host}:{self.server_port}...")
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.server_host, self.server_port))
            self.connected = True
            
            print("TCP connection established")
            print("Starting ECC handshake...")
            
            # Perform ECC handshake
            if not self.perform_ecc_handshake():
                print("ECC handshake failed")
                return False
            
            print("ECC handshake completed successfully")
            
            # Send username to server
            self.send_username()
            
            # Start message receiving thread
            receive_thread = threading.Thread(target=self.receive_messages)
            receive_thread.daemon = True
            receive_thread.start()
            
            return True
            
        except Exception as e:
            print(f"Connection failed: {e}")
            return False

    def perform_ecc_handshake(self):
        """Perform ECC handshake with server"""
        try:
            print("Step 1: Generating ECC keys and sending handshake...")
            
            # Step 1: Generate keys and send handshake
            handshake_msg = self.handshake.generate_handshake_message()
            self.send_json(handshake_msg)
            
            # Step 2: Receive server response
            print("Step 2: Waiting for server response...")
            response = self.receive_json()
            if not response or response.get('type') != 'ecc_handshake_response':
                print("Invalid server response")
                return False
            
            # Step 3: Process response and send verification
            print("Step 3: Processing server response and performing ECDH...")
            verify_msg = self.handshake.process_handshake_response(response)
            self.send_json(verify_msg)
            
            # Step 4: Receive handshake completion
            print("Step 4: Waiting for handshake completion...")
            completion = self.receive_json()
            if not completion or not self.handshake.verify_handshake_completion(completion):
                print("Handshake verification failed")
                return False
            
            return True
            
        except Exception as e:
            print(f"ECC handshake error: {e}")
            return False

    def send_username(self):
        """Send username to server after handshake"""
        if not self.username:
            self.username = input("Enter your username: ")
        
        username_msg = {
            'type': 'username',
            'username': self.username
        }
        self.send_json(username_msg)
        print(f"Username '{self.username}' sent to server")

    def send_message(self, message):
        """Send normal text message to server"""
        if not self.connected:
            print("Not connected to server")
            return
        
        try:
            message_data = {
                'type': 'message',
                'message': message,
                'timestamp': time.time()
            }
            
            self.send_json(message_data)
            print(f"You: {message}")
            
        except Exception as e:
            print(f"Failed to send message: {e}")

    def receive_messages(self):
        """Continuously receive messages from server"""
        buffer = ""
        while self.connected:
            try:
                data = self.socket.recv(1024).decode('utf-8')
                if not data:
                    break
                
                buffer += data
                while '\n' in buffer:
                    line, buffer = buffer.split('\n', 1)
                    if line.strip():
                        self.handle_received_message(line)
                        
            except Exception as e:
                print(f"Error receiving messages: {e}")
                break
        
        print("Disconnected from server")
        self.connected = False

    def handle_received_message(self, message_json):
        """Handle received message from server"""
        try:
            data = json.loads(message_json)
            
            if data['type'] == 'message':
                sender = data.get('sender', 'Unknown')
                message = data.get('message', '')
                print(f"{sender}: {message}")
                
            elif data['type'] == 'system':
                print(f"System: {data['message']}")
                
        except Exception as e:
            print(f"Error handling message: {e}")

    def send_json(self, data):
        """Send JSON data to server"""
        try:
            json_data = json.dumps(data) + '\n'
            self.socket.send(json_data.encode('utf-8'))
        except Exception as e:
            print(f"Send error: {e}")
            self.connected = False

    def receive_json(self):
        """Receive JSON data from server"""
        try:
            data = self.socket.recv(4096).decode('utf-8')
            if data:
                return json.loads(data)
        except Exception as e:
            print(f"Receive error: {e}")
        return None

    def get_connection_status(self):
        """Get current connection status"""
        handshake_status = self.handshake.get_handshake_status()
        return {
            'connected': self.connected,
            'username': self.username,
            'server': f"{self.server_host}:{self.server_port}",
            'handshake_complete': handshake_status['connection_verified'],
            'keys_generated': handshake_status['keys_generated']
        }

    def start_chat(self):
        """Start the chat session"""
        if not self.connect():
            return
        
        print("\n" + "="*50)
        print("ECC Secure Chat Client")
        print("="*50)
        print("ECC Handshake: COMPLETED")
        print("Secure Connection: ESTABLISHED")
        print("="*50)
        print("Start typing messages...")
        print("Commands: /status, /quit")
        print("="*50)
        
        try:
            while self.connected:
                message = input()
                if message.lower() == '/quit':
                    break
                elif message.lower() == '/status':
                    status = self.get_connection_status()
                    print("\nConnection Status:")
                    print(f"  Connected: {status['connected']}")
                    print(f"  Username: {status['username']}")
                    print(f"  Server: {status['server']}")
                    print(f"  ECC Handshake: {status['handshake_complete']}")
                    print(f"  ECC Keys Generated: {status['keys_generated']}")
                elif message.strip():
                    self.send_message(message)
                    
        except KeyboardInterrupt:
            print("\nDisconnecting...")
        finally:
            if self.socket:
                self.socket.close()
            print("Disconnected from chat server")

def main():
    print("ECC Secure Chat Client")
    print("======================")
    
    # Get server connection details
    server_host = input("Enter server host IP: ").strip()
    if not server_host:
        server_host = "localhost"
    
    server_port_input = input("Enter server port : ").strip()
    server_port = 12345
    if server_port_input:
        try:
            server_port = int(server_port_input)
        except ValueError:
            print("Invalid port, using default 12345")
    
    client = ECCChatClient(server_host, server_port)
    client.start_chat()

if __name__ == "__main__":
    main()