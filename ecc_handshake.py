# ecc_handshake.py
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec
from ecc_keys import ECCKeyManager
import base64
import hashlib

class ECCHandshake:
    def __init__(self):
        self.key_manager = ECCKeyManager()
        self.shared_secret = None
        self.connection_verified = False
        
    def generate_handshake_message(self):
        """Generate ECC keys and create handshake message"""
        print("Generating ECC key pair...")
        self.key_manager.generate_keys()
        
        key_info = self.key_manager.get_key_info()
        print(f"   Curve: {key_info['curve']}")
        print(f"   Public Key: {key_info['public_key_hex']}")
        
        handshake_data = {
            'type': 'ecc_handshake',
            'public_key': self.key_manager.get_public_key_string(),
            'key_info': key_info
        }
        return handshake_data
    
    def process_handshake_response(self, response_data):
        """Process handshake response and perform ECDH"""
        if response_data.get('type') != 'ecc_handshake_response':
            raise ValueError("Invalid handshake response")
            
        server_public_key_str = response_data['public_key']
        
        print("Performing ECDH key exchange...")
        print(f"   Received server public key: {server_public_key_str[:50]}...")
        
        # Load server's public key
        server_public_key = self.key_manager.load_public_key_from_string(server_public_key_str)
        
        # Perform ECDH to get shared secret
        self.shared_secret = self.key_manager.private_key.exchange(
            ec.ECDH(),
            server_public_key
        )
        
        print("ECDH completed - Shared secret generated")
        
        # Verify connection by deriving a verification token
        verification_token = self._derive_verification_token()
        
        return {
            'type': 'handshake_verify',
            'verification_token': verification_token
        }
    
    def verify_handshake_completion(self, verification_data):
        """Verify that handshake was completed successfully"""
        if verification_data.get('type') != 'handshake_complete':
            return False
            
        # Both parties should have the same shared secret
        expected_token = self._derive_verification_token()
        received_token = verification_data.get('verification_token')
        
        print(f"Expected token: {expected_token}")
        print(f"Received token: {received_token}")
        
        if expected_token == received_token:
            self.connection_verified = True
            print("ECC Handshake Verified! Secure connection established")
            return True
        
        print("Handshake verification failed")
        return False
    
    def _derive_verification_token(self):
        """Derive a verification token from shared secret"""
        if not self.shared_secret:
            raise ValueError("No shared secret available")
            
        # Use simple SHA256 hash for consistent token generation
        # This ensures both server and client get the same token
        token_hash = hashlib.sha256(self.shared_secret).digest()
        return base64.b64encode(token_hash[:16]).decode('utf-8')  # First 16 bytes as token
    
    # Server-side handshake methods
    def process_client_handshake(self, client_handshake_data):
        """Process client's handshake (server-side)"""
        if client_handshake_data.get('type') != 'ecc_handshake':
            raise ValueError("Invalid client handshake")
            
        client_public_key_str = client_handshake_data['public_key']
        print(f"Received client public key: {client_public_key_str[:50]}...")
        
        # Generate server keys if not already done
        if not self.key_manager.public_key:
            self.key_manager.generate_keys()
        
        # Load client's public key
        client_public_key = self.key_manager.load_public_key_from_string(client_public_key_str)
        
        # Perform ECDH
        self.shared_secret = self.key_manager.private_key.exchange(
            ec.ECDH(),
            client_public_key
        )
        
        print("Server ECDH completed")
        
        # Return server's public key to client
        return {
            'type': 'ecc_handshake_response',
            'public_key': self.key_manager.get_public_key_string(),
            'message': 'ECDH key exchange completed'
        }
    
    def complete_handshake(self, client_verification):
        """Complete handshake (server-side)"""
        if client_verification.get('type') != 'handshake_verify':
            raise ValueError("Invalid verification")
            
        # Verify client's token matches our derived token
        expected_token = self._derive_verification_token()
        client_token = client_verification.get('verification_token')
        
        print(f"Server expected token: {expected_token}")
        print(f"Server received token: {client_token}")
        
        if expected_token == client_token:
            self.connection_verified = True
            print("Server: Handshake verified with client")
            
            return {
                'type': 'handshake_complete',
                'verification_token': expected_token,
                'status': 'success',
                'message': 'ECC secure connection established'
            }
        else:
            return {
                'type': 'handshake_failed',
                'status': 'failed',
                'message': 'Handshake verification failed'
            }
    
    def get_handshake_status(self):
        """Get current handshake status"""
        return {
            'keys_generated': self.key_manager.public_key is not None,
            'shared_secret_established': self.shared_secret is not None,
            'connection_verified': self.connection_verified,
            'public_key': self.key_manager.get_public_key_string()[:50] + "..." if self.key_manager.public_key else None
        }