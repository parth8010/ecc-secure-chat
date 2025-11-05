# ecc_keys.py
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import base64

class ECCKeyManager:
    def __init__(self):
        self.private_key = None
        self.public_key = None
        
    def generate_keys(self):
        """Generate ECC key pair using P-256 curve"""
        self.private_key = ec.generate_private_key(
            ec.SECP256R1(),  # NIST P-256 curve
            default_backend()
        )
        self.public_key = self.private_key.public_key()
        return self.public_key
    
    def serialize_public_key(self, public_key=None):
        """Serialize public key to PEM format bytes"""
        if public_key is None:
            public_key = self.public_key
            
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    def deserialize_public_key(self, public_key_bytes):
        """Deserialize public key from PEM format bytes"""
        return serialization.load_pem_public_key(
            public_key_bytes,
            backend=default_backend()
        )
    
    def get_public_key_string(self):
        """Get public key as base64 string for easy transmission"""
        public_bytes = self.serialize_public_key()
        return base64.b64encode(public_bytes).decode('utf-8')
    
    def load_public_key_from_string(self, key_string):
        """Load public key from base64 string"""
        public_bytes = base64.b64decode(key_string.encode('utf-8'))
        return self.deserialize_public_key(public_bytes)
    
    def get_key_info(self):
        """Get information about the generated keys (for demo purposes)"""
        if not self.public_key:
            return "No keys generated"
        
        public_numbers = self.public_key.public_numbers()
        return {
            'curve': 'P-256 (secp256r1)',
            'public_key_hex': self.get_public_key_string()[:50] + "...",
            'key_size': 256  # bits
        }