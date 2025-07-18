import os
import struct
import logging
import socket
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .connection import Connection



class SecureConnection:
    def __init__(self, underlying_connection: Connection, role: str, cert_file=None, key_file=None, ca_cert_file=None):
        self._conn = underlying_connection
        self.role = role # 'client' or 'server'
        self._decrypted_buffer = b''
        self._client_aead = None
        self._server_aead = None
        self._send_seq_num, self._recv_seq_num = 0, 0
        self.server_cert = None
        self.server_key = None
        self.ca_cert = None
        if cert_file and key_file:
            with open(cert_file, "rb") as f:
                self.server_cert = x509.load_pem_x509_certificate(f.read())
            with open(key_file, "rb") as f:
                self.server_key = serialization.load_pem_private_key(f.read(), password=None)
        if ca_cert_file:
            with open(ca_cert_file, "rb") as f:
                self.ca_cert = x509.load_pem_x509_certificate(f.read())

    def _derive_keys(self, shared_secret: bytes, handshake_transcript: bytes):
        hkdf = HKDF(algorithm=hashes.SHA256(), length=64, salt=b'tcp-over-udp-tls-salt', info=handshake_transcript)
        key_material = hkdf.derive(shared_secret)
        self._client_write_key = key_material[:32]
        self._server_write_key = key_material[32:]
        self._client_aead = AESGCM(self._client_write_key)
        self._server_aead = AESGCM(self._server_write_key)

    def handshake_as_client(self):
        if not self.ca_cert: 
            raise ValueError("CA certificate must be provided for client-side validation.")
        transcript = b''
        priv_key = x25519.X25519PrivateKey.generate()
        pub_key_bytes = priv_key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        payload = b'\x01' + pub_key_bytes
        transcript += payload
        self._send_record(payload)
        
        server_response = self._recv_record()
        if server_response == b'E:TLS_NOT_SUPPORTED':
            error_message = server_response.decode('utf-8')
            logging.error(f"[{self.remote_address}] Handshake failed. Server responded with an error: {error_message}")
            raise ConnectionError(f"Server rejected TLS handshake: {error_message}")
        
        server_pub_payload = server_response
        server_cert_payload = self._recv_record()
        server_sig_payload = self._recv_record()
        
        if not all([server_pub_payload, server_cert_payload, server_sig_payload]): 
            raise ConnectionError("Handshake failed: Did not receive all server messages.")
        
        transcript += (server_pub_payload + server_cert_payload)
        
        server_pub_key = x25519.X25519PublicKey.from_public_bytes(server_pub_payload[1:])
        server_cert = x509.load_pem_x509_certificate(server_cert_payload[1:])
        
        try:
            self.ca_cert.public_key().verify(server_cert.signature, server_cert.tbs_certificate_bytes, padding.PKCS1v15(), server_cert.signature_hash_algorithm)
            if server_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != 'localhost':
                raise InvalidSignature
            server_cert.public_key().verify(server_sig_payload[1:], transcript, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        except InvalidSignature:
            self._conn.reset()
            raise ConnectionError("Certificate or signature validation failed!")
        
        shared_secret = priv_key.exchange(server_pub_key)
        self._derive_keys(shared_secret, transcript)
        logging.info(f"[{self.remote_address}] Client handshake successful.")

    def handshake_as_server(self):
        if not self.server_cert or not self.server_key:
            raise ValueError("Server certificate and key must be provided.")
        transcript = b''
        client_hello = self._recv_record()
        if not client_hello or client_hello[0] != 0x01: 
            raise ConnectionError("Invalid ClientHello.")
        transcript += client_hello
        client_pub_key = x25519.X25519PublicKey.from_public_bytes(client_hello[1:])
        
        priv_key = x25519.X25519PrivateKey.generate()
        pub_key_bytes = priv_key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        server_hello = b'\x01' + pub_key_bytes
        transcript += server_hello
        
        cert_payload = b'\x02' + self.server_cert.public_bytes(serialization.Encoding.PEM)
        transcript += cert_payload
        
        signature = self.server_key.sign(transcript, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        sig_payload = b'\x03' + signature
        
        self._send_record(server_hello)
        self._send_record(cert_payload)
        self._send_record(sig_payload)
        
        shared_secret = priv_key.exchange(client_pub_key)
        self._derive_keys(shared_secret, transcript)
        logging.info(f"[{self.remote_address}] Server handshake successful.")

    def _send_record(self, data: bytes, timeout: float | None = None):
        self._conn.send(struct.pack('!L', len(data)) + data, timeout)

    def _read_exact(self, n_bytes: int, timeout: float | None = None) -> bytes:
        chunks = []
        bytes_received = 0
        while bytes_received < n_bytes:
            chunk = self._conn.recv(n_bytes - bytes_received, timeout)
            if not chunk:
               return b''
            chunks.append(chunk)
            bytes_received += len(chunk)
        return b''.join(chunks)

    def _recv_record(self, timeout: float | None = None) -> bytes | None:
        try:
            header = self._read_exact(4, timeout)
            if not header:
                return b''
            return self._read_exact(struct.unpack('!L', header)[0], timeout)
        except (ConnectionError, socket.timeout):
            raise
        except Exception:
            return None

    def send(self, data: bytes, timeout: float | None = None) -> int:
        aead = self._client_aead if self.role == 'client' else self._server_aead
        if not aead:
            raise ConnectionError("Connection is not secure.")
        
        nonce = os.urandom(12)
        aad = struct.pack('!Q', self._send_seq_num)
        encrypted_data = aead.encrypt(nonce, data, aad)
        self._send_record(nonce + encrypted_data, timeout)
        self._send_seq_num += 1
        return len(data)

    def recv(self, buffer_size: int, timeout: float | None = None) -> bytes:
        # if we have enough data in our buffer, return it immediately
        if self._decrypted_buffer:
            data_to_return = self._decrypted_buffer[:buffer_size]
            self._decrypted_buffer = self._decrypted_buffer[buffer_size:]
            return data_to_return

        # if the buffer is empty, we must read one new record from the network
        aead = self._server_aead if self.role == 'client' else self._client_aead
        if not aead:
            raise ConnectionError("Connection is not secure.")

        encrypted_message = self._recv_record(timeout)
        if not encrypted_message:
            return b''

        nonce, ciphertext_with_tag = encrypted_message[:12], encrypted_message[12:]
        aad = struct.pack('!Q', self._recv_seq_num)
        
        try:
            decrypted_data = aead.decrypt(nonce, ciphertext_with_tag, aad)
            self._recv_seq_num += 1
            self._decrypted_buffer += decrypted_data
        except InvalidTag:
            logging.error(f"[{self.remote_address}] Decryption failed: Message integrity check failed!")
            self.reset()
            raise ConnectionError("Received a corrupted message.")

        data_to_return = self._decrypted_buffer[:buffer_size]
        self._decrypted_buffer = self._decrypted_buffer[buffer_size:]
        return data_to_return
    
    def close(self):
        self._conn.close()
    
    def reset(self):
        self._conn.reset()
    
    @property
    def remote_address(self): 
        return self._conn.remote_address