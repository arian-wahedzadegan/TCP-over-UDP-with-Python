import os
import struct
import logging
import socket
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .connection import Connection


# Record-layer limits (mirroring TLS 1.3): application data is split into
# records of at most MAX_RECORD_PLAINTEXT bytes, and a peer announcing a larger
# record is rejected before anything is buffered. Without the cap, a 4-byte
# header could make the receiver buffer up to 4 GiB, even before the handshake
# has authenticated the peer.
MAX_RECORD_PLAINTEXT = 16 * 1024
_NONCE_SIZE = 12
_TAG_SIZE = 16
MAX_RECORD_SIZE = MAX_RECORD_PLAINTEXT + _NONCE_SIZE + _TAG_SIZE + 256

# Handshake message types (first byte of each handshake record).
_MSG_KEY_SHARE = 0x01
_MSG_CERTIFICATE = 0x02
_MSG_SIGNATURE = 0x03
_X25519_KEY_SIZE = 32


def _cert_validity_utc(cert: x509.Certificate) -> tuple[datetime.datetime, datetime.datetime]:
    """Return (not_before, not_after) as aware UTC datetimes on any cryptography version."""
    not_before = getattr(cert, "not_valid_before_utc", None)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_before is None or not_after is None:
        not_before = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return not_before, not_after


def _cert_dns_names(cert: x509.Certificate) -> list[str]:
    """Names the certificate is valid for: SAN DNS entries, else the subject CN."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return [attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]


def verify_server_certificate(server_cert: x509.Certificate, ca_cert: x509.Certificate,
                              server_hostname: str, now: datetime.datetime | None = None) -> None:
    """
    Validate the server certificate against the trusted CA.

    Checks that the certificate was issued and signed by ``ca_cert``, that both
    certificates are inside their validity period, and that ``server_hostname``
    matches a SAN DNS name (or the CN when no SAN is present; exact,
    case-insensitive match, no wildcards). Raises ConnectionError on failure.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        server_cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise ConnectionError(f"Server certificate is not issued by the trusted CA: {e}") from e

    for label, cert in (("Server", server_cert), ("CA", ca_cert)):
        not_before, not_after = _cert_validity_utc(cert)
        if now < not_before:
            raise ConnectionError(f"{label} certificate is not valid until {not_before.isoformat()}.")
        if now > not_after:
            raise ConnectionError(f"{label} certificate expired on {not_after.isoformat()}.")

    names = [name.lower() for name in _cert_dns_names(server_cert)]
    if server_hostname.lower() not in names:
        raise ConnectionError(
            f"Server certificate is not valid for '{server_hostname}' (valid for: {', '.join(names) or 'none'})."
        )


class SecureConnection:
    def __init__(self, underlying_connection: Connection, role: str, cert_file=None, key_file=None, ca_cert_file=None,
                 server_hostname: str = 'localhost'):
        self._conn = underlying_connection
        self.role = role # 'client' or 'server'
        self.server_hostname = server_hostname # name the client expects in the server certificate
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
        if (server_pub_payload[0] != _MSG_KEY_SHARE or len(server_pub_payload) != 1 + _X25519_KEY_SIZE
                or server_cert_payload[0] != _MSG_CERTIFICATE or server_sig_payload[0] != _MSG_SIGNATURE):
            self._conn.reset()
            raise ConnectionError("Handshake failed: Malformed server handshake messages.")

        transcript += (server_pub_payload + server_cert_payload)

        try:
            server_pub_key = x25519.X25519PublicKey.from_public_bytes(server_pub_payload[1:])
            server_cert = x509.load_pem_x509_certificate(server_cert_payload[1:])
            verify_server_certificate(server_cert, self.ca_cert, self.server_hostname)
            server_cert.public_key().verify(server_sig_payload[1:], transcript, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        except (InvalidSignature, ValueError, TypeError, ConnectionError) as e:
            self._conn.reset()
            raise ConnectionError(f"Certificate or signature validation failed: {e}") from e

        shared_secret = priv_key.exchange(server_pub_key)
        self._derive_keys(shared_secret, transcript)
        logging.info(f"[{self.remote_address}] Client handshake successful.")

    def handshake_as_server(self):
        if not self.server_cert or not self.server_key:
            raise ValueError("Server certificate and key must be provided.")
        transcript = b''
        client_hello = self._recv_record()
        if not client_hello or client_hello[0] != _MSG_KEY_SHARE or len(client_hello) != 1 + _X25519_KEY_SIZE:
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
            length = struct.unpack('!L', header)[0]
            if length > MAX_RECORD_SIZE:
                logging.error(f"[{self.remote_address}] Peer announced a {length}-byte record (limit {MAX_RECORD_SIZE}). Resetting.")
                self._conn.reset()
                raise ConnectionError(f"Record too large: {length} bytes (limit {MAX_RECORD_SIZE}).")
            return self._read_exact(length, timeout)
        except (ConnectionError, socket.timeout):
            raise
        except Exception:
            return None

    def send(self, data: bytes, timeout: float | None = None) -> int:
        aead = self._client_aead if self.role == 'client' else self._server_aead
        if not aead:
            raise ConnectionError("Connection is not secure.")
        
        view = memoryview(data)
        for offset in range(0, max(len(data), 1), MAX_RECORD_PLAINTEXT):
            fragment = bytes(view[offset:offset + MAX_RECORD_PLAINTEXT])
            nonce = os.urandom(_NONCE_SIZE)
            aad = struct.pack('!Q', self._send_seq_num)
            encrypted_data = aead.encrypt(nonce, fragment, aad)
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