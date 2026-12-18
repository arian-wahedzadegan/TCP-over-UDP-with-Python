"""
Tests for the TLS-inspired security layer (protocol/secure_connection.py).

The handshake and record layer run over an in-memory connection pair, so the
tests are deterministic and need no UDP sockets. A throwaway CA and server
certificates are generated per test run.

Run with:  python -m unittest discover -s tests -v   (or: python -m pytest tests)
"""
import datetime
import os
import socket
import struct
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.x509.oid import NameOID

from protocol.secure_connection import MAX_RECORD_PLAINTEXT, MAX_RECORD_SIZE, SecureConnection

UTC = datetime.timezone.utc
RECV_TIMEOUT = 5.0


# --------------------------------------------------------------------------- #
# In-memory transport
# --------------------------------------------------------------------------- #
class _Pipe:
    def __init__(self):
        self.buf = bytearray()
        self.closed = False
        self.cond = threading.Condition()


class FakeConnection:
    """Minimal stand-in for protocol.connection.Connection (send/recv/close/reset)."""

    def __init__(self, inbound: _Pipe, outbound: _Pipe, port: int):
        self._in, self._out = inbound, outbound
        self.remote_address = ("127.0.0.1", port)
        self.was_reset = False
        self.tamper = None  # optional callable(bytes) -> bytes applied to each send()
        self.sent_chunks = []

    def send(self, data: bytes, timeout=None) -> int:
        if self.tamper:
            data = self.tamper(data)
        self.sent_chunks.append(bytes(data))
        with self._out.cond:
            self._out.buf += data
            self._out.cond.notify_all()
        return len(data)

    def inject(self, data: bytes):
        """Deliver raw bytes to this side's receive buffer (as an on-path attacker)."""
        with self._in.cond:
            self._in.buf += data
            self._in.cond.notify_all()

    def recv(self, n: int, timeout=None) -> bytes:
        with self._in.cond:
            if not self._in.cond.wait_for(lambda: self._in.buf or self._in.closed, timeout or RECV_TIMEOUT):
                raise socket.timeout("fake recv timed out")
            chunk = bytes(self._in.buf[:n])
            del self._in.buf[:n]
            return chunk

    def close(self):
        with self._out.cond:
            self._out.closed = True
            self._out.cond.notify_all()

    def reset(self):
        self.was_reset = True
        self.close()


def connection_pair():
    c2s, s2c = _Pipe(), _Pipe()
    return FakeConnection(s2c, c2s, 40000), FakeConnection(c2s, s2c, 50000)


# --------------------------------------------------------------------------- #
# Certificate factory
# --------------------------------------------------------------------------- #
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="Test CA", not_before=None, not_after=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(_name(cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - datetime.timedelta(days=1))
        .not_valid_after(not_after or now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_server_cert(ca_key, ca_cert, server_key, cn="localhost", dns_names=("localhost",),
                     not_before=None, not_after=None):
    now = datetime.datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(server_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - datetime.timedelta(days=1))
        .not_valid_after(not_after or now + datetime.timedelta(days=30))
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False)
    return builder.sign(ca_key, hashes.SHA256())


class SecureConnectionTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.ca_key, cls.ca_cert = make_ca()
        cls.server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ca_file = cls._write("ca-cert.pem", cls.ca_cert.public_bytes(serialization.Encoding.PEM))
        cls.server_key_file = cls._write("server-key.pem", cls.server_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    @classmethod
    def _write(cls, name, data):
        path = os.path.join(cls._tmp.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def server_cert_file(self, **kwargs):
        ca_key = kwargs.pop("ca_key", self.ca_key)
        ca_cert = kwargs.pop("ca_cert", self.ca_cert)
        cert = make_server_cert(ca_key, ca_cert, self.server_key, **kwargs)
        return self._write(f"server-{id(cert)}.pem", cert.public_bytes(serialization.Encoding.PEM))

    def handshake(self, cert_file=None, server_hostname=None, client_conn_hook=None, server_conn_hook=None):
        """Run both handshake halves concurrently; return (client, server, client_exc, server_exc)."""
        client_conn, server_conn = connection_pair()
        if client_conn_hook:
            client_conn_hook(client_conn)
        if server_conn_hook:
            server_conn_hook(server_conn)
        extra = {"server_hostname": server_hostname} if server_hostname else {}
        client = SecureConnection(client_conn, role="client", ca_cert_file=self.ca_file, **extra)
        server = SecureConnection(server_conn, role="server",
                                  cert_file=cert_file or self.server_cert_file(), key_file=self.server_key_file)
        errors = {}

        def run_server():
            try:
                server.handshake_as_server()
            except Exception as e:  # recorded for assertions
                errors["server"] = e

        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()
        try:
            client.handshake_as_client()
        except Exception as e:
            errors["client"] = e
        thread.join(RECV_TIMEOUT * 2)
        return client, server, errors.get("client"), errors.get("server")


# --------------------------------------------------------------------------- #
# Handshake and record layer: happy path
# --------------------------------------------------------------------------- #
class HandshakeTests(SecureConnectionTestBase):
    def test_handshake_and_bidirectional_data(self):
        client, server, c_err, s_err = self.handshake()
        self.assertIsNone(c_err)
        self.assertIsNone(s_err)

        client.send(b"hello server")
        self.assertEqual(server.recv(1024), b"hello server")
        server.send(b"hello client")
        self.assertEqual(client.recv(1024), b"hello client")

    def test_large_send_is_fragmented_into_bounded_records(self):
        client, server, c_err, _ = self.handshake()
        self.assertIsNone(c_err)
        payload = os.urandom(5 * MAX_RECORD_PLAINTEXT + 123)

        client._conn.sent_chunks.clear()
        client.send(payload)

        self.assertEqual(len(client._conn.sent_chunks), 6)
        for chunk in client._conn.sent_chunks:
            (length,) = struct.unpack("!L", chunk[:4])
            self.assertLessEqual(length, MAX_RECORD_SIZE)
        received = b""
        while len(received) < len(payload):
            received += server.recv(65536)
        self.assertEqual(received, payload)

    def test_custom_server_hostname_matches_san(self):
        cert_file = self.server_cert_file(cn="ignored-cn", dns_names=("vpn.example.org", "alt.example.org"))
        _, _, c_err, _ = self.handshake(cert_file=cert_file, server_hostname="ALT.example.org")
        self.assertIsNone(c_err)

    def test_cn_is_used_when_certificate_has_no_san(self):
        cert_file = self.server_cert_file(cn="localhost", dns_names=())
        _, _, c_err, _ = self.handshake(cert_file=cert_file)
        self.assertIsNone(c_err)


# --------------------------------------------------------------------------- #
# Certificate validation
# --------------------------------------------------------------------------- #
class CertificateValidationTests(SecureConnectionTestBase):
    def assertHandshakeRejected(self, cert_file, server_hostname=None, reason=None):
        client, _, c_err, _ = self.handshake(cert_file=cert_file, server_hostname=server_hostname)
        self.assertIsInstance(c_err, ConnectionError)
        if reason:
            self.assertIn(reason, str(c_err))
        self.assertTrue(client._conn.was_reset, "client must reset the connection on validation failure")
        self.assertIsNone(client._client_aead, "no session keys may be derived after a failed validation")

    def test_rejects_expired_server_certificate(self):
        now = datetime.datetime.now(UTC)
        cert_file = self.server_cert_file(not_before=now - datetime.timedelta(days=30),
                                          not_after=now - datetime.timedelta(days=1))
        self.assertHandshakeRejected(cert_file, reason="expired")

    def test_rejects_not_yet_valid_server_certificate(self):
        now = datetime.datetime.now(UTC)
        cert_file = self.server_cert_file(not_before=now + datetime.timedelta(days=1),
                                          not_after=now + datetime.timedelta(days=30))
        self.assertHandshakeRejected(cert_file, reason="not valid until")

    def test_rejects_hostname_mismatch(self):
        cert_file = self.server_cert_file(cn="localhost", dns_names=("attacker.example",))
        self.assertHandshakeRejected(cert_file, reason="not valid for 'localhost'")

    def test_san_takes_precedence_over_cn(self):
        # CN says localhost but SAN does not: SAN-bearing certificates are matched on SAN only.
        cert_file = self.server_cert_file(cn="localhost", dns_names=("other.example",))
        self.assertHandshakeRejected(cert_file)

    def test_rejects_certificate_from_untrusted_ca(self):
        rogue_key, rogue_cert = make_ca(cn="Test CA")  # same name, different key
        cert_file = self.server_cert_file(ca_key=rogue_key, ca_cert=rogue_cert)
        self.assertHandshakeRejected(cert_file)

    def test_rejects_substituted_server_key_share(self):
        attacker_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def swap_key_share(server_conn):
            def tamper(data):
                # Server key share record: [len:4][0x01][pub:32]
                if len(data) == 4 + 33 and data[4] == 0x01:
                    return data[:5] + attacker_pub
                return data
            server_conn.tamper = tamper

        client, _, c_err, _ = self.handshake(server_conn_hook=swap_key_share)
        self.assertIsInstance(c_err, ConnectionError)
        self.assertTrue(client._conn.was_reset)


# --------------------------------------------------------------------------- #
# Record layer and malformed input
# --------------------------------------------------------------------------- #
class RecordLayerTests(SecureConnectionTestBase):
    def test_tampered_record_is_rejected(self):
        client, server, c_err, _ = self.handshake()
        self.assertIsNone(c_err)
        client._conn.tamper = lambda data: data[:-1] + bytes([data[-1] ^ 0x01])
        client.send(b"integrity matters")
        with self.assertRaises(ConnectionError):
            server.recv(1024)

    def test_replayed_record_is_rejected(self):
        client, server, c_err, _ = self.handshake()
        self.assertIsNone(c_err)
        client._conn.sent_chunks.clear()
        client.send(b"pay 10 coins")
        self.assertEqual(server.recv(1024), b"pay 10 coins")

        server._conn.inject(client._conn.sent_chunks[-1])
        with self.assertRaises(ConnectionError):
            server.recv(1024)

    def test_oversized_record_rejected_before_handshake(self):
        client_conn, server_conn = connection_pair()
        server = SecureConnection(server_conn, role="server",
                                  cert_file=self.server_cert_file(), key_file=self.server_key_file)
        # Pre-authentication: announce a 2 GiB record and send only a few bytes.
        client_conn.send(struct.pack("!L", 2**31) + b"\x01" * 16)
        with self.assertRaises(ConnectionError):
            server.handshake_as_server()
        self.assertTrue(server_conn.was_reset)

    def test_oversized_record_rejected_after_handshake(self):
        client, server, c_err, _ = self.handshake()
        self.assertIsNone(c_err)
        client._conn.send(struct.pack("!L", MAX_RECORD_SIZE + 1))
        with self.assertRaises(ConnectionError):
            server.recv(1024)

    def test_malformed_client_hello_raises_connection_error(self):
        client_conn, server_conn = connection_pair()
        server = SecureConnection(server_conn, role="server",
                                  cert_file=self.server_cert_file(), key_file=self.server_key_file)
        short_hello = b"\x01" + b"\x00" * 5
        client_conn.send(struct.pack("!L", len(short_hello)) + short_hello)
        # accept() only handles ConnectionError-family exceptions; anything else
        # escapes without resetting the connection.
        with self.assertRaises(ConnectionError):
            server.handshake_as_server()


if __name__ == "__main__":
    unittest.main()
