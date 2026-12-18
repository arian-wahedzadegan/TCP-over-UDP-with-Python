"""End-to-end tests over real loopback sockets.

These exercise the full pipeline - three-way handshake, packet dispatch,
chunking, congestion window, retransmission and echo - using the public
TCP class, the way the bundled chat/file-transfer applications use it.
"""
import socket as pysock
import threading
import time

import pytest

from protocol.tcp_socket import TCP


def free_udp_port() -> int:
    s = pysock.socket(pysock.AF_INET, pysock.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class EchoServer:
    """Background accept() loop that echoes everything back per connection."""

    def __init__(self):
        self.server = TCP()
        self.server.bind(('127.0.0.1', free_udp_port()))
        self.server.listen(backlog=5)
        self.address = ('127.0.0.1', self.server.udp_socket.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        try:
            while True:
                conn, addr = self.server.accept(timeout=5)
                worker = threading.Thread(target=self._serve, args=(conn,), daemon=True)
                worker.start()
        except Exception:
            return  # accept timed out or socket closed

    @staticmethod
    def _serve(conn):
        try:
            while True:
                data = conn.recv(1400, timeout=15)
                if not data:
                    return
                conn.send(data)
        except Exception:
            return

    def close(self):
        self.server.close()


@pytest.fixture
def echo_server():
    srv = EchoServer()
    yield srv
    srv.close()


def recv_until(conn, total, timeout=20.0):
    received = b''
    deadline = time.monotonic() + timeout
    while len(received) < total:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        received += conn.recv(1400, timeout=remaining)
    return received


def test_echo_small_message(echo_server):
    client = TCP()
    conn = client.connect(echo_server.address)
    try:
        conn.send(b'ping')
        assert recv_until(conn, 4, timeout=10) == b'ping'
    finally:
        client.close()


def test_echo_64k_pattern(echo_server):
    """64 KiB deterministic pattern: exercises chunking, the congestion
    window and delayed ACKs in both directions."""
    client = TCP()
    conn = client.connect(echo_server.address)
    try:
        payload = bytes(range(256)) * 256  # exactly 64 KiB
        conn.send(payload)
        assert recv_until(conn, len(payload)) == payload
    finally:
        client.close()
