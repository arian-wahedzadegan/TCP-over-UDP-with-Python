"""Regression tests for listener dispatch and bind() behavior.

Each test reproduces a defect that was verified against the previous code:

1. bind(('127.0.0.1', 0)) never recorded the kernel-assigned port, so every
   server-side Connection discarded all packets ("incorrect destination port")
   and handshakes never completed.
2. A connection that became ESTABLISHED but was not yet accepted() lived in no
   dispatch registry, so its first data packet hit the "unexpected packet"
   path and the server answered a healthy client with RST.
3. A rejected TLS upgrade raised ValueError without closing the connection,
   leaving it registered and established forever.
"""
import socket as pysock
import threading
import time
from pathlib import Path

import pytest

from protocol.tcp_socket import TCP

CA_CERT = str(Path(__file__).resolve().parent.parent / 'certs' / 'ca-cert.pem')


def free_udp_port() -> int:
    s = pysock.socket(pysock.AF_INET, pysock.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_server():
    server = TCP()
    server.bind(('127.0.0.1', free_udp_port()))
    server.listen(backlog=5)
    return server, ('127.0.0.1', server.udp_socket.getsockname()[1])


def teardown(server, client):
    server.close()
    client.close()


def test_ephemeral_bind_completes_handshake():
    server = TCP()
    server.bind(('127.0.0.1', 0))  # ephemeral port: address alone is not enough
    real_addr = server.udp_socket.getsockname()
    server.listen(backlog=5)

    client = TCP()
    try:
        conn = client.connect(real_addr)
        assert conn.state == "ESTABLISHED"
        accepted, peer = server.accept(timeout=5)
        assert peer[1] == client.udp_socket.getsockname()[1]
    finally:
        teardown(server, client)


def test_packets_before_accept_are_dispatched_not_rst():
    server, addr = make_server()
    client = TCP()
    try:
        conn = client.connect(addr)  # connect() itself sends the choice byte
        time.sleep(0.5)  # application is slow to call accept()

        accepted, peer = server.accept(timeout=5)
        assert peer[1] == client.udp_socket.getsockname()[1]
        assert conn.state != "CLOSED", "client killed by spurious RST"

        conn.send(b'ping')
        assert accepted.recv(4, timeout=5) == b'ping'
        accepted.send(b'pong')
        assert conn.recv(4, timeout=5) == b'pong'
    finally:
        teardown(server, client)


def test_rejected_tls_upgrade_closes_connection():
    server, addr = make_server()
    client = TCP()
    try:
        result = {}

        def client_thread():
            try:
                # valid CA cert so the client performs a real TLS upgrade attempt
                client.connect(addr, tls=True, ca_cert_file=CA_CERT)
                result['client'] = 'connected'
            except Exception as e:
                result['client'] = f'{type(e).__name__}'

        t = threading.Thread(target=client_thread, daemon=True)
        t.start()

        with pytest.raises(ValueError):
            server.accept(timeout=5)  # tls stays False -> must reject

        time.sleep(0.3)  # listener/maintenance cleanup tick
        client_port = client.udp_socket.getsockname()[1]
        assert ('127.0.0.1', client_port) not in server.connections, \
            "rejected connection left registered"
        t.join(timeout=2)
    finally:
        teardown(server, client)


def test_two_concurrent_clients_with_slow_accept():
    """Two clients whose choice bytes arrive while the other is being
    accepted: neither may be killed by a spurious RST (this used to fail
    whenever the second client's choice byte landed before its accept())."""
    server = TCP()
    server.bind(('127.0.0.1', free_udp_port()))
    server.listen(backlog=5)
    addr = ('127.0.0.1', server.udp_socket.getsockname()[1])

    clients = []
    accepted = {}
    try:
        for i in range(2):
            c = TCP()
            conn = c.connect(addr)  # sends choice byte right away
            clients.append((c, conn))

        time.sleep(0.5)  # application is slow to accept either client

        def do_accept():
            accepted['first'], accepted['first_peer'] = server.accept(timeout=5)
            accepted['second'], accepted['second_peer'] = server.accept(timeout=5)

        t = threading.Thread(target=do_accept, daemon=True)
        t.start()
        t.join(timeout=10)
        assert 'first' in accepted, "accept() did not return both clients"

        # echo whatever each accepted connection receives
        def echo(conn):
            try:
                data = conn.recv(16, timeout=10)
                if data:
                    conn.send(data)
            except Exception:
                pass

        for key in ('first', 'second'):
            threading.Thread(target=echo, args=(accepted[key],), daemon=True).start()

        for i, (c, conn) in enumerate(clients):
            assert conn.state != "CLOSED", f"client {i} killed by spurious RST"
            conn.send(f'hello-{i}'.encode())
        for i, (c, conn) in enumerate(clients):
            got = b''
            deadline = time.monotonic() + 10
            while len(got) < len(f'hello-{i}') and time.monotonic() < deadline:
                got += conn.recv(16, timeout=deadline - time.monotonic())
            assert got == f'hello-{i}'.encode(), f"client {i} did not receive its echo"
    finally:
        server.close()
        for c, _ in clients:
            c.close()
