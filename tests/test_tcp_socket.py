"""
Tests for the central UDP listener loop in protocol/tcp_socket.py.

Run with:  python -m unittest discover -s tests -v   (or: python -m pytest tests)
"""
import socket
import sys
import threading
import time
import unittest

from protocol import TCP


class _FlakyUDPSocket:
    """Fake UDP socket: raises ConnectionResetError once, then only times out."""

    def __init__(self):
        self.calls = 0
        self.lock = threading.Lock()

    def settimeout(self, _):
        pass

    def recvfrom(self, _):
        with self.lock:
            self.calls += 1
            first = self.calls == 1
        if first:
            raise ConnectionResetError(10054, "An existing connection was forcibly closed by the remote host")
        time.sleep(0.01)
        raise socket.timeout()


class ListenerLoopTests(unittest.TestCase):
    def test_listener_survives_connection_reset(self):
        tcp = TCP()
        tcp.udp_socket.close()
        fake = _FlakyUDPSocket()
        tcp.udp_socket = fake
        tcp.is_running = True
        errors = []

        def run():
            try:
                tcp._listen_loop()
            except Exception as e:  # recorded for the assertion below
                errors.append(e)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        time.sleep(0.2)
        alive = thread.is_alive()
        tcp.is_running = False
        thread.join(2)

        self.assertEqual(errors, [], "listener thread died on ConnectionResetError")
        self.assertTrue(alive)
        self.assertGreater(fake.calls, 1, "listener stopped polling the socket after the reset")

    @unittest.skipUnless(sys.platform == "win32", "WSAECONNRESET on UDP sockets is Windows-specific")
    def test_icmp_port_unreachable_does_not_stop_listener_on_windows(self):
        # Find a local UDP port with nothing listening on it.
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()

        tcp = TCP()
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        try:
            # Windows answers with ICMP port unreachable, surfaced on the next recvfrom().
            tcp.udp_socket.sendto(b"\x00", ("127.0.0.1", closed_port))
            time.sleep(1.5)  # > the listener's 1 s recv timeout
            self.assertTrue(tcp.listener_thread.is_alive(), "listener thread died after ICMP port unreachable")
        finally:
            tcp.is_running = False
            tcp.listener_thread.join(3)
            tcp.maintenance_thread.join(3)
            tcp.udp_socket.close()


if __name__ == "__main__":
    unittest.main()
