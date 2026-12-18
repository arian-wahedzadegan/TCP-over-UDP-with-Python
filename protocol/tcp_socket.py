import threading
import time
import random
import queue
import logging
import struct
import socket

from .packet import Packet
from .connection import Connection
from .secure_connection import SecureConnection
from .common import *


class TCP:
    """
    The main user-facing class that mimics a TCP socket.
    Used to initiate and accept connections.
    """
    def __init__(self, max_recv_buffer_size=65535) -> None:
        self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.local_address = None
        
        self.connections = {}  # (addr) -> Connection
        self.syn_queue = {}
        self.accept_queue = None
        
        self.connections_lock = threading.Lock()
        self.is_running = False
        self.listener_thread = None
        self.maintenance_thread = None
        self.max_recv_buffer_size = max_recv_buffer_size
        logging.info("TCP socket object created.")



    def bind(self, address: tuple[str, int]) -> None:
        """
        Binds the underlying UDP socket to a local address and port.
        """
        self.udp_socket.bind(address)
        # Refresh from the OS: with an ephemeral port (port 0) the caller's
        # address does not contain the port the kernel actually assigned, and
        # every Connection builds its dst_port check and packet headers from
        # local_address.
        self.local_address = self.udp_socket.getsockname()
        logging.info(f"Socket bound to {self.local_address}")


    def listen(self, backlog: int = 10) -> None:
        """
        Puts the socket in a listening state for incoming connections.
        """
        if self.is_running:
            return
        self.is_running = True
        self.accept_queue = queue.Queue(maxsize=backlog)
        # .put() in queue will block if the queue is full, waiting for the maintenance thread to consume items.
        
        self.listener_thread = threading.Thread(target=self._listen_loop, daemon=True)
        self.listener_thread.start()

        self.maintenance_thread = threading.Thread(target=self._maintenance_loop, daemon=True)
        self.maintenance_thread.start()

    
    def accept(self, timeout: float | None = None, tls: bool = False, cert_file: str = None, key_file: str = None) -> tuple[Connection | SecureConnection, tuple[str, int]]:
        """
        Blocks and waits for a new connection. If tls=True, performs a TLS handshake.
        Returns a (Connection or SecureConnection, address) tuple.
        """
        logging.debug(f"Waiting for a connection with timeout={timeout}...")
        
        try:
            base_conn = self.accept_queue.get(block=True, timeout=timeout)
            addr = base_conn.remote_address
            logging.info(f"Application is accepting connection from {base_conn.remote_address}")
        except queue.Empty:
            raise socket.timeout("accept timed out")
        
        with self.connections_lock:
            self.connections[addr] = base_conn
        try:
            choice_byte = base_conn.recv(1, timeout=10.0)

            if choice_byte == b'\x01': # Client wants TLS
                if not (cert_file and key_file and tls):
                    logging.warning(f"[{addr}] Rejected TLS connection attempt on a non-TLS configured port.")
                    # Send a specific error message before closing
                    rejection_msg = b'E:TLS_NOT_SUPPORTED'
                    header = struct.pack('!L', len(rejection_msg))
                    base_conn.send(header + rejection_msg)
                    # Close the connection; otherwise it stays registered and
                    # established forever after the ValueError propagates.
                    base_conn.reset()
                    raise ValueError("cert_file and key_file are required to accept a TLS connection.")
                
                logging.info(f"[{addr}] Client requested TLS. Upgrading connection...")
                secure_conn = SecureConnection(base_conn, role='server', cert_file=cert_file, key_file=key_file)
                secure_conn.handshake_as_server()
                
                with self.connections_lock:
                    self.connections[addr] = secure_conn
                return secure_conn, addr

            elif choice_byte == b'\x00': # Client wants plaintext
                logging.warning(f"[{addr}] Client requested plaintext. Proceeding with insecure connection.")
                return base_conn, addr
            
            else:
                logging.warning(f"[{addr}] Client sent invalid protocol choice. closing.")
                base_conn.reset()
                raise ConnectionAbortedError("Invalid protocol choice from client.")

        except (socket.timeout, ConnectionError, ConnectionAbortedError) as e:
            logging.error(f"[{addr}] Failed to establish application-level protocol: {e}")
            base_conn.reset()
            raise ConnectionAbortedError(f"Failed to complete protocol negotiation with {addr}") from e
    
   
    def connect(self, address: tuple[str, int], tls: bool = False, ca_cert_file: str = None) -> Connection | SecureConnection:
        """
        Initiates a three-way handshake to connect to a server.
        returns a Connection object upon success.
        If tls=True, performs a TLS handshake and returns a SecureConnection.
        """
        if not self.local_address:
            self.bind(('0.0.0.0', 0))
            self.local_address = self.udp_socket.getsockname()
        
        if not self.is_running:
            self.listen(backlog=1)

        initial_seq = random.randint(0, 2**32 - 1000) 
        # initial_seq = 2**32 - 1401
        
        def sender(packet_to_send: Packet, destination_addr=address):
            self.udp_socket.sendto(packet_to_send.to_bytes(), destination_addr)

        base_conn = Connection(self.local_address, address, sender, initial_seq, 0, State.SYN_SENT, self.max_recv_buffer_size)
        logging.info(f"Attempting to establish base connection to {address}...")

        with self.connections_lock:
            self.connections[address] = base_conn
        
        with base_conn.lock:
            syn_packet = Packet(src_port=base_conn.local_address[1], dst_port=address[1], syn=True, seq_num=base_conn.send_next, window_size=base_conn._get_current_window_size())
            current_ts = int(time.monotonic() * 1000)
            syn_packet.options['timestamp'] = (current_ts, 0)
            base_conn.send_buffer[base_conn.send_next] = (syn_packet, time.monotonic(), False)
        
        base_conn.send_next = (1 + base_conn.send_next) % (2**32)
        sender(syn_packet)
        base_conn.last_activity_time = time.monotonic()

        established = base_conn.establishment_event.wait(timeout=HANDSHAKE_TIMEOUT)
        if not established or base_conn.state != State.ESTABLISHED:
            with self.connections_lock:
                if address in self.connections:
                    del self.connections[address]
            logging.error(f"Connection to {address} timed out.")
            raise ConnectionRefusedError("Could not establish base TCP connection.")

        if tls:
            if not ca_cert_file:
                base_conn.reset()
                raise ValueError("ca_cert_file is required for a TLS connection.")
            try:
                base_conn.send(b'\x01')
                logging.info(f"[{address}] Base connection established. Upgrading to TLS...")
                secure_conn = SecureConnection(base_conn, role='client', ca_cert_file=ca_cert_file)
                secure_conn.handshake_as_client()
                
                with self.connections_lock:
                    self.connections[address] = secure_conn
                return secure_conn
            except Exception as e:
                logging.error(f"[{address}] TLS handshake failed: {e}")
                base_conn.reset()
                raise ConnectionAbortedError("TLS handshake failed.") from e
        else:
            base_conn.send(b'\x00')
            return base_conn


    def _listen_loop(self):
        """
        The CENTRAL listening loop. Receives all packets and dispatches them.
        """
        self.udp_socket.settimeout(1.0)
        while self.is_running:
            try:
                raw_data, addr = self.udp_socket.recvfrom(4096)
                logging.debug(f"Received {len(raw_data)} bytes from {addr}")
            except socket.timeout:
                continue

            packet = Packet.from_bytes(raw_data)
            if not packet:
                continue

            with self.connections_lock:
                # packet for a established or closing connection
                if addr in self.connections:
                    connection = self.connections[addr]
                    
                    if isinstance(connection, SecureConnection):
                        connection._conn._process_incoming_packet(packet)
                        if connection._conn.state == State.CLOSED:
                            del self.connections[addr]
                    else:
                        connection._process_incoming_packet(packet)
                        if connection.state == State.CLOSED:
                            del self.connections[addr]

                # packet for an incomplete connection (in handshake)
                elif addr in self.syn_queue:
                    connection = self.syn_queue[addr]
                    connection._process_incoming_packet(packet)
                    if connection.state == State.ESTABLISHED:
                        del self.syn_queue[addr]
                        # Register the connection for packet dispatch NOW.
                        # Between being queued for accept() and the application
                        # actually calling accept(), packets from this peer
                        # (e.g. the plaintext/TLS choice byte sent right after
                        # connect()) would otherwise hit the "unexpected packet"
                        # path below and answer a fresh connection with RST.
                        self.connections[addr] = connection
                        try:
                            self.accept_queue.put(connection, block=False) # non blocking
                            logging.info(f"[{addr}] Base TCP connection established, moved to accept queue.")
                        except queue.Full:
                            # If the queue is full, the server is overloaded. reject the new connection immediately.
                            logging.warning(f"[{addr}] Accept queue is full. Rejecting new connection.")
                            connection.reset()
                            del self.connections[addr]

                # new connection request
                elif packet.syn and not packet.ack:
                    logging.info(f"new SYN from {addr}. Starting handshake in background.")
                    initial_seq = random.randint(0, 10000)
                    initial_ack = (packet.seq_num + 1) % (2**32)
                    
                    def sender(packet_to_send: Packet, destination_addr=addr):
                        self.udp_socket.sendto(packet_to_send.to_bytes(), destination_addr)

                    connection = Connection(self.local_address, addr, sender, initial_seq, initial_ack, State.SYN_RECV, self.max_recv_buffer_size)
                    connection.remote_window_size = packet.window_size
                    
                    # Manually handle the timestamp from the first SYN to echo it back
                    if 'timestamp' in packet.options:
                        ts_val, _ = packet.options['timestamp']
                        connection.ts_recent = ts_val 

                    self.syn_queue[addr] = connection
                    with connection.lock:
                        syn_ack_packet = Packet(src_port=self.local_address[1], dst_port=addr[1], syn=True, ack=True, seq_num=connection.send_next, ack_num=connection.recv_next, window_size=connection._get_current_window_size())
                        connection._set_timestamp_option(syn_ack_packet)
                        connection.send_buffer[connection.send_next] = (syn_ack_packet, time.monotonic(), False)

                    connection.send_next = (1 + connection.send_next) % (2**32)
                    connection.last_activity_time = time.monotonic()
                    sender(syn_ack_packet)

                # Unexpected packet
                else:
                    if not packet.rst:
                        logging.warning(f"UNEXPECTED PACKET: {packet} from {addr}. No matching connection found.")
                        try:
                            ack_num_for_rst = (packet.seq_num + len(packet.data)) % (2**32)
                            if packet.syn or packet.fin:
                                ack_num_for_rst = (1 + ack_num_for_rst) % (2**32)
                            rst_response = Packet(src_port=packet.dst_port, dst_port=packet.src_port, rst=True, ack=True, seq_num=packet.ack_num, ack_num=ack_num_for_rst)
                            self.udp_socket.sendto(rst_response.to_bytes(), addr)
                        except ConnectionResetError:
                            logging.warning(f"Could not send RST to {addr}. Remote host may have already closed the socket.")


    def _maintenance_loop(self):
        """
        Periodically handles outbound data sending, retransmissions, and state cleanup.
        """
        while self.is_running:
            connections_to_close_due_to_idle = []
            connections_to_remove = []

            all_connections = []
            with self.connections_lock:
                all_connections = list(self.connections.values()) + list(self.syn_queue.values())

            for conn in all_connections:
                conn = conn._conn if isinstance(conn, SecureConnection) else conn
                
                with conn.lock:
                    if conn.state == State.CLOSED:
                        connections_to_remove.append(conn)
                        continue

                    curr_time = time.monotonic()
                    # retransmission logic
                    for seq, (packet, send_time, _) in list(conn.send_buffer.items()):
                        if curr_time - send_time > conn.rto:
                            logging.warning(f"[{conn.remote_address}] Retransmission Timeout for packet {seq} (RTO={conn.rto:.2f}s).")
                            conn.ssthresh = max(conn.cwnd / 2, 2 * MAX_PAYLOAD_SIZE)
                            conn.cwnd = MAX_PAYLOAD_SIZE
                            conn.send_window = min(conn.cwnd, conn.remote_window_size)
                            conn.duplicate_ack_count = 0
                            logging.info(f"[{conn.remote_address}] Timeout: ssthresh set to {conn.ssthresh:.0f}, cwnd reset to {conn.cwnd}")
                            
                            conn._set_timestamp_option(packet)
                            conn._send_packet(packet)
                            
                            conn.send_buffer[seq] = (packet, curr_time, True)
                            conn.last_activity_time = curr_time
    
                    # Persist timer logic
                    if conn.is_in_persist_mode:
                        if curr_time - conn.persist_timer_start_time > conn.persist_timeout:
                            probe_packet = Packet(src_port=conn.local_address[1], dst_port=conn.remote_address[1], data=b'', seq_num=conn.send_next, ack_num=conn.recv_next, ack=True, window_size=conn._get_current_window_size())
                            conn._set_timestamp_option(probe_packet)
                            logging.warning(f"[{conn.remote_address}] Window is zero. Sending zero-length probe.")
                            conn._send_packet(probe_packet)
                            conn.last_activity_time = curr_time
                            conn.persist_timer_start_time = curr_time
                            conn.persist_timeout = min(conn.persist_timeout * 2, 60)
                   
                    # TIME_WAIT logic
                    elif conn.state == State.TIME_WAIT and conn.time_wait_start_time is not None:
                        if curr_time - conn.time_wait_start_time > TIME_WAIT_DURATION:
                            conn.state = State.CLOSED
                            conn.new_data_event.set()
                    
                    # inactivity Check
                    elif conn.state == State.ESTABLISHED:
                        if curr_time - conn.last_activity_time > INACTIVITY_TIMEOUT:
                            connections_to_close_due_to_idle.append(conn)
            
                    # Delayed ACK logic 
                    if conn.ack_is_due and (not conn.outbound_send_buffer) and curr_time >= conn.ack_due_time:
                        logging.debug(f"[{conn.remote_address}] Delayed ACK timer expired. Sending ACK.")
                        conn._send_ack()
                        conn.last_activity_time = curr_time
                        conn.ack_is_due = False
                        
                if conn.remote_address in self.connections:
                # new Data sending logic (send multiple packets per iteration)
                    for _ in range(5):
                        chunk_to_send = None
                        with conn.outbound_buffer_lock:
                            if conn.outbound_send_buffer:
                                curr_chunk = conn.outbound_send_buffer[0]
                                with conn.lock:
                                    bytes_in_flight = (conn.send_next - conn.last_acked_seq + (2**32)) % (2**32)
                                    if bytes_in_flight + len(curr_chunk) <= conn.send_window:
                                        chunk_to_send = conn.outbound_send_buffer.popleft()
                                        conn.outbound_buffer_cond.notify()
                                    else:
                                        break
                            else:
                                break

                        if chunk_to_send:
                            with conn.lock:
                                ack_is_piggybacked = conn.ack_is_due
                                if ack_is_piggybacked:
                                    conn.ack_is_due = False

                                packet_to_send = Packet(
                                    src_port=conn.local_address[1],
                                    dst_port=conn.remote_address[1], 
                                    data=chunk_to_send,
                                    seq_num=conn.send_next,
                                    ack_num=conn.recv_next,
                                    ack=True,
                                    window_size=conn._get_current_window_size()
                                )
                                conn._set_timestamp_option(packet_to_send)
                                conn._send_packet(packet_to_send)
                                conn.send_buffer[conn.send_next] = (packet_to_send, time.monotonic(), False)
                                conn.send_next = (conn.send_next + len(chunk_to_send)) % (2**32)
                                if ack_is_piggybacked:
                                    logging.debug(f"[{conn.remote_address}] ACK piggybacked on data packet.")
                        else:
                            break

            # for idle connections
            if connections_to_remove:
                with self.connections_lock:
                    for conn in connections_to_remove:
                        addr = conn.remote_address
                        if addr in self.connections:
                            del self.connections[addr]
                            logging.info(f"[{addr}] Cleaned up closed connection.")
                        elif addr in self.syn_queue:
                            del self.syn_queue[addr]
                            logging.info(f"[{addr}] Cleaned up closed connection from syn_queue.")

            for conn in connections_to_close_due_to_idle:
                logging.warning(f"[{conn.remote_address}] Connection idle for over {INACTIVITY_TIMEOUT} seconds. Initiating close.")
                conn.close()

            time.sleep(0.01)


    
    def close(self):
        """
        Stops the listener and closes all connections gracefully.
        """
        logging.info("Closing TCP socket...")
        with self.connections_lock:
            for conn in list(self.connections.values()):
                conn.close()
        
        time.sleep(1.0) # wait until _maintenance_loop give and send FIN packets
        self.is_running = False
        if self.listener_thread: 
            self.listener_thread.join()
        if self.maintenance_thread: 
            self.maintenance_thread.join()
        self.udp_socket.close()
        logging.info("TCP socket closed.")