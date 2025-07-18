from __future__ import annotations
import threading
import time
import logging
import socket
from collections import deque
from .packet import Packet
from .common import *



class Connection:
    """
    Manages a single, established, reliable connection.
    It does NOT listen on the socket; it processes packets given by the TCP class.
    """
    # (str: ip, int: port) in tuples
    def __init__(self, local_address: tuple, remote_address: tuple, send_function, initial_seq: int, initial_ack: int, state: int, max_recv_buffer_size: int):
        self.local_address = local_address
        self.remote_address = remote_address
        self._send_packet = send_function
        self.state = state
        self.max_recv_buffer_size = max_recv_buffer_size
        
        # Connection State
        self.lock = threading.Lock()
        self.send_next = initial_seq  # Our next sequence number to send
        self.recv_next = initial_ack  # The sequence number we expect to receive next
        self.remote_window_size = MAX_PAYLOAD_SIZE  # (rwnd), Start with a safe default

        # Congestion Control Variables
        self.cwnd = MAX_PAYLOAD_SIZE
        # self.cwnd = 4*MAX_PAYLOAD_SIZE
        self.ssthresh = max_recv_buffer_size
        self.duplicate_ack_count = 0
        self.last_acked_seq = initial_seq
        self.send_window = min(self.cwnd, self.remote_window_size)
        
        # Buffers
        self.send_buffer = {}  # {seq: (packet, send_time, retransmitted_flag)} (we didn't use retransmitted_flag in this code)
        self.recv_buffer = {}  # {seq: packet} - for out-of-order packets
        self.outbound_send_buffer = deque()
        self.outbound_buffer_lock = threading.Lock()
        self.in_order_data = b''
        self.outbound_buffer_cond = threading.Condition(self.outbound_buffer_lock) # Condition variable for send
        
        # Concurrency Events
        self.new_data_event = threading.Event()
        self.establishment_event = threading.Event()

        self.time_wait_start_time = None
        self.is_in_persist_mode = False
        self.persist_timer_start_time = None
        self.persist_timeout = PERSIST_TIMER_INITIAL
        self.last_activity_time = time.monotonic()
        
        # Delayed ACK Variables
        self.ack_is_due = False
        self.ack_due_time = None
        
        # PAWS Variables
        self.last_ts_seen = 0
        self.ts_recent = 0
        
        # RTT Estimation (for Dynamic RTO)
        self.srtt = None  # Smoothed RTT
        self.rttvar = None # RTT Variation
        self.rto = RETRANSMISSION_TIMEOUT_INITIAL
        self.we_advertised_zero_window = False
        
        logging.info(f"Connection object created for {self.remote_address}")

    def _set_timestamp_option(self, packet: Packet):
        """
        Sets the timestamp option on an existing packet.
        """
        current_ts = int(time.monotonic() * 1000)
        packet.options['timestamp'] = (current_ts, self.ts_recent)

    def _update_rto(self, sample_rtt: float):
        """
        updates the RTO based on a new RTT sample using Jacobson/Karels algorithm.
        """
        if sample_rtt == 0:
            return
        if self.srtt is None:
            # first measurement
            self.srtt = sample_rtt
            self.rttvar = sample_rtt / 2
        else:
            # Jacobson/Karels algorithm
            self.rttvar = (1 - BETA) * self.rttvar + BETA * abs(self.srtt - sample_rtt)
            self.srtt = (1 - ALPHA) * self.srtt + ALPHA * sample_rtt
        
        self.rto = self.srtt + K_RTO * self.rttvar
        self.rto = max(0.5, min(self.rto, 60.0))
        logging.debug(f"[{self.remote_address}] RTT sample: {sample_rtt:.3f}s. New SRTT: {self.srtt:.3f}s, RTTVAR: {self.rttvar:.3f}s, RTO: {self.rto:.3f}s")
    
    
    def send(self, data: bytes, timeout: float | None = None) -> int:
        """
        Chunks data and puts individual chunks into the outbound buffer.
        This method will block if the outbound buffer is full, providing back-pressure.
        """
        if self.state not in [State.ESTABLISHED, State.CLOSE_WAIT]:
            raise ConnectionError(f"Connection not in a state to send data. Current state: {self.state}")

        
        deadline = None
        if timeout is not None:
            deadline = time.monotonic() + timeout

        total_len = 0
        data_remaining = len(data)

        while data_remaining > 0:
            chunk = data[total_len : total_len + MAX_PAYLOAD_SIZE]
            
            with self.outbound_buffer_lock:
                remaining_timeout = None
                while len(self.outbound_send_buffer) >= OUTBOUND_BUFFER_MAX_CHUNKS:
                    if deadline is not None:
                        remaining_timeout = deadline - time.monotonic()
                        if remaining_timeout <= 0: 
                            raise socket.timeout("send timed out")
                    
                    if not self.outbound_buffer_cond.wait(timeout=remaining_timeout):
                        raise socket.timeout("send timed out")
                
                self.outbound_send_buffer.append(chunk)

            total_len += len(chunk)
            data_remaining -= len(chunk)
        
        return total_len
            


    def recv(self, buffer_size: int, timeout: float | None = None) -> bytes:
        """
        Blocking receive with a user-defined timeout.
        Waits for data to arrive and raises socket.timeout if the timeout expires.
        """
        deadline = None
        if timeout is not None:
            deadline = time.monotonic() + timeout

        while True:
            with self.lock:
                # if there's data in the buffer, return it immediately.
                if self.in_order_data:
                    data_to_return = self.in_order_data[:buffer_size]
                    self.in_order_data = self.in_order_data[buffer_size:]
                    return data_to_return

                # if no data, check if the connection is in a state that can no longer receive data (end of stream).
                if self.state in [State.CLOSE_WAIT, State.LAST_ACK, State.TIME_WAIT, State.CLOSED]:
                    return b''

                self.new_data_event.clear()

            remaining_timeout = None
            if deadline is not None:
                remaining_timeout = deadline - time.monotonic()
                if remaining_timeout <= 0:
                    raise socket.timeout("recv timed out")

            event_was_set = self.new_data_event.wait(timeout=remaining_timeout)

            if not event_was_set:
                raise socket.timeout("recv timed out")       
    
    
    def close(self) -> None:
        """
        Closes the connection and stops the background thread.
        """
        if self.state in [State.CLOSED, State.LISTEN, State.SYN_SENT, State.FIN_WAIT_1, State.FIN_WAIT_2, State.LAST_ACK, State.TIME_WAIT]:
            return
        
        with self.lock:
            if self.state in [State.CLOSED, State.LISTEN, State.SYN_SENT]:
                self.state = State.CLOSED
                return

            fin_packet = Packet(src_port=self.local_address[1], dst_port=self.remote_address[1], seq_num=self.send_next, ack_num=self.recv_next, fin=True, ack=True, window_size=self._get_current_window_size())
            self._set_timestamp_option(fin_packet)
            self.send_next = (1 + self.send_next) % (2**32)

            if self.state in [State.ESTABLISHED, State.SYN_RECV]:
                self.state = State.FIN_WAIT_1
                self._send_packet(fin_packet)
            elif self.state == State.CLOSE_WAIT:
                self.state = State.LAST_ACK
                self._send_packet(fin_packet)
            else:
                logging.warning(f"Cannot close from state {self.state}")
                
                
    def reset(self):
        """
        Immediately terminates the connection by sending an RST packet.
        """
        with self.lock:
            if self.state == State.CLOSED:
                logging.warning(f"Attempted to reset connection with {self.remote_address}, but it was already closed.")
                return
            logging.warning(f"Resetting connection with {self.remote_address}.")
            
            with self.outbound_buffer_lock:
                self.outbound_send_buffer.clear() 
            
            rst_packet = Packet(src_port=self.local_address[1], dst_port=self.remote_address[1], rst=True, seq_num=self.send_next)
            self._send_packet(rst_packet)
            self.state = State.CLOSED
            self.new_data_event.set()
            self.establishment_event.set()
            
    
    def _process_incoming_packet(self, packet: Packet):
        """
        Processes a single packet passed from the central listener.
        """
        if self.local_address and packet.dst_port != self.local_address[1]:
            logging.warning(f"[{self.remote_address}] incorrect destination port {packet.dst_port}, Discarding...")
            return
        
        logging.debug(f"[{self.remote_address}] Processing incoming packet: {packet}")
        
        if 'timestamp' in packet.options:
            ts_val, ts_ecr = packet.options['timestamp']
            
            # PAWS Check: check if timestamp is older than the last one seen (for old packets)
            if is_seq_less(packet.seq_num, self.recv_next) and ts_val < self.last_ts_seen:
                logging.warning(f"[{self.remote_address}] PAWS check failed. Old timestamp {ts_val} on a duplicate packet. Discarding.")
                return

            self.last_ts_seen = max(self.last_ts_seen, ts_val)
            self.ts_recent = ts_val
        
        
        if packet.rst: # there isn't 'timestamp' in RST packet.options
            logging.warning(f"[{self.remote_address}] RST packet received. Connection is now CLOSED.")
            with self.lock:
                self.state = State.CLOSED
                self.new_data_event.set()
                self.establishment_event.set()
            return
        
        with self.lock:
            self.last_activity_time = time.monotonic() # update activity time on any received packet
            # Process ACK
            if packet.ack:
                self.remote_window_size = packet.window_size
                
                # Congestion Control Logic on ACK
                # new ACK received
                if is_seq_greater(packet.ack_num, self.last_acked_seq):
                    
                    # RTT calculation for Dynamic RTO
                    # Karn's Algorithm: only update RTO for non-retransmitted segments.
                    # ([-] but removed Karn's Algorithm because we use timestamp in options that updates in retransmitted packets)
                    if 'timestamp' in packet.options:
                        _, ts_ecr = packet.options['timestamp']
                        if ts_ecr > 0: # ts_ecr is the timestamp we sent
                           sample_rtt = (int(time.monotonic() * 1000) - ts_ecr) / 1000.0
                           self._update_rto(sample_rtt)

                    self.last_acked_seq = packet.ack_num
                    self.duplicate_ack_count = 0
                    
                    # Slow Start phase
                    if self.cwnd < self.ssthresh:
                        self.cwnd += MAX_PAYLOAD_SIZE
                        logging.info(f"[{self.remote_address}] Slow Start: cwnd increased to {self.cwnd}")
                    # Congestion Avoidance phase
                    else:
                        self.cwnd += (MAX_PAYLOAD_SIZE * MAX_PAYLOAD_SIZE) / self.cwnd
                        logging.info(f"[{self.remote_address}] Congestion Avoidance: cwnd increased to {self.cwnd:.0f}")

                # Duplicate ACK received (for Fast Recovery)
                elif packet.ack_num == self.last_acked_seq and len(packet.data) == 0:
                    if self.state != State.SYN_SENT:
                        self.duplicate_ack_count += 1
                        logging.debug(f"[{self.remote_address}] Duplicate ACK {packet.ack_num} received. Count: {self.duplicate_ack_count}")

                    # Triple Duplicate ACK -> Fast Recovery
                    if self.duplicate_ack_count == 3:
                        logging.warning(f"[{self.remote_address}] Triple Duplicate ACK! Entering Fast Recovery.")
                        self.ssthresh = max(self.cwnd / 2, 4 * MAX_PAYLOAD_SIZE)
                        self.cwnd = self.ssthresh

                        # Fast Retransmit: Resend supposedly lost packet immediately
                        seq_to_retransmit = packet.ack_num
                        if seq_to_retransmit in self.send_buffer:
                            packet_to_retransmit, _, _ = self.send_buffer[seq_to_retransmit]
                            logging.warning(f"[{self.remote_address}] Fast Retransmit for packet {seq_to_retransmit}.")
                            self._send_packet(packet_to_retransmit)
                            self.send_buffer[seq_to_retransmit] = (packet_to_retransmit, time.monotonic(), True) # Mark as retransmitted
                
                # update Send Window
                self.send_window = min(self.cwnd, self.remote_window_size)
                logging.debug(f"[{self.remote_address}] updated windows: cwnd={self.cwnd:.0f}, rwnd={self.remote_window_size}, send_window={self.send_window:.0f}")

                # Handle persist mode
                if self.is_in_persist_mode and packet.window_size >= MAX_PAYLOAD_SIZE:
                    logging.info(f"[{self.remote_address}] Window is now open ({packet.window_size} bytes). Exiting persist mode.")
                    self.is_in_persist_mode = False
                    self.persist_timer_start_time = None
                    with self.outbound_buffer_lock:
                        self.outbound_buffer_cond.notify_all() # wake up in send()

                elif self.remote_window_size < MAX_PAYLOAD_SIZE and not self.is_in_persist_mode:
                    logging.warning(f"[{self.remote_address}] Remote window is zero. Entering persist mode.")
                    self.is_in_persist_mode = True
                    self.persist_timer_start_time = time.monotonic()
                    self.persist_timeout = PERSIST_TIMER_INITIAL
                
                acked_packets = [seq for seq in self.send_buffer if is_seq_less(seq, packet.ack_num)]
                if acked_packets:
                    logging.debug(f"[{self.remote_address}] ACK {packet.ack_num} received. Removing {len(acked_packets)} packets from send buffer.")
                    for seq in acked_packets:
                        if seq in self.send_buffer: 
                            del self.send_buffer[seq]
                            
            if self.state == State.SYN_SENT and packet.syn and packet.ack:
                if packet.ack_num == self.send_next:
                    self.state = State.ESTABLISHED
                    self.recv_next = (packet.seq_num + 1) % (2**32)
                    self._send_ack()
                    # time.sleep(6.0)
                    self.establishment_event.set()
                return

            if self.state == State.SYN_RECV and packet.ack:
                if packet.ack_num == self.send_next:
                    self.state = State.ESTABLISHED
                    logging.info(f"[{self.remote_address}] Handshake complete. State changed: -> {self.state}")
                    self.establishment_event.set()
                return


            if self.state == State.ESTABLISHED or self.state == State.SYN_RECV:                
                
                # Process Data:
                if len(packet.data) > 0:
                    # if packet is the one we expect
                    if packet.seq_num == self.recv_next:
                        self.in_order_data += packet.data
                        self.recv_next = (self.recv_next + len(packet.data)) % (2**32)
                        
                        while self.recv_next in self.recv_buffer:
                            buffered_packet = self.recv_buffer.pop(self.recv_next)
                            self.in_order_data += buffered_packet.data
                            self.recv_next = (self.recv_next + len(buffered_packet.data)) % (2**32)
                        
                        self.new_data_event.set()
                        
                        if not self.ack_is_due:
                            self.ack_is_due = True
                            self.ack_due_time = time.monotonic() + DELAYED_ACK_TIMEOUT

                        
                    # if packet is out of order and it's not within window, send immediate ack
                    elif is_seq_less(packet.seq_num, self.recv_next):
                        # Duplicate data, send immediate ACK
                        logging.debug(f"[{self.remote_address}] out-of-order packet {packet.seq_num} received. Sending immediate ACK.")
                        self._send_ack()
                        
                    # if packet is out of order but within window, buffer it
                    elif is_seq_greater(packet.seq_num, self.recv_next):
                        logging.debug(f"[{self.remote_address}] out-of-order packet {packet.seq_num} received. Buffering.")
                        self.recv_buffer[packet.seq_num] = packet
                        # Send a duplicate ACK for the last in-order packet
                        self._send_ack()
                
                # Process FIN for connection closing
                if packet.fin:
                    self.state = State.CLOSE_WAIT
                    logging.info(f"[{self.remote_address}] FIN received. State changed: -> {self.state}")
                    self.recv_next = (self.recv_next + 1) % (2**32)

                    fin_ack_packet = Packet(src_port=self.local_address[1], dst_port=self.remote_address[1], ack=True, seq_num=self.send_next, ack_num=self.recv_next, window_size=self._get_current_window_size())
                    self._set_timestamp_option(fin_ack_packet)
                    self._send_packet(fin_ack_packet)

                    self.new_data_event.set() # Wake up recv() which will return empty bytes
                
                # for keeping connection alive(sending packet for prob packet)
                if len(packet.data) == 0 and packet.ack and self.we_advertised_zero_window:
                    logging.warning(f"[{self.remote_address}] Received probe packet. Sending ACK.")
                    self._send_ack()

            elif self.state == State.FIN_WAIT_1:
                if packet.ack and packet.ack_num == self.send_next:
                    self.state = State.FIN_WAIT_2
                    logging.info(f"[{self.remote_address}] FIN acknowledged. State changed: -> {self.state}")

            elif self.state == State.FIN_WAIT_2:
                if packet.fin:
                    self.recv_next = (1 + self.recv_next) % (2**32)
                    final_ack_packet = Packet(src_port=self.local_address[1], dst_port=self.remote_address[1], ack=True, seq_num=self.send_next, ack_num=self.recv_next)
                    self._set_timestamp_option(final_ack_packet)
                    self._send_packet(final_ack_packet)
                    
                    self.state = State.TIME_WAIT
                    logging.info(f"[{self.remote_address}] Peer's FIN received. State changed: -> {self.state}")
                    self.time_wait_start_time = time.monotonic()
                    self.new_data_event.set()

            elif self.state == State.LAST_ACK:
                if packet.ack and packet.ack_num == self.send_next:
                    self.state = State.CLOSED
                    logging.info(f"[{self.remote_address}] Final ACK received. State changed: -> {self.state}")
                    self.new_data_event.set()
                    
    def _get_current_window_size(self) -> int:
        """
        Calculates and returns the available space in the receive buffer.
        """
        out_of_order_size = sum(len(packet.data) for packet in self.recv_buffer.values())
        occupied_space = len(self.in_order_data) + out_of_order_size
        available_space = self.max_recv_buffer_size - occupied_space
        return min(65535, max(0, available_space))
    
    def _send_ack(self):
        """
        helper method to send an ACK and manage the zero-window state.
        """
        win_size = self._get_current_window_size()
        
        if win_size < MAX_PAYLOAD_SIZE:
            self.we_advertised_zero_window = True
        else:
            self.we_advertised_zero_window = False

        ack_packet = Packet(
            src_port=self.local_address[1],
            dst_port=self.remote_address[1],
            ack=True,
            seq_num=self.send_next,
            ack_num=self.recv_next,
            window_size=win_size
        )
        self._set_timestamp_option(ack_packet)
        self._send_packet(ack_packet)
