from __future__ import annotations
import struct
import logging
from .common import *


class Packet:
    """
    Represents a data packet with a more complete, TCP-like header.
    Includes Sequence/Ack numbers, Window Size, Checksum, and control flags.
    """
    # Header Format:
    # ! = Network Byte Order
    # H = Source Port (unsigned short, 2 bytes)
    # H = Destination Port (unsigned short, 2 bytes)
    # L = Sequence Number (unsigned long, 4 bytes)
    # L = Acknowledgment Number (unsigned long, 4 bytes)
    # H = Data Offset (4 bits), Reserved (6 bits), Flags (6 bits, we used 4) -> 2 bytes
    # H = Window Size (unsigned short, 2 bytes)
    # H = Checksum (unsigned short, 2 bytes)
    # H = Urgent Pointer(2 bytes, not used)
    HEADER_FORMAT = '!HHLLHHHH'
    FIXED_HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
 
    def __init__(self, data: bytes = b'', src_port: int = 0, dst_port: int = 0, seq_num: int = 0, ack_num: int = 0, window_size: int = 0,
                 syn: bool = False, ack: bool = False, fin: bool = False, rst: bool = False, options: dict | None = None) -> None:
        """
        Initializes a Packet object with its data and control flags.
        """
        self.data = data
        self.src_port = src_port
        self.dst_port = dst_port
        self.seq_num = seq_num
        self.ack_num = ack_num
        self.window_size = window_size
        self.options = options if options is not None else {}
        
        # Combine boolean flags into a single byte field
        self.flags = 0
        if syn: self.flags |= SYN_FLAG
        if ack: self.flags |= ACK_FLAG
        if fin: self.flags |= FIN_FLAG
        if rst: self.flags |= RST_FLAG

    def _build_options(self) -> bytes:
        """Builds the TCP options byte string from the options dictionary."""
        options_bytes = b''
        if 'timestamp' in self.options:
            ts_val, ts_ecr = self.options['timestamp']
            options_bytes += struct.pack('!BBLL', OPTION_KIND_TIMESTAMP, 10, ts_val, ts_ecr)
        
        if options_bytes:
            while len(options_bytes) % 4 != 0:
                options_bytes += struct.pack('!B', OPTION_KIND_NOP)
            
        return options_bytes

    @classmethod
    def _parse_options(cls, raw_options_bytes: bytes) -> dict:
        """Parses the raw options bytes into a dictionary."""
        options = {}
        i = 0
        while i < len(raw_options_bytes):
            kind = raw_options_bytes[i]
            if kind == OPTION_KIND_EOL:
                break
            if kind == OPTION_KIND_NOP:
                i += 1
                continue
            
            try:
                length = raw_options_bytes[i+1]
                value = raw_options_bytes[i+2:i+length]
            except IndexError:
                logging.warning("Malformed TCP options, could not parse.")
                break

            # An option length covers at least kind+length and must fit in the
            # remaining bytes. Accepting length < 2 makes `i += length` stop
            # advancing (infinite loop); accepting a length that extends past
            # the buffer hands struct.unpack a short buffer (struct.error).
            # Both packets pass the checksum and reach the central listener
            # thread, so they must never crash or block parsing.
            if length < 2 or i + length > len(raw_options_bytes):
                logging.warning("Malformed TCP option (invalid or truncated length), stop parsing.")
                break

            if kind == OPTION_KIND_TIMESTAMP and length == 10:
                ts_val, ts_ecr = struct.unpack('!LL', value)
                options['timestamp'] = (ts_val, ts_ecr)
            
            i += length
        return options

    def to_bytes(self) -> bytes:
        """
        Packs the header with a calculated checksum and appends the data payload.
        """
        # First, pack the header with a checksum of 0 to calculate the checksum over the whole packet
        options_bytes = self._build_options()
        header_len_bytes = self.FIXED_HEADER_SIZE + len(options_bytes)
        data_offset = header_len_bytes // 4
        
        offset_flags_word = (data_offset << 12) | self.flags # last 4 bits
        
        temp_header = struct.pack(self.HEADER_FORMAT, self.src_port, self.dst_port, self.seq_num, self.ack_num, offset_flags_word, self.window_size, 0, 0) # Urgent pointer is 0
        
        checksum = self._calculate_checksum(temp_header + options_bytes + self.data)
        
        final_header = struct.pack(self.HEADER_FORMAT, self.src_port, self.dst_port, self.seq_num, self.ack_num, offset_flags_word, self.window_size, checksum, 0) # Urgent pointer is 0
        
        return final_header + options_bytes + self.data

    @classmethod
    def from_bytes(cls, raw_data: bytes) -> Packet | None:
        """
        Unpacks raw bytes into a Packet object and verifies the checksum.
        Returns None if the checksum is invalid.
        """
        if len(raw_data) < cls.FIXED_HEADER_SIZE:
            return None # Packet is truncated

        fixed_header_part = raw_data[:cls.FIXED_HEADER_SIZE]
        
        src_port, dst_port, seq_num, ack_num, offset_flags_word, window_size, received_checksum, _ = struct.unpack(cls.HEADER_FORMAT, fixed_header_part)
        
        data_offset = offset_flags_word >> 12 # last 4 bits
        flags = offset_flags_word & 0xFFF # first 12 bits
        
        header_len_bytes = data_offset * 4
        # Like real TCP, the data offset counts 32-bit words and must at least
        # cover the 20-byte fixed header (5 words). Smaller values would slice
        # part of the header into the payload.
        if data_offset < 5 or len(raw_data) < header_len_bytes:
            return None

        options_bytes = raw_data[cls.FIXED_HEADER_SIZE:header_len_bytes]
        data_part = raw_data[header_len_bytes:]
        
        temp_header = struct.pack(cls.HEADER_FORMAT, src_port, dst_port, seq_num, ack_num,
                                  offset_flags_word, window_size, 0, 0)
        
        expected_checksum = cls._calculate_checksum(temp_header + options_bytes + data_part)
        if received_checksum != expected_checksum:
            logging.warning(f"Checksum mismatch! Discarding packet.")
            return None

        options = cls._parse_options(options_bytes)

        return cls(data=data_part, src_port=src_port, dst_port=dst_port, seq_num=seq_num, ack_num=ack_num,
                   window_size=window_size, options=options,
                   syn=(flags & SYN_FLAG) != 0,
                   ack=(flags & ACK_FLAG) != 0,
                   fin=(flags & FIN_FLAG) != 0,
                   rst=(flags & RST_FLAG) != 0)
        
        
    @staticmethod
    def _calculate_checksum(data: bytes) -> int:
        """
        Calculates the 16-bit one's complement checksum for the given data.
        This is the standard Internet Checksum algorithm.
        """
        # If data length is odd, pad with a null byte
        if len(data) % 2 != 0:
            data += b'\0'
            
        sum = 0
        for i in range(0, len(data), 2):
            # Combine two bytes to make a 16-bit word
            word = (data[i] << 8) + data[i+1]
            sum += word
        
        # Add carry-over bits to the final sum
        while (sum >> 16):
            sum = (sum & 0xFFFF) + (sum >> 16)
            
        # Return the one's complement
        return ~sum & 0xFFFF
    
    # Property methods for easy flag access
    @property
    def syn(self) -> bool: return (self.flags & SYN_FLAG) != 0
    
    @property
    def ack(self) -> bool: return (self.flags & ACK_FLAG) != 0
        
    @property
    def fin(self) -> bool: return (self.flags & FIN_FLAG) != 0

    @property
    def rst(self) -> bool: return (self.flags & RST_FLAG) != 0
    
    def __repr__(self) -> str:
        """Provides a developer-friendly representation of the packet."""
        flags = []
        if self.syn: flags.append('SYN')
        if self.ack: flags.append('ACK')
        if self.fin: flags.append('FIN')
        if self.rst: flags.append('RST')
        flag_str = '-'.join(flags) if flags else 'DATA'

        return (f"Packet(src={self.src_port}, dst={self.dst_port}, seq={self.seq_num}, ack={self.ack_num}, win={self.window_size}, "
                f"flags=[{flag_str}], data_len={len(self.data)})")