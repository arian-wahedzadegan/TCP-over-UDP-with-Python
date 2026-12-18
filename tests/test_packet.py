"""Unit tests for protocol.packet parsing robustness.

These tests encode attacks that are reachable from the network: any bytes that
arrive on the UDP socket are handed to Packet.from_bytes by the central
listener thread, so a malformed packet must never hang or crash that thread.
"""
import struct
import threading

import pytest

from protocol.packet import Packet

HEADER_FORMAT = Packet.HEADER_FORMAT


def _checksum(data: bytes) -> int:
    return Packet._calculate_checksum(data)


def build_raw(src=1111, dst=2222, seq=100, ack=200, window=65535,
              data_offset_words=5, flags=0, options=b'', payload=b'', checksum=None):
    """Build a raw datagram with a correct internet checksum."""
    assert len(options) % 4 == 0, "options area must stay 32-bit aligned"
    zero = struct.pack(HEADER_FORMAT, src, dst, seq, ack,
                       (data_offset_words << 12) | flags, window, 0, 0)
    ck = checksum if checksum is not None else _checksum(zero + options + payload)
    return struct.pack(HEADER_FORMAT, src, dst, seq, ack,
                       (data_offset_words << 12) | flags, window, ck, 0) + options + payload


def parse_with_watchdog(raw, timeout=3.0):
    """Run Packet.from_bytes in a thread; fail if it does not return in time."""
    result = {}

    def run():
        try:
            result['value'] = Packet.from_bytes(raw)
        except Exception as e:  # pragma: no cover - asserted via 'error'
            result['error'] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    assert not t.is_alive(), "Packet.from_bytes did not return in time (parser hangs)"
    return result


class TestMalformedOptions:
    def test_zero_length_option_does_not_hang(self):
        # kind=2 (unknown), length=0 -> without a guard, `i += length` never
        # advances and the parser spins forever on a checksum-valid packet.
        raw = build_raw(data_offset_words=6, options=b'\x02\x00\x00\x00')
        res = parse_with_watchdog(raw)
        assert 'error' not in res
        assert res['value'] is not None  # packet itself is well-formed

    def test_truncated_timestamp_option_does_not_crash(self):
        # timestamp option declares length 10 but only 4 value bytes remain;
        # struct.unpack('!LL', ...) needs 8 -> struct.error killed the listener.
        options = b'\x01\x01' + b'\x08\x0a' + b'\x01\x02\x03\x04'  # NOP NOP TS(truncated)
        raw = build_raw(data_offset_words=7, options=options)
        res = parse_with_watchdog(raw)
        assert 'error' not in res
        assert res['value'] is not None

    def test_option_length_past_end_of_buffer(self):
        # length claims 12 bytes but only 4 remain after kind+length.
        options = b'\x0a\x0c\x01\x02'
        raw = build_raw(data_offset_words=6, options=options)
        res = parse_with_watchdog(raw)
        assert 'error' not in res

    def test_valid_timestamp_option_still_parsed(self):
        options = struct.pack('!BBLL', 8, 10, 0xDEADBEEF, 0x12345678) + b'\x01\x01'
        raw = build_raw(data_offset_words=8, options=options)  # 12B options -> 32B header
        packet = Packet.from_bytes(raw)
        assert packet is not None
        assert packet.data == b''
        assert packet.options.get('timestamp') == (0xDEADBEEF, 0x12345678)


class TestDataOffsetValidation:
    def test_data_offset_below_five_rejected(self):
        # data_offset=1 declares a 4-byte header; without validation the parser
        # would treat 16 bytes of the fixed header as payload. A checksum that
        # satisfies the self-referential equation exists, so the packet is
        # forgeable end-to-end.
        found = None
        for c in range(65536):
            raw = struct.pack(HEADER_FORMAT, 1111, 2222, 100, 200, (1 << 12), 65535, c, 0)
            temp = struct.pack(HEADER_FORMAT, 1111, 2222, 100, 200, (1 << 12), 65535, 0, 0)
            if _checksum(temp + raw[4:]) == c:
                found = raw
                break
        assert found is not None, "checksum self-reference unsolvable?!"
        assert Packet.from_bytes(found) is None

    def test_data_offset_past_end_of_datagram_rejected(self):
        raw = build_raw(data_offset_words=15)  # claims 60-byte header, sends 20
        assert Packet.from_bytes(raw) is None


class TestChecksumSanity:
    def test_corrupt_checksum_rejected(self):
        raw = build_raw(payload=b'hello')
        corrupt = raw[:-1] + bytes([raw[-1] ^ 0xFF])
        assert Packet.from_bytes(corrupt) is None

    def test_valid_packet_roundtrip(self):
        raw = build_raw(payload=b'hello world')
        packet = Packet.from_bytes(raw)
        assert packet is not None
        assert packet.data == b'hello world'
