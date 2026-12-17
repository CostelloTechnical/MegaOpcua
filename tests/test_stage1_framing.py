"""Stage 1 acceptance tests: OPC UA TCP HEL/ACK, ERR and CLO framing."""
import socket
import struct
import time

from conftest import (
    BAD_DECODING_ERROR,
    BAD_PROTOCOL_VERSION_UNSUPPORTED,
    BAD_TCP_MESSAGE_TOO_LARGE,
    BAD_TCP_MESSAGE_TYPE_INVALID,
    BAD_TCP_SECURE_CHANNEL_UNKNOWN,
    HOST,
    assert_closed,
    expect_err,
    handshake,
    hel_message,
)


def test_hel_ack_handshake(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        max_chunk = handshake(s)
        assert max_chunk == 0
        # Endpoint URL was drained; a well-formed CLO on an inactive channel
        # must be rejected with BadSecureChannelUnknown and strict cleanup.
        s.sendall(b"CLO" + b"F" + struct.pack("<I", 12) + struct.pack("<I", 0))
        expect_err(s, BAD_TCP_SECURE_CHANNEL_UNKNOWN)
        assert_closed(s)


def test_malformed_header_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"XYZ" + b"F" + struct.pack("<I", 8))
        expect_err(s, BAD_TCP_MESSAGE_TYPE_INVALID)
        assert_closed(s)


def test_bad_chunk_type_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"HEL" + b"X" + struct.pack("<I", 8 + 32) + b"\x00" * 32)
        expect_err(s, BAD_TCP_MESSAGE_TYPE_INVALID)
        assert_closed(s)


def test_oversized_message_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"HEL" + b"F" + struct.pack("<I", 100_000))
        expect_err(s, BAD_TCP_MESSAGE_TOO_LARGE)
        assert_closed(s)


def test_short_message_size_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"HEL" + b"F" + struct.pack("<I", 4))
        expect_err(s, BAD_DECODING_ERROR)
        assert_closed(s)


def test_hel_short_body_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"HEL" + b"F" + struct.pack("<I", 8 + 8) + b"\x00" * 8)
        expect_err(s, BAD_DECODING_ERROR)
        assert_closed(s)


def test_unsupported_protocol_version_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(hel_message(version=1))
        expect_err(s, BAD_PROTOCOL_VERSION_UNSUPPORTED)
        assert_closed(s)


def test_hel_url_length_mismatch_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(hel_message(url_len=500))
        expect_err(s, BAD_DECODING_ERROR)
        assert_closed(s)


def test_msg_before_hello_rejected_with_err(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        # MSG frames carry a SecureChannelId header field (Part 6 §7.1.2.4)
        s.sendall(b"MSG" + b"F" + struct.pack("<I", 12) + struct.pack("<I", 0))
        expect_err(s, BAD_TCP_SECURE_CHANNEL_UNKNOWN)
        assert_closed(s)


def test_disconnect_reconnect_cleanly(host_server):
    for round_ in range(3):
        with socket.create_connection(HOST, timeout=2.0) as s:
            s.settimeout(2.0)
            handshake(s)
        time.sleep(0.05)