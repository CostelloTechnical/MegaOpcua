"""Stage 2 acceptance tests: SecureChannel (None) via raw sockets and asyncua."""
import asyncio
import socket
import struct

from asyncua import ua
from asyncua.client.ua_client import UaClient

from conftest import (
    BAD_DECODING_ERROR,
    BAD_PROTOCOL_VERSION_UNSUPPORTED,
    BAD_SECURITY_CHECKS_FAILED,
    BAD_SECURITY_MODE_REJECTED,
    BAD_SEQUENCE_NUMBER_INVALID,
    BAD_SERVICE_UNSUPPORTED,
    BAD_TCP_SECURE_CHANNEL_UNKNOWN,
    HOST,
    POLICY_NONE,
    assert_closed,
    expect_err,
    handshake,
    msg_service,
    nid_fourbyte,
    opn_message,
    open_channel_raw,
    recv_message,
    request_header,
)


# ---------------- raw-socket tests ----------------

def test_opn_issue_roundtrip(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s, seq=1, req_id=7)
        assert resp["hdr_channel"] == resp["channel_id"]
        assert resp["r_status"] == 0        # ResponseHeader.StatusCode: Good
        assert resp["r_handle"] == 1        # RequestHandle echoed
        assert resp["policy"] == POLICY_NONE
        assert resp["cert"] == -1 and resp["thumb"] == -1
        assert resp["seq"] == 1            # first server sequence number
        assert resp["req_id"] == 7         # RequestId echoed
        assert resp["channel_id"] > 0
        assert resp["token_id"] > 0
        assert resp["lifetime"] == 60000   # RequestedLifetime echoed
        assert resp["nonce"] == -1         # null ServerNonce for None


def test_opn_renew_keeps_channel_rotates_token(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        first = open_channel_raw(s, seq=1, req_id=1)
        second = open_channel_raw(s, seq=2, req_id=2, request_type=1,
                                  channel=first["channel_id"])
        assert second["channel_id"] == first["channel_id"]
        assert second["token_id"] != first["token_id"]
        assert second["seq"] == 1          # sequence restarts on OPN


def test_opn_wrong_policy_uri_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        s.sendall(opn_message(
            policy=b"http://example.invalid/Policy"))
        expect_err(s, BAD_SECURITY_CHECKS_FAILED)
        assert_closed(s)


def test_opn_with_certificate_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        s.sendall(opn_message(cert=3))
        expect_err(s, BAD_SECURITY_CHECKS_FAILED)
        assert_closed(s)


def test_opn_security_mode_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        s.sendall(opn_message(security_mode=3))
        expect_err(s, BAD_SECURITY_MODE_REJECTED)
        assert_closed(s)


def test_opn_bad_protocol_version_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        s.sendall(opn_message(version=1))
        expect_err(s, BAD_PROTOCOL_VERSION_UNSUPPORTED)
        assert_closed(s)


def test_msg_with_wrong_token_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s)
        s.sendall(msg_service(resp["token_id"] + 99, resp["seq"] + 1, 2,
                              channel=resp["channel_id"]))
        expect_err(s, BAD_TCP_SECURE_CHANNEL_UNKNOWN)
        assert_closed(s)


def test_msg_sequence_number_must_increase(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s, seq=10)
        # repeat the same client sequence number -> invalid
        s.sendall(msg_service(resp["token_id"], 10, 2,
                              channel=resp["channel_id"]))
        expect_err(s, BAD_SEQUENCE_NUMBER_INVALID)
        assert_closed(s)


def test_msg_before_opn_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        s.sendall(msg_service(0, 1, 1))
        expect_err(s, BAD_TCP_SECURE_CHANNEL_UNKNOWN)
        assert_closed(s)


def test_truncated_msg_body_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s)
        # symmetric header only, no service payload: body exhausted early
        frame = b"MSG" + b"F" + struct.pack("<I", 8 + 4 + 12)
        frame += struct.pack("<I", resp["channel_id"])
        frame += struct.pack("<III", resp["token_id"], resp["seq"] + 1, 2)
        s.sendall(frame)
        expect_err(s, BAD_DECODING_ERROR)
        assert_closed(s)


def test_clo_drains_body_then_closes(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s)
        # CLO carrying a CloseSecureChannelRequest body (TypeId 452 + header)
        body = struct.pack("<I", resp["channel_id"])
        body += nid_fourbyte(452) + request_header(handle=2)
        s.sendall(b"CLO" + b"F" + struct.pack("<I", 8 + len(body)) + body)
        assert_closed(s)


def test_service_fault_for_unimplemented_service(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        handshake(s)
        resp = open_channel_raw(s)
        # TypeId 9999 is not implemented by the server at all -> ServiceFault
        s.sendall(msg_service(resp["token_id"], resp["seq"] + 1, 42,
                              type_id=9999, channel=resp["channel_id"]))
        mtype, body, hdr_channel = recv_message(s)
        assert mtype == b"MSG"
        assert hdr_channel == resp["channel_id"]
        token, seq, req_id = struct.unpack("<III", body[:12])
        assert token == resp["token_id"]
        assert req_id == 42
        assert seq == 2                    # server seq: 1 in OPN, then 2
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 397              # ServiceFault
        header = body[16:]
        handle, status = struct.unpack("<II", header[8:16])
        assert handle == 1                 # RequestHandle echoed
        assert status == BAD_SERVICE_UNSUPPORTED


# ---------------- asyncua integration tests ----------------

def _open_and_close_channel():
    async def run():
        c = UaClient(timeout=3.0)
        await c.connect_socket("127.0.0.1", 4840)
        try:
            await c.send_hello("opc.tcp://127.0.0.1:4840")
            params = ua.OpenSecureChannelParameters()
            params.RequestType = ua.SecurityTokenRequestType.Issue
            params.SecurityMode = ua.MessageSecurityMode.None_
            params.ClientNonce = b""
            params.RequestedLifetime = 60000
            result = await c.open_secure_channel(params)
            token = result.SecurityToken
            assert token.ChannelId > 0
            assert token.TokenId > 0
            await c.close_secure_channel()
            return token
        finally:
            c.disconnect_socket()
    return asyncio.run(run())


def test_asyncua_open_and_close_secure_channel(host_server):
    token = _open_and_close_channel()
    assert token.ChannelId > 0 and token.TokenId > 0


def test_asyncua_get_endpoints_well_formed(host_server):
    """GetEndpoints (implemented in stage 3) returns a well-formed
    discovery response over an asyncua client connection."""
    async def run():
        c = UaClient(timeout=3.0)
        await c.connect_socket("127.0.0.1", 4840)
        try:
            await c.send_hello("opc.tcp://127.0.0.1:4840")
            params = ua.OpenSecureChannelParameters()
            params.RequestType = ua.SecurityTokenRequestType.Issue
            params.SecurityMode = ua.MessageSecurityMode.None_
            params.ClientNonce = b""
            params.RequestedLifetime = 60000
            await c.open_secure_channel(params)
            endpoints = await c.get_endpoints(ua.GetEndpointsParameters())
            await c.close_secure_channel()
            return endpoints
        finally:
            c.disconnect_socket()
    endpoints = asyncio.run(run())
    assert len(endpoints) == 1
    assert endpoints[0].SecurityPolicyUri == \
        "http://opcfoundation.org/UA/SecurityPolicy#None"