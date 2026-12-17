"""Stage 4 acceptance tests: Session lifecycle (Create/Activate/Close)."""
import asyncio
import socket
import struct
import time

from asyncua.client import Client

from conftest import (
    HOST,
    handshake_and_open,
    msg_service,
    recv_message,
    response_for,
)

BAD_SESSION_ID_INVALID = 0x80250000


# ---------------- asyncua integration test (the acceptance) ----------------

def test_asyncua_full_session_lifecycle(host_server):
    """asyncua Client.connect() = create session + activate (anonymous)."""
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            assert client.uaclient.protocol is not None
        finally:
            await client.disconnect()
    asyncio.run(run())


def test_asyncua_session_reusable_after_reconnect(host_server):
    async def run():
        for _ in range(2):
            client = Client("opc.tcp://127.0.0.1:4840")
            client.timeout = 3
            await client.connect()
            await client.disconnect()
    asyncio.run(run())


# ---------------- raw-socket tests ----------------

def test_raw_create_session(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 55, 461,
                              channel=st["channel"], handle=5))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 464
        result = resp.Parameters
        assert result.SessionId.Identifier != 0
        assert result.AuthenticationToken.Identifier != 0
        assert result.RevisedSessionTimeout == 120000.0
        assert result.ServerNonce is None           # null for None policy
        assert result.ServerCertificate is None
        assert len(result.ServerEndpoints) == 1
        assert result.ServerEndpoints[0].EndpointUrl == "opc.tcp://127.0.0.1:4840"
        assert len(result.ServerSoftwareCertificates) == 0
        assert result.ServerSignature.Algorithm is None
        assert resp.ResponseHeader.RequestHandle == 5


def test_raw_activate_and_close_session(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # CreateSession
        s.sendall(msg_service(st["token"], 2, 10, 461,
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        _, resp = response_for(body[12:])
        session_token = resp.Parameters.AuthenticationToken
        # ActivateSession (anonymous token as ExtObj)
        token_body = struct.pack("<i", 9) + b"anonymous"
        extobj = struct.pack("<BBH", 1, 0, 321) + b"\x01"
        extobj += struct.pack("<i", len(token_body)) + token_body
        payload = struct.pack("<i", -1)          # ClientSignature: null alg
        payload += struct.pack("<i", -1)         #   null signature
        payload += struct.pack("<i", 0)          # clientSoftwareCertificates
        payload += struct.pack("<i", 0)          # localeIds
        payload += extobj                        # userIdentityToken
        payload += struct.pack("<i", -1)         # userTokenSignature alg
        payload += struct.pack("<i", -1)         #   signature
        s.sendall(msg_service(st["token"], 3, 11, 467, payload=payload,
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 470
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert resp.Parameters.ServerNonce is None
        assert len(resp.Parameters.Results) == 0
        assert len(resp.Parameters.DiagnosticInfos) == 0
        # CloseSession
        s.sendall(msg_service(st["token"], 4, 12, 473,
                              payload=b"\x01",   # deleteSubscriptions: true
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 476
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert resp.ResponseHeader.RequestHandle == 3


def test_activate_without_session_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        payload = struct.pack("<i", -1) + struct.pack("<i", -1)
        payload += struct.pack("<i", 0) + struct.pack("<i", 0)
        payload += struct.pack("<i", -1) + struct.pack("<i", -1)
        s.sendall(msg_service(st["token"], 2, 13, 467, payload=payload,
                              channel=st["channel"], handle=4))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 397                   # ServiceFault
        assert resp.ResponseHeader.ServiceResult.value == BAD_SESSION_ID_INVALID


def test_close_without_session_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 14, 473, payload=b"\x01",
                              channel=st["channel"], handle=6))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 397                   # ServiceFault
        assert resp.ResponseHeader.ServiceResult.value == BAD_SESSION_ID_INVALID


def test_session_lifecycle_over_reconnect(host_server):
    """Sessions die with the TCP connection; reconnect creates fresh ones."""
    for round_ in range(3):
        with socket.create_connection(HOST, timeout=2.0) as s:
            s.settimeout(2.0)
            st = handshake_and_open(s)
            s.sendall(msg_service(st["token"], 2, 20 + round_, 461,
                                  channel=st["channel"], handle=7))
            mtype, body, _ = recv_message(s)
            assert mtype == b"MSG"
            type_id, resp = response_for(body[12:])
            assert type_id == 464
            assert resp.ResponseHeader.ServiceResult.value == 0
            assert resp.Parameters.RevisedSessionTimeout == 120000.0
        time.sleep(0.05)