"""Stage 9.4 acceptance tests: optional username/password authentication.

Anonymous-only remains the default (covered by every other test file);
these tests spawn a server with OPCUA_AUTH_USER/OPCUA_AUTH_PASS set.
"""
import socket
import struct

import pytest

from asyncua import ua

from conftest import (
    BAD_SESSION_NOT_ACTIVATED,
    HOST,
    handshake_and_open,
    msg_service,
    read_payload,
    recv_message,
    response_for,
    spawn_server,
)

AUTH_USER = "admin"
AUTH_PASS = "controllino"
BAD_USER_ACCESS_DENIED = 0x801F0000


@pytest.fixture()
def auth_server():
    proc = spawn_server({"OPCUA_AUTH_USER": AUTH_USER,
                         "OPCUA_AUTH_PASS": AUTH_PASS})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def token_ext(type_id, body):
    """ExtensionObject carrying an encoded identity token body."""
    return (struct.pack("<BBH", 1, 0, type_id) + b"\x01" +
            struct.pack("<i", len(body)) + body)


def username_token(user, password):
    policy = b"username"
    user_b = user.encode("ascii")
    pass_b = password.encode("ascii")
    body = struct.pack("<i", len(policy)) + policy
    body += struct.pack("<i", len(user_b)) + user_b
    body += struct.pack("<i", len(pass_b)) + pass_b
    body += struct.pack("<i", -1)          # EncryptionAlgorithm: null
    return token_ext(324, body)


def anonymous_token():
    body = struct.pack("<i", 9) + b"anonymous"
    return token_ext(321, body)


def activate_payload(ext, locale_ids=None):
    """locale_ids: None = ["en"], or raw String[] encoding (e.g. null)."""
    payload = struct.pack("<i", -1)        # ClientSignature.Algorithm: null
    payload += struct.pack("<i", -1)       # ClientSignature.Signature: null
    payload += struct.pack("<i", 0)        # ClientSoftwareCertificates[]
    if locale_ids is None:
        payload += struct.pack("<i", 1)    # LocaleIds["en"]
        payload += struct.pack("<i", 2) + b"en"
    else:
        payload += locale_ids
    payload += ext                         # UserIdentityToken
    payload += struct.pack("<i", -1)       # UserTokenSignature: null
    payload += struct.pack("<i", -1)
    return payload


def create_session(s, st, seq=2, req_id=10, handle=1):
    s.sendall(msg_service(st["token"], seq, req_id, 461,
                          channel=st["channel"], handle=handle))
    mtype, body, _ = recv_message(s)
    assert mtype == b"MSG"
    type_id, resp = response_for(body[12:])
    assert type_id == 464
    return resp.Parameters.AuthenticationToken


def activate(s, st, ext, seq=3, req_id=11, handle=2, locale_ids=None):
    s.sendall(msg_service(st["token"], seq, req_id, 467,
                          payload=activate_payload(ext, locale_ids),
                          channel=st["channel"], handle=handle))
    mtype, body, _ = recv_message(s)
    assert mtype == b"MSG"
    return response_for(body[12:])


# ---------------- endpoint advertisement ----------------

def test_endpoint_advertises_username_token(auth_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 42, 428,
                              channel=st["channel"]))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 431
        tokens = resp.Endpoints[0].UserIdentityTokens
        assert len(tokens) == 1
        assert tokens[0].PolicyId == "username"
        assert tokens[0].TokenType == ua.UserTokenType.UserName


# ---------------- ActivateSession policy ----------------

def test_activate_with_valid_credentials(auth_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st,
                                 username_token(AUTH_USER, AUTH_PASS))
        assert type_id == 470
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert resp.Parameters.ServerNonce is None


def test_activate_with_wrong_password_rejected(auth_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st,
                                 username_token(AUTH_USER, "wrongpass"))
        assert type_id == 397              # ServiceFault
        assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


def test_activate_with_wrong_username_rejected(auth_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st,
                                 username_token("nobody", AUTH_PASS))
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


def test_activate_anonymous_rejected_when_credentials_required(auth_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st, anonymous_token())
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


def test_activate_without_parameters_rejected(auth_server):
    """An empty parameter section must not bypass the credential check."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        s.sendall(msg_service(st["token"], 3, 11, 467,
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"ERR"
        (status,) = struct.unpack("<I", body[0:4])
        assert status == 0x80070000        # BadDecodingError


def test_activate_accepts_null_locale_ids(auth_server):
    """LocaleIds is a nullable String[]: -1 (0xFFFFFFFF) must be accepted
    (opcua-asyncio and some UaExpert builds send null), not treated as a
    decoding error."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st,
                                 username_token(AUTH_USER, AUTH_PASS),
                                 locale_ids=struct.pack("<i", -1))
        assert type_id == 470
        assert resp.ResponseHeader.ServiceResult.value == 0


def token_ext_ns(type_id, body, ns=0):
    """ExtensionObject whose embedded TypeId lives in namespace ns."""
    return (struct.pack("<BBH", 1, ns, type_id) + b"\x01" +
            struct.pack("<i", len(body)) + body)


def _activate_foreign(ext):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        return activate(s, st, ext)


def test_activate_foreign_token_drains_whole_body(auth_server):
    """A foreign identity token (X509, TypeId 322) is rejected cleanly:
    its whole ExtensionObject body is drained by the token's own declared
    length, without reinterpreting those bytes as a String length. A
    bogus inner prefix used to leave the parser mid-body and return a
    framing error instead of BadUserAccessDenied."""
    body = struct.pack("<I", 256) + b"garbage"  # not a valid token body
    type_id, resp = _activate_foreign(token_ext(322, body))
    assert type_id == 397
    assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


# ---------------- default mode stays anonymous ----------------

def test_default_endpoint_still_anonymous(host_server):
    """No credentials configured: endpoint advertises anonymous and an
    anonymous ActivateSession still succeeds."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 43, 428,
                              channel=st["channel"]))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 431
        tokens = resp.Endpoints[0].UserIdentityTokens
        assert len(tokens) == 1
        assert tokens[0].PolicyId == "anonymous"
        assert tokens[0].TokenType == ua.UserTokenType.Anonymous

        create_session(s, st, seq=3, req_id=12)
        type_id, resp = activate(s, st, anonymous_token(),
                                 seq=4, req_id=13)
        assert type_id == 470
        assert resp.ResponseHeader.ServiceResult.value == 0


# ---------------- Stage 9.4 hardening ----------------

def test_activate_empty_user_token_rejected(auth_server):
    """A UserNameIdentityToken with encoding 0x01 but a zero-length body
    carries no credentials and must not authenticate."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st, token_ext(324, b""))
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


def test_activate_non_ns0_user_token_rejected(auth_server):
    """Only the NS0 UserNameIdentityToken (i=324) is valid; a token with
    the same numeric id in namespace 1 must not alias onto it."""
    policy = b"username"
    user_b = AUTH_USER.encode("ascii")
    pass_b = AUTH_PASS.encode("ascii")
    body = struct.pack("<i", len(policy)) + policy
    body += struct.pack("<i", len(user_b)) + user_b
    body += struct.pack("<i", len(pass_b)) + pass_b
    body += struct.pack("<i", -1)
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st, token_ext_ns(324, body, ns=1))
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == BAD_USER_ACCESS_DENIED


def test_read_before_activate_rejected(auth_server):
    """CreateSession alone does not grant data access when credentials are
    configured: Read is refused until ActivateSession succeeds."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        s.sendall(msg_service(st["token"], 3, 20, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == \
            BAD_SESSION_NOT_ACTIVATED

        type_id, resp = activate(s, st, username_token(AUTH_USER, AUTH_PASS),
                                 seq=4, req_id=21, handle=4)
        assert type_id == 470

        s.sendall(msg_service(st["token"], 5, 22, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=5))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 634
        assert resp.Results[0].StatusCode.value == 0


def test_discovery_allowed_before_activate(auth_server):
    """GetEndpoints/FindServers/CreateSession stay available without an
    activated session (clients must be able to discover and log in)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 23, 428,
                              channel=st["channel"]))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 431
        assert resp.Endpoints[0].UserIdentityTokens[0].PolicyId == "username"


def test_read_after_close_session_rejected(auth_server):
    """CloseSession clears the activated flag: later data services fail
    until a new session is created and activated."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        create_session(s, st)
        type_id, resp = activate(s, st, username_token(AUTH_USER, AUTH_PASS),
                                 seq=3, req_id=24, handle=2)
        assert type_id == 470
        s.sendall(msg_service(st["token"], 4, 25, 473,
                              payload=b"\x01",
                              channel=st["channel"], handle=3))
        recv_message(s)
        s.sendall(msg_service(st["token"], 5, 26, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=4))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 397
        assert resp.ResponseHeader.ServiceResult.value == \
            BAD_SESSION_NOT_ACTIVATED