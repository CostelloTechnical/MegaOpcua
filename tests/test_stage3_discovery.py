"""Stage 3 acceptance tests: Discovery — GetEndpoints and FindServers."""
import asyncio
import socket
import struct
import time

from asyncua import ua
from asyncua.client.ua_client import UaClient

from conftest import (
    BAD_SERVICE_UNSUPPORTED,
    HOST,
    POLICY_NONE,
    handshake_and_open,
    msg_service,
    recv_message,
    response_for,
)

TRANSPORT_PROFILE = b"http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"


# ---------------- asyncua integration tests ----------------

async def _connect_and_open():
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
        return c
    except BaseException:
        c.disconnect_socket()
        raise


def test_asyncua_get_endpoints(host_server):
    async def run():
        c = await _connect_and_open()
        try:
            endpoints = await c.get_endpoints(ua.GetEndpointsParameters())
            return endpoints
        finally:
            c.disconnect_socket()
    endpoints = asyncio.run(run())
    assert len(endpoints) >= 1
    ep = endpoints[0]
    assert ep.EndpointUrl == "opc.tcp://127.0.0.1:4840"
    assert ep.SecurityMode == ua.MessageSecurityMode.None_
    assert ep.SecurityPolicyUri == "http://opcfoundation.org/UA/SecurityPolicy#None"
    assert ep.TransportProfileUri == TRANSPORT_PROFILE.decode()
    assert ep.Server.ApplicationUri == "urn:arduino:mega2560:opcua"
    assert ep.Server.ApplicationType == ua.ApplicationType.Server
    assert ep.Server.DiscoveryUrls[0] == "opc.tcp://127.0.0.1:4840"
    assert len(ep.UserIdentityTokens) == 1
    assert ep.UserIdentityTokens[0].TokenType == ua.UserTokenType.Anonymous
    assert ep.UserIdentityTokens[0].PolicyId == "anonymous"


def test_asyncua_find_servers(host_server):
    async def run():
        c = await _connect_and_open()
        try:
            params = ua.FindServersParameters()
            params.EndpointUrl = "opc.tcp://127.0.0.1:4840"
            servers = await c.find_servers(params)
            return servers
        finally:
            c.disconnect_socket()
    servers = asyncio.run(run())
    assert len(servers) == 1
    assert servers[0].ApplicationUri == "urn:arduino:mega2560:opcua"
    assert servers[0].ApplicationType == ua.ApplicationType.Server
    assert servers[0].DiscoveryUrls[0] == "opc.tcp://127.0.0.1:4840"


# ---------------- raw-socket tests ----------------

def test_raw_get_endpoints_response(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 42, 428,
                              channel=st["channel"]))  # GetEndpointsRequest
        mtype, body, channel = recv_message(s)
        assert mtype == b"MSG"
        assert channel == st["channel"]
        token, seq, req_id = struct.unpack("<III", body[:12])
        assert token == st["token"] and req_id == 42 and seq == 2
        type_id, resp = response_for(body[12:])
        assert type_id == 431
        assert resp.ResponseHeader.RequestHandle == 1
        assert resp.ResponseHeader.ServiceResult.value == 0
        ep = resp.Endpoints[0]
        assert ep.EndpointUrl == "opc.tcp://127.0.0.1:4840"
        assert ep.SecurityMode == ua.MessageSecurityMode.None_
        assert ep.SecurityPolicyUri == POLICY_NONE.decode()
        assert ep.TransportProfileUri == TRANSPORT_PROFILE.decode()
        assert ep.Server.ApplicationUri == "urn:arduino:mega2560:opcua"
        assert ep.Server.ApplicationName.Text == "ArduinoMega2560"
        assert ep.Server.DiscoveryUrls[0] == "opc.tcp://127.0.0.1:4840"
        assert ep.ServerCertificate is None
        assert len(ep.UserIdentityTokens) == 1
        assert ep.UserIdentityTokens[0].PolicyId == "anonymous"
        assert ep.UserIdentityTokens[0].TokenType == ua.UserTokenType.Anonymous
        assert ep.SecurityLevel == 0


def test_raw_find_servers_response(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 7, 422,
                              channel=st["channel"]))  # FindServersRequest
        mtype, body, channel = recv_message(s)
        assert mtype == b"MSG"
        assert channel == st["channel"]
        type_id, resp = response_for(body[12:])
        assert type_id == 425
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert len(resp.Servers) == 1
        srv = resp.Servers[0]
        assert srv.ApplicationUri == "urn:arduino:mega2560:opcua"
        assert srv.ProductUri == "urn:arduino:megaopcua"
        assert srv.ApplicationType == ua.ApplicationType.Server
        assert srv.DiscoveryUrls[0] == "opc.tcp://127.0.0.1:4840"


def test_unknown_service_still_service_fault(host_server):
    """Regression: services other than discovery get Bad_ServiceUnsupported."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # ReadRequest with no parameter section: the generic dispatch answers
        # ServiceFault (Bad_ServiceUnsupported) instead of a decode error.
        s.sendall(msg_service(st["token"], 2, 9, 631,
                              channel=st["channel"], handle=9))
        mtype, body, channel = recv_message(s)
        assert mtype == b"MSG"
        type_id, resp = response_for(body[12:])
        assert type_id == 397                  # ServiceFault
        assert resp.ResponseHeader.RequestHandle == 9
        assert resp.ResponseHeader.ServiceResult.value == BAD_SERVICE_UNSUPPORTED


def test_discovery_over_reconnect(host_server):
    """Endpoint discovery must survive connect/disconnect cycles."""
    for _ in range(3):
        with socket.create_connection(HOST, timeout=2.0) as s:
            s.settimeout(2.0)
            st = handshake_and_open(s)
            s.sendall(msg_service(st["token"], 2, 5, 428,
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            assert mtype == b"MSG"
            type_id, resp = response_for(body[12:])
            assert type_id == 431
            assert len(resp.Endpoints) == 1
            assert resp.Endpoints[0].EndpointUrl == "opc.tcp://127.0.0.1:4840"
        time.sleep(0.05)