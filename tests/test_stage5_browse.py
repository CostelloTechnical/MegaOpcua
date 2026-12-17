"""Stage 5 acceptance tests: static address space + Browse."""
import asyncio
import socket
import struct

from asyncua import ua
from asyncua.client import Client

from conftest import (
    HOST,
    USER_VARS,
    browse_payload,
    handshake_and_open,
    msg_service,
    recv_message,
    struct_from_binary,
)


# ---------------- asyncua integration tests ----------------

def test_asyncua_browse_root_to_objects(host_server):
    """Root -> Objects -> ArduinoMega, browse-only (Read is Stage 6)."""
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            root_children = await client.nodes.root.get_children()
            objects_children = await client.nodes.objects.get_children()
            folder = client.get_node(ua.NodeId(1000, 1))
            folder_children = await folder.get_children()
            return root_children, objects_children, folder_children
        finally:
            await client.disconnect()
    root_children, objects_children, folder_children = asyncio.run(run())
    root_ids = [n.nodeid.Identifier for n in root_children]
    assert 85 in root_ids, root_ids
    obj_ids = [n.nodeid.Identifier for n in objects_children]
    assert 1000 in obj_ids, obj_ids
    folder_ids = [n.nodeid.Identifier for n in folder_children]
    assert len(folder_ids) == len(USER_VARS), folder_ids


def test_asyncua_browse_user_folder(host_server):
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            folder = client.get_node(ua.NodeId(1000, 1))
            children = await folder.get_children()
            ids = [c.nodeid.Identifier for c in children]
            return ids
        finally:
            await client.disconnect()
    ids = asyncio.run(run())
    assert len(ids) == len(USER_VARS), ids
    assert all(isinstance(i, int) and 1000 < i <= 1005 for i in ids), ids


# ---------------- raw-socket tests ----------------

def test_raw_browse_user_folder(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 30, 527,
                              payload=browse_payload(1, 1000),
                              channel=st["channel"], handle=9))
        mtype, body, channel = recv_message(s)
        assert mtype == b"MSG"
        assert channel == st["channel"]
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 530                       # BrowseResponse
        resp = struct_from_binary(ua.BrowseResponse, body[12:])
        assert resp.ResponseHeader.RequestHandle == 9
        assert len(resp.Results) == 1
        result = resp.Results[0]
        assert result.StatusCode.value == 0
        assert result.ContinuationPoint is None     # capped, no continuation
        names = [r.BrowseName.Name for r in result.References]
        assert set(names) == set(USER_VARS)
        for r in result.References:
            assert r.ReferenceTypeId.Identifier == 35   # Organizes
            assert r.IsForward is True
            assert r.NodeId.NamespaceIndex == 1
            assert r.NodeClass in (ua.NodeClass.Object, ua.NodeClass.Variable)
            assert r.TypeDefinition.Identifier == 0   # null ExpandedNodeId


def test_raw_browse_root_hierarchy(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 31, 527,
                              payload=browse_payload(0, 84),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.BrowseResponse, body[12:])
        names = [r.BrowseName.Name for r in resp.Results[0].References]
        assert names == ["Objects"]
        # Objects children include ArduinoMega
        s.sendall(msg_service(st["token"], 3, 32, 527,
                              payload=browse_payload(0, 85),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.BrowseResponse, body[12:])
        names = [r.BrowseName.Name for r in resp.Results[0].References]
        assert names == ["ArduinoMega"]


def test_raw_browse_unknown_node(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 33, 527,
                              payload=browse_payload(1, 9999),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.BrowseResponse, body[12:])
        assert len(resp.Results) == 1
        assert resp.Results[0].StatusCode.value == 0x80340000  # BadNodeIdUnknown
        assert len(resp.Results[0].References) == 0


def test_browse_after_full_session_lifecycle(host_server):
    """Browse with an active session (the UaExpert flow)."""
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            folder = client.get_node(ua.NodeId(1000, 1))
            children = await folder.get_children()
            classes = [c.nodeid.Identifier for c in children]
            return classes
        finally:
            await client.disconnect()
    classes = asyncio.run(run())
    assert len(classes) == len(USER_VARS)
    assert all(1000 < c <= 1005 for c in classes)