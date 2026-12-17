"""Stage 6 acceptance tests: Read & Write of attributes and live values."""
import asyncio
import socket
import struct
import time

from asyncua import ua
from asyncua.client import Client

from conftest import (
    HOST,
    USER_VARS,
    dv_scalar,
    handshake_and_open,
    msg_service,
    read_payload,
    recv_message,
    struct_from_binary,
    write_payload,
)


# ---------------- asyncua integration tests ----------------

def test_asyncua_read_all_values(host_server):
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            values = {}
            for i, name in enumerate(USER_VARS):
                node = client.get_node(ua.NodeId(1001 + i, 1))
                values[name] = await node.read_value()
            return values
        finally:
            await client.disconnect()
    values = asyncio.run(run())
    assert values["BoolValue"] == True    # noqa: E712
    assert values["Int16Value"] == -42
    assert values["Int32Value"] == 123456
    assert values["UInt32Value"] == 4000000000
    assert abs(values["FloatValue"] - 3.14) < 0.001


def test_asyncua_read_names_and_attributes(host_server):
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            node = client.get_node(ua.NodeId(1003, 1))  # Int32Value
            bn = await node.read_browse_name()
            dn = await node.read_display_name()
            nc = await node.read_node_class()
            dt = await node.read_data_type()
            return bn, dn, nc, dt
        finally:
            await client.disconnect()
    bn, dn, nc, dt = asyncio.run(run())
    assert bn.NamespaceIndex == 1 and bn.Name == "Int32Value"
    assert dn.Text == "Int32Value"
    assert nc == ua.NodeClass.Variable
    assert dt.Identifier == 6  # Int32 DataType NodeId


def test_asyncua_write_and_read_back(host_server):
    async def run():
        client = Client("opc.tcp://127.0.0.1:4840")
        client.timeout = 3
        await client.connect()
        try:
            int_node = client.get_node(ua.NodeId(1003, 1))
            bool_node = client.get_node(ua.NodeId(1001, 1))
            float_node = client.get_node(ua.NodeId(1005, 1))
            await int_node.write_value(ua.Variant(654321, ua.VariantType.Int32))
            await bool_node.write_value(ua.Variant(False, ua.VariantType.Boolean))
            await float_node.write_value(ua.Variant(2.5, ua.VariantType.Float))
            r_int = await int_node.read_value()
            r_bool = await bool_node.read_value()
            r_float = await float_node.read_value()
            return r_int, r_bool, r_float
        finally:
            await client.disconnect()
    r_int, r_bool, r_float = asyncio.run(run())
    assert r_int == 654321
    assert r_bool == False  # noqa: E712
    assert abs(r_float - 2.5) < 0.001


# ---------------- raw-socket tests ----------------

def test_raw_multi_attribute_read(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Seed a known value: earlier tests may have written Int32Value.
        dv = dv_scalar(6, struct.pack("<i", 123456))
        s.sendall(msg_service(st["token"], 2, 39, 673,
                              payload=write_payload([(1, 1003, 13, dv)]),
                              channel=st["channel"], handle=7))
        recv_message(s)
        targets = [(1, 1003, a) for a in (1, 2, 3, 4, 13, 14, 17)]
        s.sendall(msg_service(st["token"], 3, 40, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=8))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 634                  # ReadResponse
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.ResponseHeader.RequestHandle == 8
        assert len(resp.Results) == 7
        dvs = resp.Results
        assert dvs[0].Value.Value.Identifier == 1003      # NodeId
        assert dvs[1].Value.Value == ua.NodeClass.Variable
        assert dvs[2].Value.Value.Name == "Int32Value"    # BrowseName
        assert dvs[3].Value.Value.Text == "Int32Value"    # DisplayName
        assert dvs[4].Value.Value == 123456               # Value
        assert dvs[5].Value.Value.Identifier == 6         # DataType Int32
        assert dvs[6].Value.Value == 3                    # AccessLevel
        for dv in dvs:
            assert dv.StatusCode.value == 0


def test_raw_write_and_read_back(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Write Int32Value = 777 (DataValue mask 0x01 + Variant Int32)
        dv = dv_scalar(6, struct.pack("<i", 777))
        s.sendall(msg_service(st["token"], 2, 41, 673,
                              payload=write_payload([(1, 1003, 13, dv)]),
                              channel=st["channel"], handle=9))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 676                  # WriteResponse
        resp = struct_from_binary(ua.WriteResponse, body[12:])
        assert len(resp.Results) == 1
        assert resp.Results[0].value == 0      # Good
        # Read back
        s.sendall(msg_service(st["token"], 3, 42, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=10))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.Results[0].Value.Value == 777


def test_raw_read_unknown_node(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 43, 631,
                              payload=read_payload([(1, 9999, 13)]),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80340000
        # asyncua wraps a missing Value as a null Variant
        assert resp.Results[0].Value.Value is None


def test_raw_read_invalid_attribute(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Attribute 21 (unsupported) on a variable
        s.sendall(msg_service(st["token"], 2, 44, 631,
                              payload=read_payload([(1, 1003, 21)]),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80350000  # BadAttributeIdInvalid


def test_raw_read_value_on_object_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 45, 631,
                              payload=read_payload([(1, 1000, 13)]),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80350000  # BadAttributeIdInvalid


def test_raw_write_type_mismatch_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Write an Int32 to the Bool variable
        dv = dv_scalar(6, struct.pack("<i", 5))
        s.sendall(msg_service(st["token"], 2, 46, 673,
                              payload=write_payload([(1, 1001, 13, dv)]),
                              channel=st["channel"], handle=4))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, body[12:])
        assert resp.Results[0].value == 0x80740000  # BadTypeMismatch


def test_raw_write_unknown_node_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = dv_scalar(6, struct.pack("<i", 5))
        s.sendall(msg_service(st["token"], 2, 47, 673,
                              payload=write_payload([(1, 9999, 13, dv)]),
                              channel=st["channel"], handle=5))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, body[12:])
        assert resp.Results[0].value == 0x80340000  # BadNodeIdUnknown


def test_raw_write_object_value_rejected(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = dv_scalar(6, struct.pack("<i", 5))
        s.sendall(msg_service(st["token"], 2, 48, 673,
                              payload=write_payload([(1, 1000, 13, dv)]),
                              channel=st["channel"], handle=6))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, body[12:])
        assert resp.Results[0].value == 0x80350000  # BadAttributeIdInvalid


def test_read_write_across_reconnects_persists_values(host_server):
    """Written values live in SRAM: they survive reconnects within a boot."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = dv_scalar(6, struct.pack("<i", 31337))
        s.sendall(msg_service(st["token"], 2, 50, 673,
                              payload=write_payload([(1, 1003, 13, dv)]),
                              channel=st["channel"], handle=1))
        recv_message(s)
    time.sleep(0.05)
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 51, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, body[12:])
        assert resp.Results[0].Value.Value == 31337


# ---------------- Stage 6 fix regressions ----------------

def test_raw_numeric_02_nodeid_read(host_server):
    """0x02 Numeric NodeIds (UInt16 ns + UInt32 id) must decode correctly."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Write 0x0BB8 via a 0x02 Numeric NodeId in the WriteValue.
        wbody = struct.pack("<i", 1)               # nodesToWrite: 1
        wbody += struct.pack("<BHI", 2, 1, 1003)   # Numeric NodeId
        wbody += struct.pack("<I", 13)             # attributeId Value
        wbody += struct.pack("<i", -1)             # indexRange: null
        wbody += dv_scalar(6, struct.pack("<i", 0x0BB8))
        s.sendall(msg_service(st["token"], 2, 59, 673,
                              payload=wbody, channel=st["channel"], handle=19))
        mtype, wresp, _ = recv_message(s)
        assert mtype == b"MSG"
        wresp = struct_from_binary(ua.WriteResponse, wresp[12:])
        assert wresp.Results[0].value == 0
        # Read back via a 0x02 Numeric NodeId in the ReadValueId.
        body = struct.pack("<d", 0.0)          # maxAge
        body += struct.pack("<I", 0)           # timestampsToReturn
        body += struct.pack("<i", 1)           # nodesToRead: 1
        body += struct.pack("<BHI", 2, 1, 1003)  # Numeric NodeId: ns=1, id=1003
        body += struct.pack("<I", 13)          # attributeId Value
        body += struct.pack("<i", -1)          # indexRange: null
        body += b"\x00\x00" + struct.pack("<i", -1)  # dataEncoding: null
        s.sendall(msg_service(st["token"], 3, 60, 631,
                              payload=body, channel=st["channel"], handle=20))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 1
        assert resp.Results[0].StatusCode.value == 0
        assert resp.Results[0].Value.Value == 0x0BB8


def test_raw_read_null_array(host_server):
    """nodesToRead = -1 (null array) is valid: 0 results, no desync."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
        body += struct.pack("<i", -1)          # null array
        s.sendall(msg_service(st["token"], 2, 61, 631,
                              payload=body, channel=st["channel"], handle=21))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert len(resp.Results) == 0


def test_raw_read_empty_array(host_server):
    """nodesToRead = 0 (empty array) is valid: 0 results, no desync."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
        body += struct.pack("<i", 0)           # empty array
        s.sendall(msg_service(st["token"], 2, 62, 631,
                              payload=body, channel=st["channel"], handle=22))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert len(resp.Results) == 0


def test_raw_write_null_variant(host_server):
    """A null Variant (encoding 0x00) must parse without desync and be
    rejected with a status (not Good, not a decode error)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = bytes([0x01, 0x00])               # mask 0x01, null Variant
        s.sendall(msg_service(st["token"], 2, 63, 673,
                              payload=write_payload([(1, 1003, 13, dv)]),
                              channel=st["channel"], handle=23))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert len(resp.Results) == 1
        assert resp.Results[0].value != 0      # no value written


def test_raw_write_datavalue_without_value(host_server):
    """DataValue mask without bit 0x01 (no Value present) must parse.

    The StatusCode bytes are skipped per the mask (bit 0x02), and the
    second write target proves the stream stays in sync."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = bytes([0x02]) + struct.pack("<I", 0)  # mask 0x02, StatusCode Good
        good = dv_scalar(6, struct.pack("<i", 555))
        s.sendall(msg_service(st["token"], 2, 64, 673,
                              payload=write_payload([(1, 1003, 13, dv),
                                                    (1, 1003, 13, good)]),
                              channel=st["channel"], handle=24))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert len(resp.Results) == 2
        assert resp.Results[0].value != 0      # no value written
        assert resp.Results[1].value == 0      # second target parsed fine


def test_raw_write_empty_array_then_read(host_server):
    """nodesToWrite = 0 must yield an empty WriteResponse and keep the
    channel usable for a follow-up request."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        body = struct.pack("<i", 0)            # empty nodesToWrite
        s.sendall(msg_service(st["token"], 2, 65, 673,
                              payload=body, channel=st["channel"], handle=25))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert resp.ResponseHeader.ServiceResult.value == 0
        assert len(resp.Results) == 0
        # follow-up read must still work on the same channel
        s.sendall(msg_service(st["token"], 3, 66, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=26))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0


def test_raw_short_msg_header_rejected(host_server):
    """A MSG/OPN/CLO frame with size < 12 must be rejected (underflow guard),
    not interpreted as a ~4 GB body."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"MSG" + b"F" + struct.pack("<I", 10) + b"\x00\x00")
        mtype, body, _ = recv_message(s)
        assert mtype == b"ERR"
        code, = struct.unpack("<I", body[:4])
        assert code == 0x80070000              # BadDecodingError


def test_raw_read_server_status_state(host_server):
    """ns=0, i=2259 (Server_ServerStatus_State): UaExpert's keep-alive
    node. Value must be Int32 0 (Running), NodeClass Variable, and the
    AccessLevel read-only (0x01)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        targets = [(0, 2259, a) for a in (13, 2, 17)]
        body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
        body += struct.pack("<i", len(targets))
        for ns, nid, attr in targets:
            body += struct.pack("<BHI", 2, ns, nid)
            body += struct.pack("<I", attr)
            body += struct.pack("<i", -1)
            body += b"\x00\x00" + struct.pack("<i", -1)
        s.sendall(msg_service(st["token"], 2, 70, 631,
                               payload=body, channel=st["channel"], handle=30))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 3
        for dv in resp.Results:
            assert dv.StatusCode.value == 0
        assert resp.Results[0].Value.Value == 0        # ServerState.Running
        assert resp.Results[1].Value.Value == ua.NodeClass.Variable
        assert resp.Results[2].Value.Value == 1        # readable only


def test_raw_write_server_status_state_rejected(host_server):
    """Writing to ServerStatus.State must return BadNotWritable."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = dv_scalar(6, struct.pack("<i", 1))
        body = struct.pack("<i", 1)
        body += struct.pack("<BHI", 2, 0, 2259)
        body += struct.pack("<I", 13)
        body += struct.pack("<i", -1)
        body += dv
        s.sendall(msg_service(st["token"], 2, 71, 673,
                               payload=body, channel=st["channel"], handle=31))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert resp.Results[0].value == 0x803B0000     # BadNotWritable


def test_raw_read_organizes_metadata(host_server):
    """ns=0, i=35 (Organizes): UaExpert TypeCache reads NodeClass (32),
    BrowseName and DisplayName — all must be Good."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        targets = [(0, 35, 2), (0, 35, 3), (0, 35, 4)]
        body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
        body += struct.pack("<i", len(targets))
        for ns, nid, attr in targets:
            body += struct.pack("<BBH", 1, ns, nid)
            body += struct.pack("<I", attr)
            body += struct.pack("<i", -1)
            body += b"\x00\x00" + struct.pack("<i", -1)
        s.sendall(msg_service(st["token"], 2, 72, 631,
                               payload=body, channel=st["channel"], handle=32))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 3
        for dv in resp.Results:
            assert dv.StatusCode.value == 0
        assert resp.Results[0].Value.Value == ua.NodeClass.ReferenceType
        assert resp.Results[1].Value.Value.Name == "Organizes"
        assert resp.Results[2].Value.Value.Text == "Organizes"