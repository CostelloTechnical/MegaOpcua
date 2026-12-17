"""Stage 9 acceptance tests: library features & interoperability.

Uses the host binary with env hooks (see platform/host_posix/main_posix.c):
  OPCUA_CUSTOM_ADDR=1  custom address space (Byte/UInt16/read-only)
  OPCUA_CB_FILE=path   onWrite callback log
  OPCUA_QUAL_IDX=n     Uncertain quality on variable index n
  OPCUA_APP_URI/NAME   custom identity
"""
import socket
import struct
import time

import pytest

from asyncua import ua

from conftest import (
    HOST,
    browse_payload,
    create_mi_payload,
    create_sub_payload,
    handshake_and_open,
    msg_service,
    publish_payload,
    read_payload,
    recv_message,
    spawn_server,
    struct_from_binary,
    write_payload,
)


# ---------------- default address space: NamespaceArray + DataTypes ----

def test_raw_namespace_array(host_server):
    """Server_NamespaceArray (ns=0, i=2255): String[] with 2 entries,
    ValueRank 1, read-only AccessLevel 1."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        targets = [(0, 2255, a) for a in (13, 15, 17, 2, 3)]
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 5
        for dv in resp.Results:
            assert dv.StatusCode.value == 0
        v = resp.Results[0].Value
        assert v.VariantType == ua.VariantType.String
        assert bool(v.is_array) or isinstance(v.Value, list)
        uris = v.Value if isinstance(v.Value, list) else [v.Value]
        assert [str(u) for u in uris] == [
            "http://opcfoundation.org/UA/", "urn:arduino:mega2560:opcua"]
        assert resp.Results[1].Value.Value == 1          # ValueRank: 1-D
        assert resp.Results[2].Value.Value == 1          # read-only
        assert resp.Results[3].Value.Value == ua.NodeClass.Variable
        assert resp.Results[4].Value.Value.Name == "NamespaceArray"


def test_raw_datatype_metadata_nodes(host_server):
    """Built-in DataType nodes (1, 3, 4, 5, 6, 7, 10, 12): NodeClass 64
    and correct names — silences UaExpert TypeCache for Byte/UInt16 too."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        names = {1: "Boolean", 3: "Byte", 4: "Int16", 5: "UInt16",
                 6: "Int32", 7: "UInt32", 10: "Float", 12: "String"}
        targets = [(0, nid, attr) for nid in names for attr in (2, 3, 4)]
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 24
        for dv in resp.Results:
            assert dv.StatusCode.value == 0
        for j, (nid, name) in enumerate(names.items()):
            nc, bn, dn = resp.Results[3 * j:3 * j + 3]
            assert nc.Value.Value == ua.NodeClass.DataType
            assert bn.Value.Value.Name == name
            assert dn.Value.Value.Text == name


# ---------------- custom identity ----------------

@pytest.fixture()
def host_server_ident():
    proc = spawn_server({"OPCUA_APP_URI": "opc.tcp://MyCustomUri",
                         "OPCUA_APP_NAME": "MegaCustom"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_raw_custom_identity(host_server_ident):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 428,  # GetEndpoints
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        assert b"MyCustomUri" in rbody
        assert b"MegaCustom" in rbody


# ---------------- custom address space + Byte/UInt16 + read-only -----

@pytest.fixture()
def host_server_custom():
    proc = spawn_server({"OPCUA_CUSTOM_ADDR": "1"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_custom_address_space_browse(host_server_custom):
    """Custom space: browse CustomFolder (ns=1;i=2000) -> 4 children."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 527,
                              payload=browse_payload(1, 2000),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", rbody[12:16])[2]
        assert type_id == 530                  # BrowseResponse
        refs = struct.unpack("<i", rbody[52:56])[0]
        assert refs == 4                       # 4 children


def test_custom_address_space_implicit_browse(host_server_custom):
    """Custom space: UA_ROOT (ns=0;i=84) and UA_OBJECTS (ns=0;i=85) are
    implicitly browsable even if not explicitly listed in the custom table."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        
        # Browse UA_ROOT -> should show UA_OBJECTS as a child
        s.sendall(msg_service(st["token"], 2, 1, 527,
                              payload=browse_payload(0, 84),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.BrowseResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0
        assert len(resp.Results[0].References) >= 1
        assert [r.BrowseName.Name for r in resp.Results[0].References] == ["Objects"]
        
        # Browse UA_OBJECTS -> should show CustomFolder (ns=1;i=2000) as a child
        s.sendall(msg_service(st["token"], 3, 2, 527,
                              payload=browse_payload(0, 85),
                              channel=st["channel"], handle=2))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.BrowseResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0
        assert len(resp.Results[0].References) >= 1
        assert "CustomFolder" in [r.BrowseName.Name for r in resp.Results[0].References]


def test_custom_space_byte_uint16_readwrite(host_server_custom):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # Read ByteValue (ns=1;i=2001, attr 13)
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload([(1, 2001, 13)]),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0
        v = resp.Results[0].Value
        assert v.VariantType == ua.VariantType.Byte
        assert v.Value == 0                      # zero-default custom space
        # Write 0xC7 then read back
        dv = bytes([0x01, 0x03, 0xC7])
        s.sendall(msg_service(st["token"], 3, 2, 673,
                              payload=write_payload([(1, 2001, 13, dv)]),
                              channel=st["channel"], handle=2))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert resp.Results[0].value == 0
        s.sendall(msg_service(st["token"], 4, 3, 631,
                              payload=read_payload([(1, 2001, 13)]),
                              channel=st["channel"], handle=3))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].Value.Value == 0xC7
        # UInt16Value: write 0xFB2C (64300), read back
        dv = bytes([0x01, 0x05]) + struct.pack("<H", 0xFB2C)
        s.sendall(msg_service(st["token"], 5, 4, 673,
                              payload=write_payload([(1, 2002, 13, dv)]),
                              channel=st["channel"], handle=4))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert resp.Results[0].value == 0
        s.sendall(msg_service(st["token"], 6, 5, 631,
                              payload=read_payload([(1, 2002, 13)]),
                              channel=st["channel"], handle=5))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].Value.VariantType == ua.VariantType.UInt16
        assert resp.Results[0].Value.Value == 0xFB2C


def test_custom_space_read_only_rejected(host_server_custom):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        # ReadOnlyValue (ns=1;i=2003): AccessLevel must be 1, value defaults to 0
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload([(1, 2003, 17), (1, 2003, 13)]),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].Value.Value == 1          # AccessLevel
        assert resp.Results[1].Value.Value == 0          # zero-default (was 123456 pre-9.5)
        # Writing it must fail with BadNotWritable
        dv = bytes([0x01, 0x06]) + struct.pack("<i", 5)
        s.sendall(msg_service(st["token"], 3, 2, 673,
                              payload=write_payload([(1, 2003, 13, dv)]),
                              channel=st["channel"], handle=2))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, rbody[12:])
        assert resp.Results[0].value == 0x803B0000   # BadNotWritable


# ---------------- onWrite callback ------------------------------------

@pytest.fixture()
def cb_file(tmp_path):
    return str(tmp_path / "onwrite.log")


@pytest.fixture()
def host_server_cb(cb_file):
    proc = spawn_server({"OPCUA_CB_FILE": cb_file})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_onwrite_callback_fires(host_server_cb, cb_file):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        dv = bytes([0x01, 0x06]) + struct.pack("<i", 777)
        s.sendall(msg_service(st["token"], 2, 1, 673,
                              payload=write_payload([(1, 1003, 13, dv)]),
                              channel=st["channel"], handle=1))
        recv_message(s)
    time.sleep(0.2)
    with open(cb_file) as f:
        content = f.read()
    assert content.strip() == "2 777"   # vidx 2 = Int32Value


# ---------------- quality in Read and Publish -------------------------

@pytest.fixture()
def host_server_qual():
    proc = spawn_server({"OPCUA_QUAL_IDX": "2"})    # Int32Value
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_quality_uncertain_in_read(host_server_qual):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload([(1, 1003, 13)]),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        dv = resp.Results[0]
        assert dv.StatusCode.value == 0x40000000     # Uncertain
        assert dv.Value.Value == 123456              # value still present


def test_quality_uncertain_in_publish(host_server_qual):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, [(1, 1003, 42)]),
                              channel=st["channel"], handle=2))
        recv_message(s)
        # Publish: initial notification carries quality Uncertain
        s.sendall(msg_service(st["token"], 4, 3, 826,
                              payload=publish_payload(),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 829                        # PublishResponse
        # DataChangeNotification: DV mask must be 0x03 (Value + StatusCode)
        # and the StatusCode must be 0x40000000.
        # Body: sub_id(4)+avail(4)+more(1)+seq(4)+pubtime(8)+ndata(4)
        #       + extobj(6)+bodylen(4)+monitems(4)+chandle(4)+dv...
        dv_off = 82   # body: 12 sym + 4 type + 24 hdr + 4 sub + 4 avail
                      #      + 1 more + 4 seq + 8 time + 4 ndata + 6 extobj
                      #      + 4 bodylen + 4 count + 4 chandle
        assert body[dv_off] == 0x03                  # mask: Value + StatusCode
        status = struct.unpack("<I", body[dv_off + 6:dv_off + 10])[0]
        assert status == 0x40000000                  # Uncertain


def test_raw_monitor_metadata_nodes_rejected(host_server):
    """Subscribing to NS0 metadata nodes (i=2255 NamespaceArray,
    i=2259 ServerStatus.State) must return per-item
    BadAttributeIdInvalid — they are constants not backed by
    var_values, so monitoring them would publish malformed data."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        items = [(0, 2259, 30), (0, 2255, 31), (1, 1003, 32)]
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, items),
                              channel=st["channel"], handle=2))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0x80350000  # State
        assert resp.Results[1].StatusCode.value == 0x80350000  # NamespaceArray
        assert resp.Results[2].StatusCode.value == 0           # control: Good
        # and no malformed publish can be triggered for them


# ---------------- configured publishing interval ----------------------

@pytest.fixture()
def host_server_interval():
    proc = spawn_server({"OPCUA_PUB_INTERVAL": "250"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_raw_configured_publish_interval(host_server_interval):
    """A sketch-configured interval (250 ms) is reported as
    RevisedPublishingInterval/RevisedSamplingInterval in both
    CreateSubscription and CreateMonitoredItems responses."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.CreateSubscriptionResponse, body[12:])
        assert resp.Parameters.RevisedPublishingInterval == 250.0
        sub_id = resp.Parameters.SubscriptionId
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, [(1, 1003, 7)]),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0
        assert resp.Results[0].RevisedSamplingInterval == 250.0


# ---------------- configured session timeout / keep-alive -------------

@pytest.fixture()
def host_server_92():
    proc = spawn_server({"OPCUA_IDLE_TIMEOUT": "60000",
                         "OPCUA_KEEPALIVE": "20"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


def test_raw_configured_timeout_and_keepalive(host_server_92):
    """Sketch-configured idle timeout (60 s) is negotiated as
    RevisedSessionTimeout; keep-alive count 20 as RevisedMaxKeepAliveCount."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 461,  # CreateSession
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateSessionResponse, body[12:])
        assert resp.Parameters.RevisedSessionTimeout == 60000.0
        s.sendall(msg_service(st["token"], 3, 2, 787,  # CreateSubscription
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateSubscriptionResponse, body[12:])
        assert resp.Parameters.RevisedMaxKeepAliveCount == 20