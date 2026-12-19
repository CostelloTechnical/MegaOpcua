"""Shared fixtures and wire helpers for the MicroOpcUa host test suite.

All raw-socket framing helpers live here so each Stage test module stays
focused on its own assertions. Test modules import them with
``from conftest import ...`` (pytest puts this directory on sys.path).
"""
import os
import socket
import struct
import subprocess
import time

import pytest

HOST = ("127.0.0.1", 4840)
URL = b"opc.tcp://127.0.0.1:4840"
POLICY_NONE = b"http://opcfoundation.org/UA/SecurityPolicy#None"

USER_VARS = ["BoolValue", "Int16Value", "Int32Value", "UInt32Value", "FloatValue"]
DEFAULTS = {
    "BoolValue": True,
    "Int16Value": -42,
    "Int32Value": 123456,
    "UInt32Value": 4000000000,
    "FloatValue": 3.14,
}

# OPC UA / TCP status codes used across the suite
BAD_DECODING_ERROR = 0x80070000
BAD_SERVICE_UNSUPPORTED = 0x800B0000
BAD_SECURITY_CHECKS_FAILED = 0x80130000
BAD_SESSION_NOT_ACTIVATED = 0x80270000
BAD_NODE_ID_UNKNOWN = 0x80340000
BAD_ATTRIBUTE_ID_INVALID = 0x80350000
BAD_SECURITY_MODE_REJECTED = 0x80540000
BAD_TCP_MESSAGE_TYPE_INVALID = 0x807E0000
BAD_TCP_SECURE_CHANNEL_UNKNOWN = 0x807F0000
BAD_TCP_MESSAGE_TOO_LARGE = 0x80800000
BAD_SEQUENCE_NUMBER_INVALID = 0x80880000
BAD_PROTOCOL_VERSION_UNSUPPORTED = 0x80BE0000

BIN_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "build", "opcua_host")


def wait_for_server(proc, host=HOST, timeout=2.0):
    """Poll TCP connect until the server accepts (fails fast if it died)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("host server exited before accepting")
        try:
            with socket.create_connection(host, timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise TimeoutError(f"host server not listening on {host} within {timeout}s")


def spawn_server(env=None):
    """Start the host binary (optionally with extra env vars), wait until it
    accepts connections, and return the Popen object."""
    full_env = None if env is None else {**os.environ, **env}
    proc = subprocess.Popen([BIN_PATH], env=full_env)
    try:
        wait_for_server(proc)
    except Exception:
        proc.terminate()
        proc.wait(timeout=2)
        raise
    return proc


@pytest.fixture()
def host_server():
    """Function-scoped: every test gets a fresh server on port 4840, so
    env-driven fixtures in test modules never collide with it and no
    server state leaks between tests."""
    proc = spawn_server()
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


# ---------------- HEL / framing ----------------

def hel_message(url=URL, version=0, recv_buf=8192, send_buf=8192,
                max_msg=8192, max_chunk=0, size=None, url_len=None):
    """Build a HEL message. Overrides let tests create malformed frames."""
    claimed_len = len(url) if url_len is None else url_len
    body = struct.pack("<IIIII", version, recv_buf, send_buf, max_msg,
                       max_chunk) + struct.pack("<I", claimed_len) + url
    total = 8 + len(body) if size is None else size
    return b"HEL" + b"F" + struct.pack("<I", total) + body


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def recv_message(s):
    """Read one message; returns (type, body, channel_id_or_None)."""
    header = recv_exact(s, 8)
    mtype, size = header[:3], struct.unpack("<I", header[4:8])[0]
    if mtype in (b"OPN", b"MSG", b"CLO"):
        channel, = struct.unpack("<I", recv_exact(s, 4))
        return mtype, recv_exact(s, size - 12), channel
    return mtype, recv_exact(s, size - 8), None


def expect_err(s, code):
    mtype, body, _channel = recv_message(s)
    assert mtype == b"ERR"
    err, = struct.unpack("<I", body[:4])
    assert err == code, f"expected {code:#010x}, got {err:#010x}"
    return body


def assert_closed(s):
    """Server must close the socket after an ERR (strict cleanup)."""
    try:
        s.settimeout(2.0)
        while True:
            if s.recv(4096) == b"":
                return
    except ConnectionResetError:
        return
    pytest.fail("server did not close the connection")


def handshake(s):
    """HEL/ACK exchange; returns the ACK maxChunk field."""
    s.sendall(hel_message())
    mtype, body, _channel = recv_message(s)
    assert mtype == b"ACK"
    version, recv_buf, send_buf, max_msg, max_chunk = struct.unpack("<IIIII", body[:20])
    assert (version, recv_buf, send_buf, max_msg) == (0, 8192, 8192, 8192)
    return max_chunk


# ---------------- SecureChannel ----------------

def nid_fourbyte(nid):
    return struct.pack("<BBH", 0x01, 0x00, nid)


def request_header(handle, token=b"\x00\x00", timeout=0):
    body = token
    body += struct.pack("<q", 0)          # Timestamp
    body += struct.pack("<I", handle)     # RequestHandle
    body += struct.pack("<I", 0)          # ReturnDiagnostics
    body += struct.pack("<i", -1)         # AuditEntryId: null
    body += struct.pack("<I", timeout)    # TimeoutHint
    body += b"\x00\x00\x00"               # AdditionalHeader: null ExtObj
    return body


def opn_message(seq=1, req_id=1, request_type=0, security_mode=1,
                lifetime=60000, nonce=b"", policy=POLICY_NONE, cert=-1,
                version=0, handle=1, channel=0):
    body = struct.pack("<I", channel)     # SecureChannelId header field
    body += struct.pack("<i", len(policy)) + policy
    body += struct.pack("<ii", cert, -1)  # SenderCertificate, Thumbprint
    body += struct.pack("<II", seq, req_id)
    body += nid_fourbyte(446)             # OpenSecureChannelRequest
    body += request_header(handle)
    body += struct.pack("<III", version, request_type, security_mode)
    body += struct.pack("<i", len(nonce)) + nonce
    body += struct.pack("<I", lifetime)
    return b"OPN" + b"F" + struct.pack("<I", 8 + len(body)) + body


def msg_service(token, seq, req_id, type_id=631, payload=b"", handle=1,
                channel=0):
    body = struct.pack("<I", channel)     # SecureChannelId header field
    body += struct.pack("<III", token, seq, req_id)
    body += nid_fourbyte(type_id)
    body += request_header(handle)
    body += payload
    return b"MSG" + b"F" + struct.pack("<I", 8 + len(body)) + body


def recv_opn_response(s):
    """Parse an OPN response; returns a dict of the interesting fields."""
    mtype, body, hdr_channel = recv_message(s)
    assert mtype == b"OPN"
    pos = 0
    (uri_len,) = struct.unpack("<i", body[pos:pos + 4])
    uri = body[pos + 4:pos + 4 + uri_len]
    pos += 4 + uri_len
    cert, thumb = struct.unpack("<ii", body[pos:pos + 8])
    pos += 8
    seq, req_id = struct.unpack("<II", body[pos:pos + 8])
    pos += 8
    type_id = struct.unpack("<BBH", body[pos:pos + 4])[2]
    pos += 4
    r_ts, r_handle, r_status = struct.unpack("<qII", body[pos:pos + 16])
    pos += 16
    diag = body[pos]; pos += 1
    (str_table,) = struct.unpack("<i", body[pos:pos + 4]); pos += 4
    pos += 3  # AdditionalHeader (null ExtObj)
    version, chan_id, token_id = struct.unpack("<III", body[pos:pos + 12])
    pos += 12
    created, = struct.unpack("<q", body[pos:pos + 8])
    pos += 8
    lifetime, nonce = struct.unpack("<Ii", body[pos:pos + 8])
    return {
        "hdr_channel": hdr_channel, "policy": uri, "cert": cert,
        "thumb": thumb, "seq": seq, "req_id": req_id, "type_id": type_id,
        "r_handle": r_handle, "r_status": r_status, "version": version,
        "channel_id": chan_id, "token_id": token_id,
        "created": created, "lifetime": lifetime, "nonce": nonce,
    }


def open_channel_raw(s, **kwargs):
    s.sendall(opn_message(**kwargs))
    resp = recv_opn_response(s)
    assert resp["type_id"] == 449
    return resp


def handshake_and_open(s):
    """HEL/ACK + OPN issue; returns {"channel", "token"} ids."""
    s.sendall(hel_message())
    mtype, _body, _channel = recv_message(s)
    assert mtype == b"ACK"
    s.sendall(opn_message())
    mtype, body, _channel = recv_message(s)
    assert mtype == b"OPN"
    (uri_len,) = struct.unpack("<i", body[0:4])
    pos = 4 + uri_len + 8 + 8            # URI, cert/thumb, seq/reqId
    assert struct.unpack("<BBH", body[pos:pos + 4])[2] == 449
    pos += 4 + 24 + 4                    # TypeId, ResponseHeader, ProtoVersion
    chan_id, token_id = struct.unpack("<II", body[pos:pos + 8])
    return {"channel": chan_id, "token": token_id}


# ---------------- response deserialization ----------------

def struct_from_binary(cls, buf):
    import io
    from asyncua.ua.ua_binary import struct_from_binary as sfb
    return sfb(cls, io.BytesIO(buf))


RESPONSE_CLASSES = {
    397: "ServiceFault",
    425: "FindServersResponse",
    431: "GetEndpointsResponse",
    464: "CreateSessionResponse",
    470: "ActivateSessionResponse",
    476: "CloseSessionResponse",
    530: "BrowseResponse",
    634: "ReadResponse",
    676: "WriteResponse",
    754: "CreateMonitoredItemsResponse",
    784: "DeleteMonitoredItemsResponse",
    790: "CreateSubscriptionResponse",
    796: "ModifySubscriptionResponse",
    829: "PublishResponse",
    850: "DeleteSubscriptionsResponse",
}


def response_for(body):
    """Parse a MSG response body (starting at the TypeId) via asyncua.

    Returns (type_id, deserialized_response)."""
    import io
    from asyncua import ua as _ua
    from asyncua.ua.ua_binary import struct_from_binary as sfb
    type_id = struct.unpack("<BBH", body[0:4])[2]
    name = RESPONSE_CLASSES.get(type_id)
    if name is None:
        raise KeyError(f"no deserializer registered for TypeId {type_id}")
    cls = getattr(_ua, name)
    return type_id, sfb(cls, io.BytesIO(body))


# ---------------- service payloads ----------------

def browse_payload(ns, node_id):
    """ViewDescription + maxRefs + one BrowseDescription."""
    body = b"\x00\x00"                    # View.ViewId: TwoByte NodeId 0
    body += struct.pack("<q", 0)          # Timestamp
    body += struct.pack("<I", 0)          # ViewVersion
    body += struct.pack("<I", 0)          # requestedMaxReferencesPerNode
    body += struct.pack("<i", 1)          # nodesToBrowse: 1 entry
    body += struct.pack("<BBH", 1, ns, node_id)  # NodeId (FourByte)
    body += struct.pack("<I", 0)          # BrowseDirection: Forward
    body += struct.pack("<BBH", 1, 0, 35)  # referenceTypeId: Organizes
    body += b"\x01"                       # includeSubtypes: true
    body += struct.pack("<I", 0)          # nodeClassMask: all
    body += struct.pack("<I", 0x3F)       # resultMask: everything
    return body


def read_payload(targets):
    """targets: list of (ns, node_id, attribute_id)."""
    body = struct.pack("<d", 0.0)         # maxAge
    body += struct.pack("<I", 0)          # timestampsToReturn
    body += struct.pack("<i", len(targets))
    for ns, nid, attr in targets:
        body += struct.pack("<BBH", 1, ns, nid)
        body += struct.pack("<I", attr)
        body += struct.pack("<i", -1)     # indexRange: null
        body += b"\x00\x00"               # dataEncoding: QualifiedName ns 0
        body += struct.pack("<i", -1)     #   name: null
    return body


def dv_scalar(vtype, raw_bytes):
    """DataValue with a scalar Variant (mask 0x01 = Value present)."""
    return bytes([0x01, vtype]) + raw_bytes


def dv_null():
    return bytes([0x00])


def write_payload(targets):
    """targets: list of (ns, node_id, attribute_id, datavalue_bytes)."""
    body = struct.pack("<i", len(targets))
    for ns, nid, attr, dv in targets:
        body += struct.pack("<BBH", 1, ns, nid)
        body += struct.pack("<I", attr)
        body += struct.pack("<i", -1)     # indexRange: null
        body += dv
    return body


def create_sub_payload(interval=500.0, lifetime=240, keepalive=10):
    body = struct.pack("<d", interval)    # RequestedPublishingInterval
    body += struct.pack("<I", lifetime)   # RequestedLifetimeCount
    body += struct.pack("<I", keepalive)  # RequestedMaxKeepAliveCount
    body += struct.pack("<I", 0)          # MaxNotificationsPerPublish
    body += struct.pack("<B", 1)          # PublishingEnabled
    body += struct.pack("<B", 0)          # Priority
    return body


def create_mi_payload(sub_id, items):
    """items: (ns, node_id, client_handle[, attribute_id])."""
    body = struct.pack("<I", sub_id)      # SubscriptionId
    body += struct.pack("<I", 0)          # TimestampsToReturn
    body += struct.pack("<i", len(items))
    for item in items:
        ns, nid, ch = item[:3]
        attr = item[3] if len(item) > 3 else 13      # AttributeId: Value
        body += struct.pack("<BHI", 2, ns, nid)      # ItemToMonitor NodeId
        body += struct.pack("<I", attr)
        body += struct.pack("<i", -1)                # indexRange: null
        body += b"\x00\x00" + struct.pack("<i", -1)  # dataEncoding: null
        body += struct.pack("<I", 2)                 # MonitoringMode: Reporting
        body += struct.pack("<I", ch)                # ClientHandle
        body += struct.pack("<d", 0.0)               # SamplingInterval
        body += b"\x00\x00\x00"                      # Filter: null ExtensionObject
        body += struct.pack("<I", 1)                 # QueueSize
        body += b"\x00"                              # DiscardOldest
    return body


def publish_payload(acks=()):
    body = struct.pack("<i", len(acks))
    for sub_id, seq in acks:
        body += struct.pack("<II", sub_id, seq)
    return body


def delete_subs_payload(ids):
    return struct.pack("<i", len(ids)) + b"".join(
        struct.pack("<I", i) for i in ids)