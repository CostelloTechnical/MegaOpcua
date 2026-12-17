"""Stage 8 acceptance tests: Subscriptions (Create/CreateMI/Publish/Delete)."""
import asyncio
import socket
import struct
import time

import pytest

from asyncua import ua
from asyncua.client import Client

from conftest import (
    HOST,
    URL,
    USER_VARS,
    create_mi_payload,
    create_sub_payload,
    delete_subs_payload,
    handshake_and_open,
    msg_service,
    publish_payload,
    read_payload,
    recv_message,
    spawn_server,
    struct_from_binary,
)


@pytest.fixture()
def host_server_mon40():
    proc = spawn_server({"OPCUA_MON_CAP": "40"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


@pytest.fixture()
def host_server_mon100():
    proc = spawn_server({"OPCUA_MON_CAP": "100"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


@pytest.fixture()
def host_server_mon100_qual():
    proc = spawn_server({"OPCUA_MON_CAP": "100", "OPCUA_QUAL_IDX": "2"})
    yield proc
    proc.terminate()
    proc.wait(timeout=2)


# ---------------- asyncua integration ----------------

def test_asyncua_subscribe_initial_values(host_server):
    async def run():
        client = Client(URL.decode()); client.timeout = 5
        await client.connect()
        try:
            received = {}

            class Handler:
                def datachange_notification(self, node, val, data):
                    received[str(node)] = val

            sub = await client.create_subscription(200, Handler())
            nodes = [client.get_node(ua.NodeId(1001 + i, 1))
                     for i in range(len(USER_VARS))]
            await sub.subscribe_data_change(nodes)
            await asyncio.sleep(2.0)   # initial values within one pub interval
            await sub.delete()
            return dict(received)
        finally:
            await client.disconnect()

    received = asyncio.run(run())
    assert received.get("ns=1;i=1001") is True
    assert received.get("ns=1;i=1002") == -42
    assert received.get("ns=1;i=1003") == 123456
    assert received.get("ns=1;i=1004") == 4000000000
    assert abs(received.get("ns=1;i=1005", 0) - 3.14) < 0.001


def test_asyncua_datachange_on_write(host_server):
    async def run():
        client = Client(URL.decode()); client.timeout = 5
        await client.connect()
        try:
            received = {}

            class Handler:
                def datachange_notification(self, node, val, data):
                    received[str(node)] = val

            sub = await client.create_subscription(200, Handler())
            int_node = client.get_node(ua.NodeId(1003, 1))
            await sub.subscribe_data_change(int_node)
            await asyncio.sleep(1.5)              # initial value arrives
            before = received.get("ns=1;i=1003")
            await int_node.write_value(
                ua.Variant(777, ua.VariantType.Int32))
            await asyncio.sleep(2.0)              # data change notification
            after = received.get("ns=1;i=1003")
            await sub.delete()
            return before, after
        finally:
            await client.disconnect()

    before, after = asyncio.run(run())
    assert before == 123456
    assert after == 777


def test_asyncua_delete_subscription_clean_disconnect(host_server):
    async def run():
        client = Client(URL.decode()); client.timeout = 5
        await client.connect()
        try:
            class Handler:
                def datachange_notification(self, node, val, data):
                    pass

            sub = await client.create_subscription(200, Handler())
            await sub.subscribe_data_change(client.get_node(ua.NodeId(1001, 1)))
            await asyncio.sleep(1.0)
            await sub.delete()   # must not raise; results are server-side
            return True
        finally:
            await client.disconnect()

    assert asyncio.run(run())


# ---------------- raw-socket tests ----------------

def test_raw_create_two_subscriptions_then_overflow(host_server):
    """UaExpert opens 2 subscriptions (AddressSpaceModel + DA view);
    a third must get BadTooManySubscriptions."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        first_id = None
        for seq, handle in ((2, 1), (3, 2)):
            s.sendall(msg_service(st["token"], seq, handle, 787,
                                  payload=create_sub_payload(),
                                  channel=st["channel"], handle=handle))
            mtype, body, _ = recv_message(s)
            assert mtype == b"MSG"
            resp = struct_from_binary(ua.CreateSubscriptionResponse, body[12:])
            assert resp.ResponseHeader.ServiceResult.value == 0
            if first_id is None:
                first_id = resp.Parameters.SubscriptionId
            else:
                # monotonic per boot: ids increase
                assert resp.Parameters.SubscriptionId == first_id + 1
            assert resp.Parameters.RevisedPublishingInterval == 500.0
            assert resp.Parameters.RevisedLifetimeCount == 240
            assert resp.Parameters.RevisedMaxKeepAliveCount == 10
        # third subscription does not fit
        s.sendall(msg_service(st["token"], 4, 3, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 397                       # ServiceFault
        status = struct.unpack("<I", body[16 + 12:16 + 16])[0]
        assert status == 0x80770000                 # BadTooManySubscriptions


def test_raw_publish_no_subscription(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 826,
                              payload=publish_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 397                       # ServiceFault
        status = struct.unpack("<I", body[16 + 12:16 + 16])[0]
        assert status == 0x80790000                 # BadNoSubscription


def test_raw_publish_queue_overflow(host_server):
    """4 queued PublishRequests + a 5th in the same burst -> the 5th gets
    an immediate BadTooManyPublishRequests (no monitored items, so no
    notification drains the queue in between)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        recv_message(s)
        burst = b"".join(
            msg_service(st["token"], 3 + i, 10 + i, 826,
                        payload=publish_payload(),
                        channel=st["channel"], handle=10 + i)
            for i in range(5))
        s.sendall(burst)
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 397                       # ServiceFault
        status = struct.unpack("<I", body[16 + 12:16 + 16])[0]
        assert status == 0x807A0000        # BadTooManyPublishRequests
        # clean up: delete the subscription
        s.sendall(msg_service(st["token"], 10, 20, 847,
                              payload=delete_subs_payload([1]),
                              channel=st["channel"], handle=20))
        recv_message(s)


def test_raw_create_monitored_items(host_server):
    """2 valid items + 1 unknown node: Good/BadNodeIdUnknown results,
    monitored ids assigned, revised sampling 500."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        items = [(1, 1003, 10), (1, 9999, 11), (1, 1001, 12)]
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, items),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 754      # CreateMonitoredItemsResponse
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert len(resp.Results) == 3
        assert resp.Results[0].StatusCode.value == 0
        assert resp.Results[0].MonitoredItemId != 0
        assert resp.Results[0].RevisedSamplingInterval == 500.0
        assert resp.Results[0].RevisedQueueSize == 1
        assert resp.Results[1].StatusCode.value == 0x80340000  # BadNodeIdUnknown
        assert resp.Results[2].StatusCode.value == 0
        # DeleteMonitoredItems: delete item[0], then again -> BadMonitoredItemIdInvalid
        mi_id = resp.Results[0].MonitoredItemId
        dbody = struct.pack("<I", sub_id)      # DeleteMonitoredItemsRequest:
        dbody += struct.pack("<i", 1)          #   SubscriptionId + MonitoredItemIds[]
        dbody += struct.pack("<I", mi_id)      #   (NO TimestampsToReturn in Part 4)
        s.sendall(msg_service(st["token"], 4, 3, 781,
                              payload=dbody, channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.DeleteMonitoredItemsResponse, body[12:])
        assert resp.Results[0].value == 0
        s.sendall(msg_service(st["token"], 11, 10, 781,
                              payload=dbody, channel=st["channel"], handle=10))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.DeleteMonitoredItemsResponse, body[12:])
        assert resp.Results[0].value == 0x80420000  # BadMonitoredItemIdInvalid


def test_raw_delete_subscriptions(host_server):
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        s.sendall(msg_service(st["token"], 3, 2, 847,
                              payload=delete_subs_payload([sub_id, 999]),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.DeleteSubscriptionsResponse, body[12:])
        assert resp.Results[0].value == 0           # Good
        assert resp.Results[1].value == 0x80280000  # BadSubscriptionIdInvalid
        # publishing afterwards: no active subscription again
        s.sendall(msg_service(st["token"], 4, 3, 826,
                              payload=publish_payload(),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 397
        status = struct.unpack("<I", body[16 + 12:16 + 16])[0]
        assert status == 0x80790000                 # BadNoSubscription


# ---------------- Stage 8.1 fix regressions ----------------

def test_raw_batched_read_15_targets(host_server):
    """UaExpert's DA view reads NodeClass/BrowseName/DisplayName for 5
    nodes in ONE request (15 ReadValueIds) — all must resolve."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        targets = [(1, nid, attr) for nid in (1001, 1002, 1003, 1004, 1005)
                   for attr in (2, 3, 4)]
        assert len(targets) == 15
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 15
        for i, dv in enumerate(resp.Results):
            assert dv.StatusCode.value == 0, f"target {i}: {dv.StatusCode}"
        assert resp.Results[0].Value.Value == ua.NodeClass.Variable
        assert resp.Results[1].Value.Value.Name == "BoolValue"


def test_raw_create_mi_on_object_rejected(host_server):
    """Monitoring Value on an Object node must yield a per-item result
    BadAttributeIdInvalid (never a malformed Variant in Publish)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        items = [(1, 1000, 20),   # ArduinoMega folder: Object
                 (1, 1003, 21)]   # Int32Value: Variable (control)
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, items),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80350000
        assert resp.Results[1].StatusCode.value == 0


def test_raw_create_sub_parsing_priority(host_server):
    """CreateSubscriptionRequest ends with PublishingEnabled + Priority
    (2 trailing bytes) — the request must parse to the very end."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        payload = create_sub_payload()
        assert len(payload) == 22   # 8 + 4 + 4 + 4 + 1 + 1
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=payload,
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.CreateSubscriptionResponse, body[12:])
        assert resp.Parameters.SubscriptionId != 0


def test_raw_batched_typecache_read_45_targets(host_server):
    """UaExpert's TypeCache reads ~9 attributes per variable in one
    ReadRequest (45 entries for 5 variables) — all must resolve."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        attrs = (2, 3, 4, 13, 14, 15, 16, 17, 18)   # 9 per variable
        targets = [(1, nid, a) for nid in (1001, 1002, 1003, 1004, 1005)
                   for a in attrs]
        assert len(targets) == 45
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 45
        for i, dv in enumerate(resp.Results):
            assert dv.StatusCode.value == 0, f"target {i}: {dv.StatusCode}"


def test_raw_read_target_narrowing_sentinels(host_server):
    """Ids > 0xFFFE narrow to the 0xFFFF sentinel (BadNodeIdUnknown) and
    attribute ids outside 1..254 narrow to 0xFF (BadAttributeIdInvalid)."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        targets = [(1, 0x186A0, 13),   # 100000 -> sentinel id
                   (1, 1003, 300),     # attr > 0xFE -> sentinel attr
                   (1, 1003, 13)]      # control: valid
        body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
        body += struct.pack("<i", len(targets))
        for ns, nid, attr in targets:
            body += struct.pack("<BHI", 2, ns, nid)
            body += struct.pack("<I", attr)
            body += struct.pack("<i", -1)
            body += b"\x00\x00" + struct.pack("<i", -1)
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=body, channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0x80340000  # BadNodeIdUnknown
        assert resp.Results[1].StatusCode.value == 0x80350000  # BadAttributeIdInvalid
        assert resp.Results[2].StatusCode.value == 0


def test_raw_datatype_nodes_typecache(host_server):
    """Built-in DataType nodes (i=1/4/6/7/10) resolve NodeClass (64),
    BrowseName and DisplayName — silences UaExpert TypeCache warnings."""
    with socket.create_connection(HOST, timeout=2.0) as s:
        s.settimeout(2.0)
        st = handshake_and_open(s)
        names = {1: "Boolean", 4: "Int16", 6: "Int32", 7: "UInt32",
                 10: "Float"}
        targets = [(0, nid, attr) for nid in names for attr in (2, 3, 4)]
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 15
        for i, dv in enumerate(resp.Results):
            assert dv.StatusCode.value == 0, f"target {i}: {dv.StatusCode}"
        for j, (nid, name) in enumerate(names.items()):
            nc, bn, dn = resp.Results[3 * j:3 * j + 3]
            assert nc.Value.Value == ua.NodeClass.DataType
            assert bn.Value.Value.Name == name
            assert dn.Value.Value.Text == name


def test_raw_monitored_item_default_cap_8(host_server):
    """Without sketch-provided monitored-item storage, the built-in
    fallback holds 8 items; the 9th gets BadTooManyMonitoredItems."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]

        def one_item(ch):
            return create_mi_payload(sub_id, [(1, 1003, ch)])

        for ch in range(1, 9):
            s.sendall(msg_service(st["token"], 2 + ch, ch, 751,
                                  payload=one_item(ch),
                                  channel=st["channel"], handle=ch))
            mtype, body, _ = recv_message(s)
            resp = struct_from_binary(ua.CreateMonitoredItemsResponse,
                                      body[12:])
            assert resp.Results[0].StatusCode.value == 0, f"item {ch}"
        s.sendall(msg_service(st["token"], 11, 9, 751,
                              payload=one_item(9),
                              channel=st["channel"], handle=9))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80760000


def test_raw_monitored_item_limit_34(host_server_mon40):
    """With sketch-provided monitored-item storage (40 slots via the
    OPCUA_MON_CAP hook): a single CreateMonitoredItems batch covering 34
    items succeeds, the 41st gets BadTooManyMonitoredItems, and a single
    DeleteMonitoredItems removes them all."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]

        def mi_batch(handles):
            return create_mi_payload(sub_id, [(1, 1003, ch) for ch in handles])

        # 34 items: monitored-item ids must come back for each
        first_handles = list(range(1, 35))
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=mi_batch(first_handles),
                              channel=st["channel"], handle=2))
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert len(resp.Results) == 34
        _bad = [(i, hex(r.StatusCode.value)) for i, r in enumerate(resp.Results)
                if r.StatusCode.value != 0]
        assert not _bad, f"non-Good results: {_bad}"
        mi_ids = [r.MonitoredItemId for r in resp.Results]
        assert all(mid != 0 for mid in mi_ids)

        # fill the remaining 6 storage slots (capacity 40), then the
        # 41st item exceeds the capacity
        for k in range(6):
            s.sendall(msg_service(st["token"], 4 + k, 3 + k, 751,
                                  payload=mi_batch([99 + k]),
                                  channel=st["channel"], handle=3 + k))
            mtype, body, _ = recv_message(s)
            resp = struct_from_binary(ua.CreateMonitoredItemsResponse,
                                      body[12:])
            assert resp.Results[0].StatusCode.value == 0
        s.sendall(msg_service(st["token"], 10, 9, 751,
                              payload=mi_batch([999]),
                              channel=st["channel"], handle=9))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0x80760000  # TooManyMonitoredItems

        # delete all 34 in ONE request (needs UA_PROG_DEL_MI >= 34)
        dbody = struct.pack("<I", sub_id) + struct.pack("<i", 34)
        dbody += b"".join(struct.pack("<I", mid) for mid in mi_ids)
        s.sendall(msg_service(st["token"], 11, 10, 781,
                              payload=dbody, channel=st["channel"], handle=10))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.DeleteMonitoredItemsResponse, body[12:])
        assert len(resp.Results) == 34
        assert all(r.value == 0 for r in resp.Results)

        # re-creating 34 items works again (all slots were freed)
        s.sendall(msg_service(st["token"], 12, 11, 751,
                              payload=mi_batch(list(range(101, 135))),
                              channel=st["channel"], handle=11))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert all(r.StatusCode.value == 0 for r in resp.Results)


def test_raw_monitored_item_narrowing_sentinels(host_server):
    """ItemToMonitor ids > 0xFFFE narrow to the 0xFFFF sentinel
    (BadNodeIdUnknown) and attribute ids outside 1..254 narrow to 0xFF
    (BadAttributeIdInvalid) — same narrowing as the Read path."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]
        # (ns, nid, client_handle, attribute_id)
        items = [(1, 0x186A0, 20, 13),   # id 100000 -> sentinel -> BadNodeIdUnknown
                 (1, 1003, 300, 300),    # attr 300 -> sentinel -> BadAttributeIdInvalid
                 (1, 1003, 21, 13)]      # control: Good
        s.sendall(msg_service(st["token"], 3, 2, 751,
                              payload=create_mi_payload(sub_id, items),
                              channel=st["channel"], handle=2))
        mtype, rbody, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, rbody[12:])
        assert resp.Results[0].StatusCode.value == 0x80340000
        assert resp.Results[1].StatusCode.value == 0x80350000
        assert resp.Results[2].StatusCode.value == 0


def test_raw_publish_more_notifications(host_server_mon100):
    """With 100 monitored items all changing at once, the TX budget caps
    the packed items per PublishResponse and sets MoreNotifications=true;
    the remainder is delivered with subsequent queued PublishRequests."""
    with socket.create_connection(HOST, timeout=5.0) as s:
        s.settimeout(5.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]

        # create 100 monitored items in 3 batches (parser cap 34)
        mi_ids = []
        for batch in range(3):
            handles = list(range(batch * 34, min((batch + 1) * 34, 100)))
            s.sendall(msg_service(st["token"], 3 + batch, 1 + batch, 751,
                                  payload=create_mi_payload(
                                      sub_id, [(1, 1003, ch + 1) for ch in handles]),
                                  channel=st["channel"], handle=2 + batch))
            mtype, body, _ = recv_message(s)
            resp = struct_from_binary(ua.CreateMonitoredItemsResponse,
                                      body[12:])
            assert all(r.StatusCode.value == 0 for r in resp.Results)
            mi_ids += [r.MonitoredItemId for r in resp.Results]
        assert len(mi_ids) == 100

        # write a new value: all 100 items change at once
        dv = bytes([0x01, 0x06]) + struct.pack("<i", 4242)
        s.sendall(msg_service(st["token"], 6, 4, 673,
                              payload=struct.pack("<i", 1) +
                              struct.pack("<BHI", 2, 1, 1003) +
                              struct.pack("<I", 13) +
                              struct.pack("<i", -1) + dv,
                              channel=st["channel"], handle=4))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.WriteResponse, body[12:])
        assert resp.Results[0].value == 0

        # publish until MoreNotifications=false; every client_handle must
        # receive the new value. The TX budget (64 items per response at
        # OPCUA_MON_CAP=100) forces the first response to flag
        # MoreNotifications=true; the remainder arrives on the next one.
        got = {}
        seq = 7
        for i in range(10):          # 100 items / 64 per response => 2+
            s.sendall(msg_service(st["token"], seq, 10 + i, 826,
                                  payload=publish_payload(),
                                  channel=st["channel"], handle=10 + i))
            seq += 1
            mtype, body, _ = recv_message(s)
            assert mtype == b"MSG"
            type_id = struct.unpack("<BBH", body[12:16])[2]
            assert type_id == 829    # PublishResponse
            more = body[48]
            if i == 0:
                assert more == 1     # TX budget caps the first response
            off = 74   # 12 sym + 4 nid + 24 hdr + 4 sub + 4 avail + 1 more
                       # + 4 seq + 8 time + 4 ndata + 6 extobj + 4 bodylen
            (count,) = struct.unpack("<i", body[off:off + 4])
            off += 4
            for _ in range(count):
                ch, = struct.unpack("<I", body[off:off + 4])
                mask = body[off + 4]
                val, = struct.unpack("<i", body[off + 6:off + 10])
                assert mask == 0x01
                assert val == 4242
                got[ch] = val
                off += 4 + 2 + 4
            if more == 0:
                break
        assert more == 0
        assert len(got) == 100, f"received {len(got)} of 100 notifications"


def test_raw_publish_non_good_quality_overflow(host_server_mon100_qual):
    """Worst case for the publish TX budget: 100 items, all carrying a
    non-Good quality (14 bytes/item). The budget must cap the packed
    count so the response never overflows the 1024 B TX buffer, flag
    MoreNotifications, and deliver every client handle with
    mask 0x03 + StatusCode Uncertain."""
    with socket.create_connection(HOST, timeout=5.0) as s:
        s.settimeout(5.0)
        st = handshake_and_open(s)
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_id = struct.unpack("<I", body[40:44])[0]

        for batch in range(3):
            handles = list(range(batch * 34, min((batch + 1) * 34, 100)))
            s.sendall(msg_service(st["token"], 3 + batch, 1 + batch, 751,
                                  payload=create_mi_payload(
                                      sub_id, [(1, 1003, ch + 1) for ch in handles]),
                                  channel=st["channel"], handle=2 + batch))
            mtype, body, _ = recv_message(s)
            resp = struct_from_binary(ua.CreateMonitoredItemsResponse,
                                      body[12:])
            assert all(r.StatusCode.value == 0 for r in resp.Results)

        dv = bytes([0x01, 0x06]) + struct.pack("<i", 777)
        s.sendall(msg_service(st["token"], 6, 4, 673,
                              payload=struct.pack("<i", 1) +
                              struct.pack("<BHI", 2, 1, 1003) +
                              struct.pack("<I", 13) +
                              struct.pack("<i", -1) + dv,
                              channel=st["channel"], handle=4))
        recv_message(s)

        got = {}
        seq = 7
        for i in range(10):
            s.sendall(msg_service(st["token"], seq, 10 + i, 826,
                                  payload=publish_payload(),
                                  channel=st["channel"], handle=10 + i))
            seq += 1
            mtype, body, _ = recv_message(s)
            assert mtype == b"MSG"
            type_id = struct.unpack("<BBH", body[12:16])[2]
            assert type_id == 829
            more = body[48]
            off = 74
            (count,) = struct.unpack("<i", body[off:off + 4])
            assert count <= 64   # TX-budget cap (14-byte worst-case items)
            off += 4
            for _ in range(count):
                ch, = struct.unpack("<I", body[off:off + 4])
                mask = body[off + 4]
                val, = struct.unpack("<i", body[off + 6:off + 10])
                status, = struct.unpack("<I", body[off + 10:off + 14])
                assert mask == 0x03          # Value + StatusCode
                assert val == 777
                assert status == 0x40000000  # Uncertain
                got[ch] = val
                off += 14
            if more == 0:
                break
        assert more == 0
        assert len(got) == 100, f"received {len(got)} of 100 notifications"


def test_raw_read_batch_60_targets(host_server):
    """UaExpert drags whole folders: a single ReadRequest covering 60
    ReadValueIds (> the old 48 cap) must resolve every entry."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        # 12 "nodes" x 5 attributes = 60 entries; unknown nodes beyond
        # the address space still return a per-entry status, so use the
        # 5 real variables cycled to fill 60
        nodes = [1001, 1002, 1003, 1004, 1005]
        attrs = (2, 3, 4, 13, 14)
        targets = [(1, nodes[i % 5], attrs[i % 5]) for i in range(60)]
        assert len(targets) == 60
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 60
        for i, dv in enumerate(resp.Results):
            assert dv.StatusCode.value == 0, f"target {i}: {dv.StatusCode}"


def test_raw_delete_sub_keeps_pending_publish(host_server):
    """Deleting the last subscription must NOT wipe the queued
    PublishRequests: UaExpert keeps them in flight, and the next
    subscription (with monitored items) is answered immediately from
    the surviving queue instead of stalling in
    BadWaitingForInitialData."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        # subscription A
        s.sendall(msg_service(st["token"], 2, 1, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=1))
        mtype, body, _ = recv_message(s)
        sub_a = struct.unpack("<I", body[40:44])[0]
        # client sends publish requests; nothing to notify yet, so they
        # simply sit in the server queue
        s.sendall(msg_service(st["token"], 3, 1, 826,
                              payload=publish_payload(),
                              channel=st["channel"], handle=2))
        time.sleep(0.1)
        # delete subscription A (last one active at this point)
        s.sendall(msg_service(st["token"], 4, 2, 847,
                              payload=delete_subs_payload([sub_a]),
                              channel=st["channel"], handle=3))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.DeleteSubscriptionsResponse, body[12:])
        assert resp.Results[0].value == 0
        # subscription B: the queued publish request survives
        s.sendall(msg_service(st["token"], 5, 3, 787,
                              payload=create_sub_payload(),
                              channel=st["channel"], handle=4))
        mtype, body, _ = recv_message(s)
        sub_b = struct.unpack("<I", body[40:44])[0]
        assert sub_b != sub_a
        # monitored item on B
        s.sendall(msg_service(st["token"], 6, 4, 751,
                              payload=create_mi_payload(sub_b, [(1, 1003, 77)]),
                              channel=st["channel"], handle=5))
        mtype, body, _ = recv_message(s)
        resp = struct_from_binary(ua.CreateMonitoredItemsResponse, body[12:])
        assert resp.Results[0].StatusCode.value == 0
        # the surviving queued publish request is served by sub B
        # immediately: initial values arrive without the client sending
        # another PublishRequest
        mtype, body, _ = recv_message(s)
        assert mtype == b"MSG"
        type_id = struct.unpack("<BBH", body[12:16])[2]
        assert type_id == 829                    # PublishResponse
        new_sub = struct.unpack("<I", body[40:44])[0]
        assert new_sub == sub_b
        dv_off = 82                              # DV mask after count+handle
        mask = body[dv_off]
        val, = struct.unpack("<i", body[dv_off + 2:dv_off + 6])
        assert mask == 0x01
        assert val == 123456                     # initial Int32Value


def test_raw_read_batch_120_targets(host_server):
    """UaExpert batches ~9-10 metadata attributes per variable: dragging a
    12-node folder sends ~120 ReadValueIds in one ReadRequest — all must
    resolve (covers the 128-entry cap)."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        attrs = (2, 3, 4, 13, 14, 15, 16, 17, 18, 20)   # 10 per variable
        nodes = (1001, 1002, 1003, 1004, 1005)
        targets = [(1, nodes[(i // 10) % 5], attrs[i % 10]) for i in range(120)]
        assert len(targets) == 120
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"          # not ERR/TX-overflow
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        assert len(resp.Results) == 120
        # every target maps to a real variable: all Good
        bad = [(i, hex(dv.StatusCode.value)) for i, dv in
               enumerate(resp.Results) if dv.StatusCode.value != 0]
        assert not bad, f"non-Good results: {bad[:6]}"


def test_raw_read_batch_over_128_is_graceful(host_server):
    """Beyond the 128 cap the response is still well-formed: each extra
    target gets a per-entry BadNodeIdUnknown instead of a decode error
    (documented clamp)."""
    with socket.create_connection(HOST, timeout=3.0) as s:
        s.settimeout(3.0)
        st = handshake_and_open(s)
        targets = [(1, 1003, 13)] * 130        # 130 > 128
        s.sendall(msg_service(st["token"], 2, 1, 631,
                              payload=read_payload(targets),
                              channel=st["channel"], handle=1))
        mtype, rbody, _ = recv_message(s)
        assert mtype == b"MSG"                 # well-formed response
        resp = struct_from_binary(ua.ReadResponse, rbody[12:])
        # first 128 resolve; the clamped remainder (130-128=2 entries in
        # the response) are beyond capture capacity -> BadNodeIdUnknown
        good = sum(1 for dv in resp.Results if dv.StatusCode.value == 0)
        unknown = sum(1 for dv in resp.Results
                      if dv.StatusCode.value == 0x80340000)
        assert good == 128
        assert unknown == len(resp.Results) - 128
