#!/usr/bin/env python3
"""Stage 7 hardware soak test.

Runs the acceptance protocol suite + a configurable soak loop against a
live OPC UA endpoint (Arduino Mega 2560 + W5100/W5500, or ./build/opcua_host
for harness validation).

Usage:
    python3 tests/soak_stage7.py --host 192.168.1.177 --cycles 200
    python3 tests/soak_stage7.py --selftest          # validate against PC build

Exit code 0 = soak passed.
"""
import argparse
import socket
import struct
import subprocess
import sys
import time

URL = b"opc.tcp://127.0.0.1:4840"   # endpoint URL is only used for HEL length
POLICY_NONE = b"http://opcfoundation.org/UA/SecurityPolicy#None"

# results
PASS = []
FAIL = []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(f"{name} {detail}")
    mark = "PASS" if cond else "FAIL"
    print(f"  [{mark}] {name} {detail}", flush=True)
    return bool(cond)


# ---------------- wire helpers (subset of the pytest suite) ----------------

def hel_message():
    body = struct.pack("<IIIII", 0, 8192, 8192, 8192, 0)
    body += struct.pack("<i", len(URL)) + URL
    return b"HEL" + b"F" + struct.pack("<I", 8 + len(body)) + body


def request_header(handle, timeout=0):
    body = b"\x01\x00\x01\x00"              # authenticationToken (FourByte ns0 id 1)
    body += struct.pack("<q", 0)            # timestamp
    body += struct.pack("<I", handle)       # requestHandle
    body += struct.pack("<I", 0)            # returnDiagnostics
    body += struct.pack("<i", -1)           # auditEntryId
    body += struct.pack("<I", timeout)      # timeoutHint
    body += b"\x00\x00\x00"                 # additionalHeader
    return body


def opn_message(seq=1, req_id=1, channel=0):
    body = struct.pack("<I", channel)
    body += struct.pack("<i", len(POLICY_NONE)) + POLICY_NONE
    body += struct.pack("<ii", -1, -1)      # senderCertificate, thumbprint
    body += struct.pack("<II", seq, req_id)
    body += struct.pack("<BBH", 1, 0, 446)  # OpenSecureChannelRequest
    body += request_header(1)
    body += struct.pack("<III", 0, 0, 1)    # protocolVersion, reqType, mode
    body += struct.pack("<i", 0)            # clientNonce
    body += struct.pack("<I", 60000)        # lifetime
    return b"OPN" + b"F" + struct.pack("<I", 8 + len(body)) + body


def msg_service(token, seq, req_id, type_id, payload=b"", handle=1, channel=0):
    body = struct.pack("<I", channel)
    body += struct.pack("<III", token, seq, req_id)
    body += struct.pack("<BBH", 1, 0, type_id)
    body += request_header(handle)
    body += payload
    return b"MSG" + b"F" + struct.pack("<I", 8 + len(body)) + body


def read_payload(targets):
    body = struct.pack("<d", 0.0) + struct.pack("<I", 0)
    body += struct.pack("<i", len(targets))
    for ns, nid, attr in targets:
        body += struct.pack("<BHI", 2, ns, nid)     # 0x02 Numeric NodeId
        body += struct.pack("<I", attr)
        body += struct.pack("<i", -1)               # indexRange: null
        body += b"\x00\x00" + struct.pack("<i", -1)  # dataEncoding: null
    return body


def write_payload(targets):
    body = struct.pack("<i", len(targets))
    for ns, nid, attr, dv in targets:
        body += struct.pack("<BHI", 2, ns, nid)
        body += struct.pack("<I", attr)
        body += struct.pack("<i", -1)
        body += dv
    return body


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def recv_message(s):
    header = recv_exact(s, 8)
    mtype, size = header[:3], struct.unpack("<I", header[4:8])[0]
    if mtype in (b"OPN", b"MSG", b"CLO"):
        channel, = struct.unpack("<I", recv_exact(s, 4))
        return mtype, recv_exact(s, size - 12), channel
    return mtype, recv_exact(s, size - 8), None


def handshake_and_open(s):
    s.sendall(hel_message())
    mtype, _, _ = recv_message(s)
    assert mtype == b"ACK", mtype
    s.sendall(opn_message())
    mtype, body, _ = recv_message(s)
    assert mtype == b"OPN", mtype
    (uri_len,) = struct.unpack("<i", body[0:4])
    pos = 4 + uri_len + 8 + 8 + 4 + 24 + 4
    chan_id, token_id = struct.unpack("<II", body[pos:pos + 8])
    return {"channel": chan_id, "token": token_id}


def dv_scalar(vtype, raw_bytes):
    return bytes([0x01, vtype]) + raw_bytes


# ---------------- acceptance suite (runs once per cycle) ----------------

def run_acceptance(cycle=0):
    """One full protocol pass. Returns True when everything passed."""
    ok = True
    try:
        with socket.create_connection((ARGS.host, ARGS.port),
                                      timeout=ARGS.sock_timeout) as s:
            s.settimeout(ARGS.sock_timeout)
            st = handshake_and_open(s)

            # 1. Browse ArduinoMega (i=1000): expect 5 children, Good status
            browse = b"\x00\x00"                   # View.ViewId: TwoByte NodeId 0
            browse += struct.pack("<q", 0)         # View.Timestamp
            browse += struct.pack("<I", 0)         # View.ViewVersion
            browse += struct.pack("<I", 0)         # maxRefsPerNode
            browse += struct.pack("<i", 1)         # nodesToBrowse: 1
            browse += struct.pack("<BHI", 2, 1, 1000)  # target
            browse += struct.pack("<I", 0)             # direction: forward
            browse += struct.pack("<BBH", 1, 0, 35)    # refTypeId Organizes
            browse += struct.pack("<BII", 1, 0xFFFFFFFF, 0x3F)  # include, masks
            s.sendall(msg_service(st["token"], 2, 1, 527, payload=browse,
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            ok &= check("browse", mtype == b"MSG", mtype)
            if mtype == b"MSG":
                type_id = struct.unpack("<BBH", body[12:16])[2]
                ok &= check("browse TypeId", type_id == 530, f"type_id={type_id}")
                results_n = struct.unpack("<i", body[40:44])[0]
                refs_n = struct.unpack("<i", body[52:56])[0]
                ok &= check("browse 5 refs",
                            results_n == 1 and refs_n == 5,
                            f"results={results_n} refs={refs_n}")

            # 2. Read all 5 values + BrowseName
            targets = [(1, 1001 + i, 13) for i in range(5)] + [(1, 1003, 3)]
            s.sendall(msg_service(st["token"], 3, 2, 631,
                                  payload=read_payload(targets),
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            ok &= check("read", mtype == b"MSG", mtype)
            if mtype == b"MSG":
                type_id = struct.unpack("<BBH", body[12:16])[2]
                ok &= check("read TypeId", type_id == 634, f"type_id={type_id}")
                n = struct.unpack("<i", body[40:44])[0]
                ok &= check("read 6 results", n == 6, f"n={n}")

            # 3. Write round-trip on Int32Value (i=1003)
            marker = 1000 + (int(time.time()) % 100000) + cycle
            dv = dv_scalar(6, struct.pack("<i", marker))
            s.sendall(msg_service(st["token"], 4, 3, 673,
                                  payload=write_payload([(1, 1003, 13, dv)]),
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            ok &= check("write", mtype == b"MSG", mtype)
            if mtype == b"MSG":
                type_id = struct.unpack("<BBH", body[12:16])[2]
                ok &= check("write TypeId", type_id == 676, f"type_id={type_id}")
                status = struct.unpack("<I", body[44:48])[0]
                ok &= check("write Good", status == 0, hex(status))
            s.sendall(msg_service(st["token"], 5, 4, 631,
                                  payload=read_payload([(1, 1003, 13)]),
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            if mtype == b"MSG":
                type_id = struct.unpack("<BBH", body[12:16])[2]
                ok &= check("read-back TypeId", type_id == 634, f"type_id={type_id}")
                # DV: mask 0x01 + variant 0x06 + Int32
                val = struct.unpack("<i", body[44 + 2:44 + 6])[0]
                ok &= check("write/read-back", val == marker, f"val={val}")
            else:
                ok &= check("write/read-back", False, mtype)

            # 4. Error resilience: unknown node + invalid attribute
            s.sendall(msg_service(st["token"], 6, 5, 631,
                                  payload=read_payload([(1, 9999, 13),
                                                        (1, 1003, 99)]),
                                  channel=st["channel"]))
            mtype, body, _ = recv_message(s)
            ok &= check("bad-node/attr handled", mtype == b"MSG", mtype)
            if mtype == b"MSG":
                type_id = struct.unpack("<BBH", body[12:16])[2]
                ok &= check("bad-node/attr TypeId", type_id == 634, f"type_id={type_id}")
                # First result: BadNodeIdUnknown (0x80340000)
                mask1, status1 = struct.unpack("<BI", body[44:49])
                ok &= check("bad-node status", mask1 == 0x02 and status1 == 0x80340000, hex(status1))
                # Second result: BadAttributeIdInvalid (0x80350000)
                mask2, status2 = struct.unpack("<BI", body[49:54])
                ok &= check("bad-attr status", mask2 == 0x02 and status2 == 0x80350000, hex(status2))

            # 5. Clean close (send full CloseSecureChannelRequest body)
            clo_body = struct.pack("<BBH", 1, 0, 452) + request_header(6)
            s.sendall(b"CLO" + b"F" + struct.pack("<I", 12 + len(clo_body)) +
                      struct.pack("<I", st["channel"]) + clo_body)
            time.sleep(0.05)
    except Exception as e:  # noqa: BLE001
        ok = check("exception", False, f"{type(e).__name__}: {e}")
    return ok


# ---------------- soak loop ----------------

def soak():
    print(f"Soak target: {ARGS.host}:{ARGS.port}")
    print(f"Plan: {ARGS.setup_cycles} acceptance cycles, then "
          f"{ARGS.cycles} soak cycles\n")

    print("== Setup: acceptance suite ==")
    setup_pass = 0
    for i in range(ARGS.setup_cycles):
        if run_acceptance(cycle=i):
            setup_pass += 1
        else:
            print(f"  acceptance cycle {i}: FAILED")
    check("setup acceptance cycles", setup_pass == ARGS.setup_cycles,
          f"{setup_pass}/{ARGS.setup_cycles}")
    if FAIL:
        print("\nSetup failures — aborting soak.")
        return 1

    print(f"\n== Soak: {ARGS.cycles} connect/read/write/close cycles ==")
    t0 = time.time()
    fails = 0
    for i in range(ARGS.cycles):
        try:
            with socket.create_connection((ARGS.host, ARGS.port),
                                          timeout=ARGS.sock_timeout) as s:
                s.settimeout(ARGS.sock_timeout)
                st = handshake_and_open(s)
                
                # Read
                targets = [(1, 1001 + (i % 5), 13)]
                s.sendall(msg_service(st["token"], 2, 1, 631,
                                      payload=read_payload(targets),
                                      channel=st["channel"]))
                mtype, body, _ = recv_message(s)
                if mtype != b"MSG":
                    fails += 1
                    print(f"  cycle {i}: read failed: {mtype}")
                    continue
                type_id = struct.unpack("<BBH", body[12:16])[2]
                if type_id != 634:
                    fails += 1
                    print(f"  cycle {i}: read TypeId={type_id}")
                    continue
                n = struct.unpack("<i", body[40:44])[0]
                dv_mask, vt = body[44], body[45]
                expect_vt = (1, 4, 6, 7, 10)[i % 5]
                if n != 1 or dv_mask != 0x01 or vt != expect_vt:
                    fails += 1
                    print(f"  cycle {i}: n={n} dv_mask={dv_mask:#x} vt={vt}")
                    continue
                
                # Write
                marker = 2000 + (int(time.time()) % 10000) + i
                dv = dv_scalar(6, struct.pack("<i", marker))
                s.sendall(msg_service(st["token"], 3, 2, 673,
                                      payload=write_payload([(1, 1003, 13, dv)]),
                                      channel=st["channel"]))
                mtype, body, _ = recv_message(s)
                if mtype != b"MSG":
                    fails += 1
                    print(f"  cycle {i}: write failed: {mtype}")
                    continue
                type_id = struct.unpack("<BBH", body[12:16])[2]
                status = struct.unpack("<I", body[44:48])[0]
                if type_id != 676 or status != 0:
                    fails += 1
                    print(f"  cycle {i}: write TypeId={type_id} status={hex(status)}")
                    continue
                
                # Read-back
                s.sendall(msg_service(st["token"], 4, 3, 631,
                                      payload=read_payload([(1, 1003, 13)]),
                                      channel=st["channel"]))
                mtype, body, _ = recv_message(s)
                if mtype != b"MSG":
                    fails += 1
                    print(f"  cycle {i}: read-back failed: {mtype}")
                    continue
                type_id = struct.unpack("<BBH", body[12:16])[2]
                if type_id != 634:
                    fails += 1
                    print(f"  cycle {i}: read-back TypeId={type_id}")
                    continue
                # DV: mask 0x01 + variant 0x06 + Int32
                if body[44] != 0x01 or body[45] != 0x06:
                    fails += 1
                    print(f"  cycle {i}: read-back DV mask={body[44]:#x} variant={body[45]}")
                    continue
                val = struct.unpack("<i", body[46:50])[0]
                if val != marker:
                    fails += 1
                    print(f"  cycle {i}: read-back val={val} expected={marker}")
                    continue
                
                # Close
                clo_body = struct.pack("<BBH", 1, 0, 452) + request_header(7)
                s.sendall(b"CLO" + b"F" + struct.pack("<I", 12 + len(clo_body)) +
                          struct.pack("<I", st["channel"]) + clo_body)
                time.sleep(0.02)
        except Exception as e:  # noqa: BLE001
            fails += 1
            print(f"  cycle {i}: {type(e).__name__}: {e}")
        time.sleep(ARGS.cycle_delay)
    dt = time.time() - t0
    check("soak cycles", fails == 0, f"{ARGS.cycles - fails}/{ARGS.cycles} ok, "
          f"{dt:.1f}s ({ARGS.cycles / dt:.1f} cyc/s)" if dt else "")

    print(f"\n{'=' * 50}")
    print(f"Soak result: {'PASS' if not FAIL else 'FAIL'} "
          f"({len(PASS)} checks passed, {len(FAIL)} failed)")
    return 0 if not FAIL else 1


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.177")
    ap.add_argument("--port", type=int, default=4840)
    ap.add_argument("--cycles", type=int, default=200,
                    help="soak connect/read/write/close cycles")
    ap.add_argument("--setup-cycles", type=int, default=3)
    ap.add_argument("--sock-timeout", type=float, default=3.0)
    ap.add_argument("--cycle-delay", type=float, default=0.05)
    ap.add_argument("--selftest", action="store_true",
                    help="run against ./build/opcua_host on 127.0.0.1:4840")
    ARGS = ap.parse_args()
    if ARGS.selftest:
        ARGS.host, ARGS.port = "127.0.0.1", 4840
        proc = subprocess.Popen(["./build/opcua_host"])
        try:
            # TCP readiness poll with crash detection
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("host server exited before accepting")
                try:
                    with socket.create_connection((ARGS.host, ARGS.port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise TimeoutError(f"host server not listening within 2s")
            return soak()
        finally:
            proc.terminate()
            proc.wait(timeout=2)
    return soak()


if __name__ == "__main__":
    sys.exit(main())
