import socket
import time

from conftest import HOST


def test_tcp_connect_and_reconnect(host_server):
    for _ in range(3):
        with socket.create_connection(HOST, timeout=2.0) as s:
            s.sendall(b"HEL_STAGE0_PROBE")
        time.sleep(0.05)