"""A rejected POST must deliver its error response, not a connection reset."""
import socket
import threading
import time

import pytest

from reverse_forge.gui_server import GUIWorkbenchHandler, ThreadedServer


@pytest.fixture
def address():
    server = ThreadedServer(("127.0.0.1", 0), GUIWorkbenchHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _send(address, length, body):
    client = socket.create_connection(address, timeout=10)
    host = f"127.0.0.1:{address[1]}"
    client.sendall((f"POST /api/pipeline HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n").encode() + body)
    return client


def _read_to_end(client):
    received = b""
    while chunk := client.recv(65536):
        received += chunk
    return received


def test_error_survives_a_body_sent_after_the_headers(address):
    """HTTP clients send headers and body separately, so the rejection can come first."""
    body = b"x" * 200_000
    for _ in range(5):
        with _send(address, len(body), b"") as client:
            time.sleep(0.2)
            client.sendall(body)
            time.sleep(0.1)
            response = _read_to_end(client)
        assert response.split(b"\r\n", 1)[0].split()[1] == b"401"
        assert b"Verified authentication required" in response


def test_stalled_sender_gets_the_error_promptly_and_is_released(address):
    started = time.monotonic()
    with _send(address, 1_000_000, b"") as client:
        assert b"401" in client.recv(4096)
        assert time.monotonic() - started < 1.5
        deadline = started + GUIWorkbenchHandler.MAX_DISCARD_SECONDS + 5
        released = False
        while time.monotonic() < deadline and not released:
            try:
                client.sendall(b"x")
            except OSError:
                released = True
            time.sleep(0.1)
        assert released
