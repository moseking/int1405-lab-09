"""Length-prefixed JSON, shared validation and loopback TCP service handling."""

import socket
import socketserver
import struct
import threading
import time
from contextlib import contextmanager

from crypto_utils import CryptoError, is_nonce, json_bytes, parse_json

HOST = "127.0.0.1"
TIMEOUT = 3.0
MAX_FRAME = 128 * 1024
MAX_WORKERS = 24
KDC_FRESHNESS = 30
TICKET_LIFETIME = 300
REPLAY_LIMIT = 10_000
HEADER = struct.Struct("!I")


class ProtocolError(ValueError):
    """Invalid or rejected protocol message, or lost transport."""


def fields(message, *expected):
    if not isinstance(message, dict) or message.keys() != set(expected):
        raise ProtocolError("unexpected fields")


def require_nonce(value):
    if not is_nonce(value):
        raise ProtocolError("invalid nonce")
    return value


def check_lifetime(issued, expires, now):
    if (type(issued) is not int or type(expires) is not int
            or not issued <= now < expires <= issued + TICKET_LIFETIME):
        raise ProtocolError("ticket lifetime is invalid or expired")


def connect(port, timeout=TIMEOUT):
    try:
        return socket.create_connection((HOST, port), timeout=timeout)
    except OSError as error:
        raise ProtocolError("could not connect") from error


def _read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProtocolError("receive timed out")
        sock.settimeout(remaining)
        part = sock.recv(size - len(data))
        if not part:
            if not data:
                raise EOFError("connection closed")
            raise ProtocolError("incomplete frame")
        data.extend(part)
    return bytes(data)


def receive(sock):
    deadline = time.monotonic() + TIMEOUT
    try:
        header = _read_exact(sock, HEADER.size, deadline)
        size, = HEADER.unpack(header)
        if not 1 <= size <= MAX_FRAME:
            raise ProtocolError("invalid frame size")
        try:
            payload = _read_exact(sock, size, deadline)
        except EOFError as error:
            raise ProtocolError("incomplete frame") from error
    except OSError as error:
        raise ProtocolError("could not receive frame") from error
    message = parse_json(payload)
    if not isinstance(message, dict):
        raise ProtocolError("expected a JSON object")
    if message == {"error": "rejected"}:
        raise ProtocolError("peer rejected the exchange")
    return message


def send(sock, message):
    payload = json_bytes(message)
    if not 1 <= len(payload) <= MAX_FRAME:
        raise ProtocolError("invalid frame size")
    try:
        sock.settimeout(TIMEOUT)
        sock.sendall(HEADER.pack(len(payload)) + payload)
    except OSError as error:
        raise ProtocolError("could not send frame") from error


class _BoundedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, port, handler):
        self.slots = threading.BoundedSemaphore(MAX_WORKERS)
        super().__init__((HOST, port), handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


@contextmanager
def tcp_service(port, handler):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                handler(self.request)
            except EOFError:
                return
            except (CryptoError, ProtocolError):
                try:
                    send(self.request, {"error": "rejected"})
                except ProtocolError:
                    return

    with _BoundedServer(port, Handler) as server:
        yield server


def run_service(port, handler, role):
    with tcp_service(port, handler) as server:
        print(f"[{role}] listening on {HOST}:{server.server_address[1]}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
