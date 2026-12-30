import socket
import threading
import unittest
from unittest.mock import patch

from crypto_utils import CryptoError, json_bytes
from protocol import HEADER, MAX_FRAME, ProtocolError, receive, send


class FramingTests(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close)
        self.addCleanup(self.right.close)

    def test_two_messages_in_one_tcp_stream(self):
        messages = [{"data": "Xin chào"}, {"data": 500}]
        self.left.sendall(b"".join(HEADER.pack(len(json_bytes(m))) + json_bytes(m) for m in messages))
        self.assertEqual([receive(self.right), receive(self.right)], messages)

    def test_fragmented_header_and_payload(self):
        expected = {"data": "fragments"}
        body = json_bytes(expected)
        received = []

        def publish():
            for byte in HEADER.pack(len(body)) + body:
                self.left.sendall(bytes([byte]))

        worker = threading.Thread(target=publish)
        worker.start()
        try:
            received.append(receive(self.right))
        finally:
            worker.join()
        self.assertEqual(received, [expected])

    def test_oversized_frame_is_rejected_without_reading_body(self):
        self.left.sendall(HEADER.pack(MAX_FRAME + 1))
        with self.assertRaisesRegex(ProtocolError, "size"):
            receive(self.right)

    def test_oversized_outgoing_frame_is_rejected(self):
        with self.assertRaisesRegex(ProtocolError, "size"):
            send(self.left, {"value": "x" * MAX_FRAME})

    def test_zero_length_frame(self):
        self.left.sendall(HEADER.pack(0))
        with self.assertRaisesRegex(ProtocolError, "size"):
            receive(self.right)

    def test_truncated_frame(self):
        self.left.sendall(HEADER.pack(12) + b"{")
        self.left.shutdown(socket.SHUT_WR)
        with self.assertRaisesRegex(ProtocolError, "incomplete"):
            receive(self.right)

    def test_peer_disconnect_between_messages(self):
        self.left.close()
        with self.assertRaises(EOFError):
            receive(self.right)

    def test_invalid_json(self):
        self.left.sendall(HEADER.pack(2) + b"{x")
        with self.assertRaises(CryptoError):
            receive(self.right)

    def test_wrong_json_shape(self):
        self.left.sendall(HEADER.pack(2) + b"[]")
        with self.assertRaisesRegex(ProtocolError, "object"):
            receive(self.right)

    def test_timeout_with_incomplete_frame(self):
        self.left.sendall(HEADER.pack(12) + b"{")
        with patch("protocol.TIMEOUT", 0.05), self.assertRaises(ProtocolError):
            receive(self.right)
